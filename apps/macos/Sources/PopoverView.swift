import AppKit
import SwiftUI

/// Accent for icons, tinted panels and prominent buttons. Dark mode takes the
/// lighter blue so icons stay visible on a dark window.
let brandAccent = Color(NSColor(name: nil) { appearance in
    isDark(appearance)
        ? NSColor(srgbRed: 0.251, green: 0.459, blue: 0.831, alpha: 1) // #4075d4
        : NSColor(srgbRed: 0.188, green: 0.357, blue: 0.663, alpha: 1) // #305ba9
})
private let brandNavy = NSColor(srgbRed: 0, green: 0.094, blue: 0.282, alpha: 1) // #001848
private func isDark(_ appearance: NSAppearance) -> Bool {
    appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
}
/// The guestpass mark: a navy tile with a white "g", and the reverse in dark
/// mode, where a navy tile would disappear into the window.
let brandMarkFill = Color(NSColor(name: nil) { isDark($0) ? .white : brandNavy })
let brandMarkGlyph = Color(NSColor(name: nil) { isDark($0) ? brandNavy : .white })

/// Notched boarding-pass mark matching `docs/media/guestpass-logo-light.svg`.
struct BoardingPassShape: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 24.0
        let sy = rect.height / 30.0
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy)
        }
        var p = Path()
        p.move(to: pt(0, 0))
        p.addLine(to: pt(24, 0))
        p.addLine(to: pt(24, 12))
        p.addLine(to: pt(20.6, 15))
        p.addLine(to: pt(24, 18))
        p.addLine(to: pt(24, 30))
        p.addLine(to: pt(0, 30))
        p.addLine(to: pt(0, 18))
        p.addLine(to: pt(3.4, 15))
        p.addLine(to: pt(0, 12))
        p.closeSubpath()
        return p
    }
}

struct BoardingPassMark: View {
    var height: CGFloat = 26

    var body: some View {
        let width = height * (24.0 / 30.0)
        ZStack {
            BoardingPassShape()
                .fill(brandMarkFill)
            Text("g")
                .font(.custom("Georgia-Bold", size: height * 0.66))
                .foregroundColor(brandMarkGlyph)
                .offset(y: -height * 0.04)
        }
        .frame(width: width, height: height)
    }
}

/// Renders the boarding-pass silhouette as a monochrome template NSImage for the menu bar.
func makeMenuBarBoardingPassImage(active: Bool) -> NSImage {
    let size = NSSize(width: 14, height: 17)
    let img = NSImage(size: size, flipped: true) { rect in
        let sx = rect.width / 24.0
        let sy = rect.height / 30.0
        let path = NSBezierPath()
        path.move(to: NSPoint(x: 0, y: 0))
        path.line(to: NSPoint(x: 24 * sx, y: 0))
        path.line(to: NSPoint(x: 24 * sx, y: 12 * sy))
        path.line(to: NSPoint(x: 20.6 * sx, y: 15 * sy))
        path.line(to: NSPoint(x: 24 * sx, y: 18 * sy))
        path.line(to: NSPoint(x: 24 * sx, y: 30 * sy))
        path.line(to: NSPoint(x: 0, y: 30 * sy))
        path.line(to: NSPoint(x: 0, y: 18 * sy))
        path.line(to: NSPoint(x: 3.4 * sx, y: 15 * sy))
        path.line(to: NSPoint(x: 0, y: 12 * sy))
        path.close()

        NSColor.black.setFill()
        if active {
            path.fill()
            let hole = NSBezierPath(ovalIn: NSRect(
                x: rect.midX - 2.3,
                y: rect.midY - 2.3,
                width: 4.6,
                height: 4.6
            ))
            NSGraphicsContext.current?.compositingOperation = .destinationOut
            hole.fill()
        } else {
            path.lineWidth = 1.5
            NSColor.black.setStroke()
            path.stroke()
        }
        return true
    }
    img.isTemplate = true
    return img
}

private enum PassOverlay {
    case none
    case addProject
    case shareMcp
}

struct PopoverView: View {
    @ObservedObject var controller: GuestpassController

    @State private var passOverlay: PassOverlay = .none
    @State private var expandedPresetId: String?
    @State private var searchText: String = ""
    @State private var copiedFeedback = false
    @State private var copiedWebLinkFeedback = false
    @State private var showAllActivity = false
    @FocusState private var searchFocused: Bool

    // Add/edit-project form state
    @State private var editingPreset: PresetItem?
    @State private var newProjectPath: String = ""
    @State private var newPresetName: String = ""
    @State private var newReadFiles: String = ""
    @State private var newListRoot: Bool = true
    @State private var newEnvInfo: Bool = true
    @State private var newCommand: String = ""
    @State private var newGithubRepo: String = ""
    @State private var newGithubPR: String = ""
    @State private var newAllowComments: Bool = false
    @State private var showAdvancedPresetFields: Bool = false

    // Share-local-MCP form state
    @State private var selectedMcpServer: DiscoveredMcpServer?
    @State private var manualMcpTools: String = ""
    @State private var manualMcpAsk: String = ""

    private var filteredPresets: [PresetItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return controller.presets }
        return controller.presets.filter { item in
            item.displayName.lowercased().contains(q)
                || item.subtitle.lowercased().contains(q)
                || item.spec.pills.contains(where: { $0.lowercased().contains(q) })
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if let err = controller.sessionError {
                errorBanner(err)
                    .padding(.horizontal, 14)
                    .padding(.top, 10)
            }

            if let link = controller.incomingWebRequestLink {
                webRequestBanner(link)
                    .padding(.horizontal, 14)
                    .padding(.top, 10)
            }

            tabBar
                .padding(.horizontal, 14)
                .padding(.top, 10)
                .padding(.bottom, 6)

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    // Keep every approval reachable, including long labels and
                    // multiple requests, within the window's bounded scroll area.
                    if controller.pendingApprovalCount > 0 {
                        approvalsSection
                    }
                    switch controller.selectedTab {
                    case .passes:
                        passesTab
                    case .devices:
                        devicesTab
                    case .activity:
                        activityTab
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
            }
            .frame(minHeight: 290, maxHeight: 470)

            Divider()
            footerBar
        }
        .frame(width: 400)
        .onAppear {
            controller.reloadDiskState()
        }
        .onChange(of: controller.hotkeyFocusTick) { _, _ in
            if controller.pendingApprovalCount == 0, case .idle = controller.pairState {
                controller.selectedTab = .passes
                passOverlay = .none
                searchFocused = true
            }
        }
        .onChange(of: controller.pairState) { _, newState in
            if case .confirming = newState {
                controller.selectedTab = .devices
            }
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 10) {
            BoardingPassMark(height: 26)

            VStack(alignment: .leading, spacing: 1) {
                Text("guestpass")
                    .font(.system(size: 14, weight: .semibold))
                statusSubtitle
            }

            Spacer()

            if controller.isSharing || controller.isStartingSession {
                Button(action: { controller.stopSession() }) {
                    Label("Stop Sharing", systemImage: "stop.fill")
                        .font(.system(size: 12, weight: .semibold))
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    @ViewBuilder
    private var statusSubtitle: some View {
        if controller.pendingApprovalCount > 0 {
            HStack(spacing: 5) {
                Circle().fill(Color.orange).frame(width: 6, height: 6)
                Text("\(controller.pendingApprovalCount) awaiting approval")
                    .font(.system(size: 12))
                    .foregroundColor(.orange)
            }
        } else if controller.isStartingSession {
            HStack(spacing: 5) {
                ProgressView().controlSize(.mini)
                Text("Starting…")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
            }
        } else if controller.isSharing {
            HStack(spacing: 5) {
                Circle().fill(Color.green).frame(width: 6, height: 6)
                Text(sharingStatus)
                    .lineLimit(1)
                    .font(.system(size: 12))
                    .foregroundColor(.green)
                    .monospacedDigit()
            }
        } else {
            Text("Not sharing")
                .font(.system(size: 12))
                .foregroundColor(.secondary)
        }
    }

    /// One thing an approval gives, as its card lists it.
    private func offeredRow(_ label: String) -> some View {
        Label(label, systemImage: label.hasPrefix("Run") ? "terminal" : "doc.text")
            .font(.system(size: 12, design: .monospaced))
            .fixedSize(horizontal: false, vertical: true)
    }

    /// "my-box asks to use orders-client", for an approval card.
    private func pendingTitle(_ guest: PendingGuest) -> String {
        let project = controller.presets.first(where: { $0.id == controller.activePresetId })?.displayName
            ?? controller.attachedSessionTitle
        let who = guest.trustedLabel ?? "Unpaired: \(guest.displayName)"
        return project.map { "\(who) asks to use \($0)" } ?? "\(who) asks for access"
    }

    /// What is shared, and for how long, in the header.
    private var sharingStatus: String {
        let name = controller.presets.first(where: { $0.id == controller.activePresetId })?.displayName
            ?? controller.attachedSessionTitle
        let what = name.map { "Sharing \($0)" } ?? "Sharing"
        return controller.countdownText.isEmpty ? what : "\(what) · \(controller.countdownText)"
    }

    // MARK: - Tab Bar

    private var tabBar: some View {
        Picker("", selection: $controller.selectedTab) {
            Text("Projects").tag(AppTab.passes)
            Text(controller.trustedGuests.isEmpty ? "Agents" : "Agents (\(controller.trustedGuests.count))")
                .tag(AppTab.devices)
            Text("Activity").tag(AppTab.activity)
        }
        .pickerStyle(.segmented)
        .controlSize(.small)
    }

    // MARK: - Tab 1: Passes

    @ViewBuilder
    private var passesTab: some View {
        switch passOverlay {
        case .addProject:
            addPresetCard
        case .shareMcp:
            shareMcpCard
        case .none:
            if controller.isSharing {
                protectionShieldBar
            }

            if controller.attachedExternalPid != nil, let title = controller.attachedSessionTitle {
                HStack(spacing: 8) {
                    Image(systemName: "terminal.fill")
                        .font(.system(size: 12))
                        .foregroundColor(.green)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Attached to terminal session: \(title)")
                            .font(.system(size: 12, weight: .semibold))
                            .lineLimit(1)
                        Text("Approvals and Stop Sharing control the session running in your terminal.")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                }
                .padding(9)
                .background(Color.green.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if let webLink = controller.sharedWebLink {
                HStack(spacing: 8) {
                    Image(systemName: "link.circle.fill")
                        .foregroundColor(brandAccent)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Web guestpass link ready")
                            .font(.system(size: 12, weight: .semibold))
                        Text(webLink)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer()
                    Button(copiedWebLinkFeedback ? "Copied" : "Copy") {
                        controller.copyToClipboard(webLink)
                        copiedWebLinkFeedback = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            copiedWebLinkFeedback = false
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
                .padding(9)
                .background(brandAccent.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if controller.presets.count > 2 {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                    TextField("Filter projects (Return turns on the first)", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5))
                        .focused($searchFocused)
                        .onSubmit {
                            // Turns the first match on; never stops one that is shared.
                            if let first = filteredPresets.first, controller.activePresetId != first.id {
                                controller.togglePreset(first)
                            }
                        }
                    if !searchText.isEmpty {
                        Button(action: { searchText = "" }) {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 12))
                                .foregroundColor(.secondary)
                        }
                        .buttonStyle(.borderless)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .background(Color.primary.opacity(0.05))
                .clipShape(RoundedRectangle(cornerRadius: 7))
            }

            if filteredPresets.isEmpty && controller.presets.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Share a project or local MCP server")
                        .font(.system(size: 13.5, weight: .semibold))
                    Text("Choose exact files, offline commands, a GitHub PR, or a local MCP server. Credentials stay on this Mac.")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 8) {
                        Button(action: { openAddProject() }) {
                            Label("Add Project", systemImage: "folder.badge.plus")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(brandAccent)
                        .controlSize(.small)

                        Button(action: {
                            controller.discoverLocalMcpServers()
                            passOverlay = .shareMcp
                        }) {
                            Label("Share MCP", systemImage: "puzzlepiece.extension")
                                .font(.system(size: 12.5))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.top, 2)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04))
                .clipShape(RoundedRectangle(cornerRadius: 10))
            } else {
                ForEach(filteredPresets) { item in
                    presetRow(item)
                }

                HStack(spacing: 8) {
                    Button(action: { openAddProject() }) {
                        Label("Add Project", systemImage: "plus.circle")
                            .font(.system(size: 12.5, weight: .medium))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                            .background(Color.primary.opacity(0.04))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)

                    Button(action: {
                        controller.discoverLocalMcpServers()
                        passOverlay = .shareMcp
                    }) {
                        Label("Share Local MCP", systemImage: "puzzlepiece.extension")
                            .font(.system(size: 12.5, weight: .medium))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                            .background(Color.primary.opacity(0.04))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }
                .foregroundColor(.secondary)
            }

            if controller.trustedGuests.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "link.badge.plus")
                        .foregroundColor(brandAccent)
                        .font(.system(size: 13))
                    Text(controller.isSharing
                         ? "No paired agents yet. Stop sharing to pair one, or copy a web link."
                         : "No paired agents yet.")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button(controller.isSharing ? "Stop & Pair" : "Pair") {
                        controller.selectedTab = .devices
                        if controller.isSharing {
                            controller.stopSessionAndStartPairing()
                        } else {
                            controller.startPairing()
                        }
                    }
                    .font(.system(size: 12, weight: .medium))
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
                .padding(9)
                .background(Color.primary.opacity(0.04))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private var protectionShieldBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundColor(.green)
                .font(.system(size: 12))
            Text(controller.sessionState?.protectionSummary ?? "Agents get only what you approve.")
                .font(.system(size: 11))
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            if controller.blockedCallCount > 0 {
                Text("\(controller.blockedCallCount) blocked")
                    .font(.system(size: 10.5, weight: .semibold))
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(Color.red.opacity(0.15))
                    .foregroundColor(.red)
                    .clipShape(Capsule())
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .background(Color.green.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 7))
    }

    private func presetRow(_ item: PresetItem) -> some View {
        let isOn = controller.activePresetId == item.id
        let isExpanded = expandedPresetId == item.id

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Button(action: {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        expandedPresetId = isExpanded ? nil : item.id
                    }
                }) {
                    HStack(spacing: 8) {
                        Image(systemName: item.spec.upstreams != nil ? "puzzlepiece.extension.fill" : (item.isNamed ? "tag.fill" : "folder.fill"))
                            .foregroundColor(isOn ? .green : brandAccent)
                            .font(.system(size: 13))
                        VStack(alignment: .leading, spacing: 1) {
                            Text(item.displayName)
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundColor(.primary)
                            Text(summaryLine(for: item))
                                .font(.system(size: 11.5))
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                        Spacer(minLength: 4)
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(.secondary.opacity(0.7))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Toggle("", isOn: Binding(
                    get: { controller.activePresetId == item.id },
                    set: { _ in controller.togglePreset(item) }
                ))
                .toggleStyle(.switch)
                .controlSize(.mini)
                .labelsHidden()
                .accessibilityLabel("Share \(item.displayName)")
            }

            if isExpanded {
                Divider().opacity(0.5)
                VStack(alignment: .leading, spacing: 6) {
                    Text(item.subtitle)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    if !item.spec.pills.isEmpty {
                        FlowPills(pills: item.spec.pills)
                    }

                    HStack(spacing: 8) {
                        Button(action: { controller.sharePresetViaWeb(item) }) {
                            if controller.isCreatingWebLinkForPresetId == item.id {
                                HStack(spacing: 5) {
                                    ProgressView().controlSize(.mini)
                                    Text("Creating link...")
                                        .font(.system(size: 11.5))
                                }
                            } else if controller.copiedWebLinkPresetId == item.id {
                                Label("Copied!", systemImage: "checkmark")
                                    .font(.system(size: 11.5, weight: .medium))
                                    .foregroundColor(.green)
                            } else {
                                Label("Copy Web Link", systemImage: "link")
                                    .font(.system(size: 11.5))
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .disabled(controller.isCreatingWebLinkForPresetId == item.id)
                        .help("Start via https://guest.tenuo.ai and copy a browser link for a teammate")

                        if item.spec.upstreams == nil {
                            Button("Edit") { openEditProject(item) }
                                .font(.system(size: 11.5))
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                        }

                        if isOn {
                            Button("Activity") { controller.selectedTab = .activity }
                                .font(.system(size: 11.5))
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                        }
                        Spacer()
                        Button(role: .destructive, action: {
                            if confirm(
                                "Remove \(item.displayName)?",
                                isOn
                                    ? "This stops sharing it now and removes the saved project. Your files are not touched."
                                    : "This removes the saved project. Your files are not touched.",
                                action: "Remove"
                            ) {
                                controller.removePreset(item)
                            }
                        }) {
                            Image(systemName: "trash")
                                .font(.system(size: 11.5))
                        }
                        .buttonStyle(.borderless)
                        .foregroundColor(.red.opacity(0.85))
                        .help("Remove this project")
                        .accessibilityLabel("Remove \(item.displayName)")
                    }
                }
                .padding(.top, 2)
            }
        }
        .padding(10)
        .background(isOn ? Color.green.opacity(0.08) : Color.primary.opacity(0.04))
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .stroke(isOn ? Color.green.opacity(0.35) : Color.clear, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 9))
    }

    private func summaryLine(for item: PresetItem) -> String {
        let pills = item.spec.pills
        if pills.isEmpty { return item.subtitle }
        return pills.prefix(2).joined(separator: " · ")
    }

    // MARK: - Add Project Card

    private var addPresetCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text(editingPreset != nil ? "Edit Project" : "Add Project")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                Button("Cancel") {
                    resetProjectForm()
                    passOverlay = .none
                }
                .font(.system(size: 12))
                .buttonStyle(.borderless)
            }

            formField("Project folder") {
                HStack(spacing: 6) {
                    TextField("Choose a folder", text: $newProjectPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12))
                    Button("Choose…") { pickProjectFolder() }
                        .controlSize(.small)
                }
            }

            formField("Files the agent may read") {
                TextField("package.json, README.md", text: $newReadFiles)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12))
            }

            formField("Command the agent may run (optional)") {
                TextField("npm test", text: $newCommand)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12))
            }

            formField("Name (optional)") {
                TextField("The folder's name", text: $newPresetName)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12))
            }

            DisclosureGroup("More options", isExpanded: $showAdvancedPresetFields) {
                VStack(alignment: .leading, spacing: 7) {
                    Text("GitHub pull request")
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                    HStack(spacing: 6) {
                        TextField("owner/repo", text: $newGithubRepo)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 12))
                        TextField("PR #", text: $newGithubPR)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 12))
                            .frame(width: 56)
                    }
                    HStack(spacing: 12) {
                        Toggle("Project file list", isOn: $newListRoot)
                        Toggle("Tool versions", isOn: $newEnvInfo)
                    }
                    .font(.system(size: 12))
                    if !newGithubRepo.trimmingCharacters(in: .whitespaces).isEmpty {
                        Toggle("Allow comments on the pull request (you approve each)", isOn: $newAllowComments)
                            .font(.system(size: 12))
                    }
                }
                .padding(.top, 4)
            }
            .font(.system(size: 12, weight: .medium))

            HStack {
                Spacer()
                Button(editingPreset != nil ? "Save Changes" : "Save Project") {
                    let reads = editedReadPaths(newReadFiles, original: editingPreset?.spec.reads)
                    let saved = controller.saveNewPreset(
                        projectPath: newProjectPath,
                        named: newPresetName.isEmpty ? nil : newPresetName,
                        reads: reads,
                        listRoot: newListRoot,
                        envInfo: newEnvInfo,
                        commandText: newCommand,
                        githubRepo: newGithubRepo,
                        githubPR: newGithubPR,
                        allowComments: newAllowComments,
                        replacing: editingPreset
                    )
                    if saved {
                        resetProjectForm()
                        passOverlay = .none
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(brandAccent)
                .controlSize(.small)
                .disabled(newProjectPath.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(11)
        .background(Color.primary.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    // MARK: - Share Local MCP Server Card (Tool Checkboxes + Touch ID Gates)

    private var shareMcpCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text("Share Local MCP Server")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                Button("Cancel") {
                    selectedMcpServer = nil
                    passOverlay = .none
                }
                .font(.system(size: 12))
                .buttonStyle(.borderless)
            }

            Text("Detected in Claude Code, Claude Desktop, Cursor, or saved projects' .mcp.json. Credentials stay on this Mac.")
                .font(.system(size: 11.5))
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if let srv = selectedMcpServer {
                HStack {
                    Image(systemName: "puzzlepiece.extension.fill")
                        .foregroundColor(brandAccent)
                    Text(srv.name)
                        .font(.system(size: 13, weight: .semibold))
                    Text(srv.projectPath ?? srv.source)
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                    Spacer()
                    Button("Change") { selectedMcpServer = nil }
                        .font(.system(size: 11.5))
                        .buttonStyle(.borderless)
                }

                if controller.probingMcpServerId == srv.id {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Inspecting tools...")
                            .font(.system(size: 12))
                            .foregroundColor(.secondary)
                    }
                    .padding(.vertical, 6)
                } else if !controller.probedTools.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            Text("TOOL")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundColor(.secondary)
                            Spacer()
                            Text("ASK EACH CALL")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundColor(.secondary)
                        }
                        ForEach($controller.probedTools) { $tool in
                            HStack(spacing: 6) {
                                Toggle(isOn: $tool.enabled) {
                                    Text(tool.name)
                                        .font(.system(size: 12, design: .monospaced))
                                        .lineLimit(1)
                                }
                                .toggleStyle(.checkbox)
                                .controlSize(.small)
                                Spacer()
                                Toggle("", isOn: $tool.requireApproval)
                                    .toggleStyle(.switch)
                                    .controlSize(.mini)
                                    .labelsHidden()
                                    .accessibilityLabel("Ask for approval before calling \(tool.name)")
                                    .disabled(!tool.enabled)
                            }
                        }
                    }
                    .padding(8)
                    .background(Color.primary.opacity(0.04))
                    .clipShape(RoundedRectangle(cornerRadius: 7))
                } else {
                    if let note = controller.mcpProbeNote {
                        Text(note)
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary)
                    }
                    TextField("Allowed tools (comma-separated, blank = all)", text: $manualMcpTools)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12))
                    TextField("Tools requiring approval (comma-separated)", text: $manualMcpAsk)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12))
                }

                HStack {
                    Spacer()
                    Button("Save MCP Preset") {
                        let mTools = manualMcpTools.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                        let mAsk = manualMcpAsk.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                        let saved = controller.saveMcpUpstreamPreset(
                            server: srv,
                            tools: controller.probedTools,
                            manualTools: mTools,
                            manualAsk: mAsk
                        )
                        if saved {
                            selectedMcpServer = nil
                            manualMcpTools = ""
                            manualMcpAsk = ""
                            passOverlay = .none
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(brandAccent)
                    .controlSize(.small)
                    .disabled(controller.probingMcpServerId == srv.id)
                }
            } else if controller.discoveredMcpServers.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("No local MCP servers found.")
                        .font(.system(size: 12.5, weight: .medium))
                    Text("Guestpass checks ~/.claude.json, Claude Desktop's claude_desktop_config.json, ~/.cursor/mcp.json, and .mcp.json inside saved projects.")
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Refresh") { controller.discoverLocalMcpServers() }
                        .font(.system(size: 11.5))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            } else {
                ForEach(controller.discoveredMcpServers) { srv in
                    Button(action: {
                        selectedMcpServer = srv
                        controller.probeMcpTools(for: srv)
                    }) {
                        HStack {
                            Image(systemName: "puzzlepiece.extension")
                                .foregroundColor(brandAccent)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(srv.name)
                                    .font(.system(size: 13, weight: .medium))
                                Text("\(srv.projectPath ?? srv.source) · \(srv.isStdio ? "stdio" : "HTTP")")
                                    .font(.system(size: 11))
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                        }
                        .padding(8)
                        .background(Color.primary.opacity(0.04))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(11)
        .background(Color.primary.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private func resetProjectForm() {
        editingPreset = nil
        newProjectPath = ""
        newPresetName = ""
        newReadFiles = ""
        newListRoot = true
        newEnvInfo = true
        newCommand = ""
        newGithubRepo = ""
        newGithubPR = ""
        newAllowComments = false
        showAdvancedPresetFields = false
    }

    private func openAddProject() {
        resetProjectForm()
        passOverlay = .addProject
    }

    private func openEditProject(_ item: PresetItem) {
        editingPreset = item
        newProjectPath = item.isNamed ? (item.spec.projectPath ?? "") : item.key
        newPresetName = item.isNamed ? item.key : ""
        newReadFiles = (item.spec.reads ?? []).joined(separator: ", ")
        newListRoot = !(item.spec.lists ?? []).isEmpty
        newEnvInfo = item.spec.envInfo == true
        newCommand = editableCommand(item.spec.command ?? [])
        newGithubRepo = item.spec.github ?? ""
        newGithubPR = item.spec.pr.map(String.init) ?? ""
        newAllowComments = item.spec.allowComments == true
        showAdvancedPresetFields = !(newGithubRepo.isEmpty && newGithubPR.isEmpty && !newAllowComments)
        passOverlay = .addProject
    }

    private func pickProjectFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Select Project"
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, let url = panel.url {
            newProjectPath = url.path
            if editingPreset == nil || newReadFiles.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let detected = ["Cargo.toml", "package.json", "pyproject.toml", "go.mod", "README.md"]
                    .first { FileManager.default.fileExists(atPath: url.appendingPathComponent($0).path) }
                newReadFiles = detected ?? ""
            }
        }
    }

    // MARK: - Tab 2: Devices (Pairing + Local Docker Auto-Pair + Paired Devices)

    @ViewBuilder
    private var devicesTab: some View {
        switch controller.pairState {
        case .idle:
            if controller.isSharing {
                HStack(spacing: 8) {
                    Image(systemName: "pause.circle")
                        .foregroundColor(.secondary)
                    Text("Stop sharing to pair a new agent.")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                    Spacer()
                    Button("Stop & Pair") {
                        controller.stopSessionAndStartPairing()
                    }
                    .font(.system(size: 11.5, weight: .medium))
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
                .padding(10)
                .background(Color.primary.opacity(0.05))
                .clipShape(RoundedRectangle(cornerRadius: 9))
            } else {
                Button(action: { controller.startPairing() }) {
                    HStack {
                        Image(systemName: "plus.circle.fill")
                            .foregroundColor(brandAccent)
                        Text("Pair a Remote VPS or Container")
                            .font(.system(size: 13, weight: .semibold))
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .padding(10)
                    .background(Color.primary.opacity(0.05))
                    .clipShape(RoundedRectangle(cornerRadius: 9))
                }
                .buttonStyle(.plain)
            }

        case .starting:
            VStack(alignment: .leading, spacing: 8) {
                pairOptionsBar
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Opening pairing channel...")
                        .font(.system(size: 12.5))
                        .foregroundColor(.secondary)
                    Spacer()
                    Button("Cancel") { controller.cancelPairing() }
                        .font(.system(size: 11.5))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                }
            }
            .padding(10)
            .background(Color.primary.opacity(0.05))
            .clipShape(RoundedRectangle(cornerRadius: 9))

        case .dockerPairing(let containerName):
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Pairing local container \(containerName)...")
                    .font(.system(size: 12.5))
                    .foregroundColor(.secondary)
                Spacer()
                Button("Cancel") { controller.cancelPairing() }
                    .font(.system(size: 11.5))
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
            }
            .padding(10)
            .background(Color.primary.opacity(0.05))
            .clipShape(RoundedRectangle(cornerRadius: 9))

        case .waiting(let codeOrToken, let isDirect):
            VStack(alignment: .leading, spacing: 8) {
                pairOptionsBar

                if !isDirect {
                    Text(codeOrToken)
                        .font(.system(size: 26, weight: .bold, design: .monospaced))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                        .background(Color.primary.opacity(0.05))
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                }

                Text("Stop MCP clients on the agent machine before running the join command; keep them stopped until installation finishes.")
                    .font(.caption)
                let cmd = controller.joinCommand(for: codeOrToken)
                HStack(spacing: 8) {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.mini)
                        Text("Waiting...")
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    Button(action: {
                        controller.copyToClipboard(cmd)
                        copiedFeedback = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            copiedFeedback = false
                        }
                    }) {
                        Label(copiedFeedback ? "Copied!" : "Copy Join Command", systemImage: copiedFeedback ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 12, weight: .medium))
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(brandAccent)
                    .controlSize(.small)
                }

                DisclosureGroup("Show command") {
                    Text(cmd)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.black.opacity(0.07))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .font(.system(size: 11.5))
                .foregroundColor(.secondary)
            }
            .padding(10)
            .background(Color.primary.opacity(0.05))
            .clipShape(RoundedRectangle(cornerRadius: 9))

        case .confirming(let guestName, let guestKey, let confirmWords):
            VStack(alignment: .leading, spacing: 8) {
                Text("Confirm code matches on \(guestName):")
                    .font(.system(size: 12.5, weight: .medium))
                Text(confirmWords)
                    .font(.system(size: 19, weight: .bold, design: .monospaced))
                    .foregroundColor(.primary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(Color.primary.opacity(0.07))
                    .clipShape(RoundedRectangle(cornerRadius: 7))
                if let guestWords = controller.dockerConfirmWords {
                    Text("Container code: \(guestWords)")
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                    if guestWords != confirmWords {
                        Text("Codes do not match. Decline this pairing.").foregroundColor(.red)
                    }
                } else if !controller.canConfirmPairing {
                    Text("Waiting for the container's confirmation code…").font(.caption)
                }
                Text(guestKey)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if controller.trustedGuests.contains(where: { $0.label == guestName && $0.pubkey != guestKey }) {
                    Text("You already have an agent named \(guestName). Rename one in Agents to tell them apart.")
                        .font(.system(size: 11.5))
                        .foregroundColor(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Button("Decline") { controller.confirmPairing(accept: false) }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    Spacer()
                    Button(action: { controller.confirmPairing(accept: true) }) {
                        Label("Trust \(guestName)", systemImage: "checkmark.shield.fill")
                    }
                    .disabled(!controller.canConfirmPairing)
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .controlSize(.small)
                }
            }
            .padding(10)
            .background(Color.green.opacity(0.08))
            .overlay(
                RoundedRectangle(cornerRadius: 9)
                    .stroke(Color.green.opacity(0.35), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 9))

        case .confirmingHost(let container, let words):
            VStack(alignment: .leading, spacing: 8) {
                Text("Confirm the host on \(container)")
                Text(words).font(.system(.title3, design: .monospaced)).textSelection(.enabled)
                Text("Compare these guest-side words with the host code you just approved. Only continue if they match.").font(.caption)
                HStack {
                    Button("Decline") { controller.confirmDockerHost(accept: false) }
                    Button("Codes match") { controller.confirmDockerHost(accept: true) }
                }
            }
        case .paired(let guestName):
            HStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundColor(.green)
                Text("Paired with \(guestName).")
                    .font(.system(size: 12.5, weight: .medium))
                Spacer()
                Button("Go to Projects") {
                    controller.cancelPairing()
                    controller.selectedTab = .passes
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            .padding(10)
            .background(Color.green.opacity(0.10))
            .clipShape(RoundedRectangle(cornerRadius: 9))

        case .error(let message):
            VStack(alignment: .leading, spacing: 8) {
                pairOptionsBar
                Text(message)
                    .font(.system(size: 12))
                    .foregroundColor(.red)
                HStack {
                    Button("Try Again") { controller.retryPairing() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    Spacer()
                    Button("Close") { controller.cancelPairing() }
                        .font(.system(size: 12))
                        .buttonStyle(.borderless)
                }
            }
            .padding(10)
            .background(Color.red.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 9))
        }

        // Zero-copy-paste 1-click pairing for running local Docker containers
        if !controller.dockerContainers.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("LOCAL DOCKER CONTAINERS")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(.secondary)
                    Spacer()
                    Button(action: { controller.refreshDockerContainers() }) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                }
                .padding(.top, 4)

                ForEach(controller.dockerContainers) { c in
                    HStack(spacing: 8) {
                        Image(systemName: "shippingbox.fill")
                            .font(.system(size: 12))
                            .foregroundColor(.blue)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(c.name)
                                .font(.system(size: 13, weight: .medium))
                            Text(c.image)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        Button(controller.isSharing ? "Stop & Pair" : "Pair") {
                            if controller.isSharing {
                                controller.stopSessionAndPairDockerContainer(c)
                            } else {
                                controller.pairDockerContainer(c)
                            }
                        }
                        .font(.system(size: 11.5, weight: .medium))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .disabled(controller.isWaitingToPair)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 6)
                    .background(Color.primary.opacity(0.04))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
        }

        if !controller.trustedGuests.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("PAIRED AGENTS")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.secondary)
                    .padding(.top, 4)

                let sameNames = duplicateAgentNames
                ForEach(controller.trustedGuests) { guest in
                    HStack(spacing: 8) {
                        Image(systemName: "desktopcomputer")
                            .font(.system(size: 12))
                            .foregroundColor(.secondary)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(guest.label)
                                .font(.system(size: 13, weight: .medium))
                            Text(guest.shortKey)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundColor(.secondary)
                                .help(guest.pubkey)
                            if sameNames.contains(guest.label) {
                                Text("Same name as another agent: rename one")
                                    .font(.system(size: 10.5))
                                    .foregroundColor(.orange)
                            }
                        }
                        Spacer()
                        Button(action: { renameAgent(guest) }) {
                            Image(systemName: "pencil")
                                .font(.system(size: 11.5))
                                .foregroundColor(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .help("Rename this agent")
                        .accessibilityLabel("Rename \(guest.label)")
                        Button(action: {
                            let hasAccess = controller.sessionState?.grants.contains {
                                $0.active && $0.grant.holder == guest.pubkey
                            } == true
                            if confirm(
                                "Forget \(guest.label)?",
                                hasAccess
                                    ? "This Mac will refuse its new requests until you pair it again. The access it has now continues: use End Access in Activity, or Stop Sharing, to end it."
                                    : "This Mac will refuse its requests until you pair it again.",
                                action: "Forget"
                            ) {
                                controller.removeTrustedGuest(guest)
                            }
                        }) {
                            Image(systemName: "trash")
                                .font(.system(size: 11.5))
                                .foregroundColor(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .help("Forget this agent")
                        .accessibilityLabel("Forget \(guest.label)")
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 6)
                    .background(Color.primary.opacity(0.04))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var pairOptionsBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Picker("", selection: $controller.useDirectPairing) {
                    Text("6-Digit").tag(false)
                    Text("Direct").tag(true)
                }
                .pickerStyle(.segmented)
                .controlSize(.mini)
                .disabled(controller.isWaitingToPair)
                .onChange(of: controller.useDirectPairing) { _, _ in
                    controller.startPairing()
                }
                Spacer()
                Button("Close") { controller.cancelPairing() }
                    .font(.system(size: 11.5))
                    .buttonStyle(.borderless)
            }
            Picker("", selection: $controller.selectedClient) {
                ForEach(ClientFlag.allCases) { flag in
                    Text(flag.title).tag(flag)
                }
            }
            .pickerStyle(.segmented)
            .controlSize(.small)
        }
    }

    // MARK: - Tab 3: Activity, Receipts & Settings

    @ViewBuilder
    private var activityTab: some View {
        if let state = controller.sessionState {
            ForEach(state.grants.filter { $0.active }) { env in
                HStack {
                    Circle().fill(Color.green).frame(width: 6, height: 6)
                    Text(env.grant.displayName)
                        .font(.system(size: 13, weight: .medium))
                    Spacer()
                    Button("End Access") { controller.revokeGrant(env.grant) }
                        .font(.system(size: 11.5))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(Color.green.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            activityListCard(title: "ACTIVITY", lines: state.activityLines)
        } else if !controller.lastSessionActivity.isEmpty {
            let title = controller.lastSessionLabel.map { "LAST SESSION · \($0.uppercased())" } ?? "LAST SESSION ACTIVITY"
            activityListCard(title: title, lines: controller.lastSessionActivity)
        } else {
            Text("Nothing is shared right now. Turn on a project in Projects to see its calls here.")
                .font(.system(size: 12.5))
                .foregroundColor(.secondary)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04))
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }

        if controller.lastReceiptPath != nil {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Session record", systemImage: "checkmark.seal.fill")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundColor(.green)
                    Spacer()
                    Button("Show in Finder") { controller.revealLastReceipt() }
                        .font(.system(size: 11.5))
                        .buttonStyle(.borderless)
                    if controller.lastRootKey != nil {
                        Button("Verify") { controller.verifyLastReceipt() }
                            .font(.system(size: 11.5, weight: .medium))
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                    }
                }
                if let output = controller.receiptVerificationOutput {
                    Text(output)
                        .font(.system(size: 12.5))
                        .fixedSize(horizontal: false, vertical: true)
                    if let details = controller.receiptVerificationDetails, !details.isEmpty {
                        DisclosureGroup("Details") {
                            Text(details)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.secondary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                    }
                }
            }
            .padding(10)
            .background(Color.primary.opacity(0.04))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }

    }

    // MARK: - Deep-linked Web Request Banner (`guestpass://answer?link=...`)

    private func webRequestBanner(_ link: String) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Image(systemName: "envelope.open.fill")
                    .foregroundColor(brandAccent)
                Text("Answer guestpass request")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Button(action: { controller.incomingWebRequestLink = nil }) {
                    Image(systemName: "xmark").font(.system(size: 10.5))
                }
                .buttonStyle(.borderless)
            }
            Text(link)
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            HStack {
                Spacer()
                Button("Choose Project & Open Dashboard") {
                    let panel = NSOpenPanel()
                    panel.canChooseFiles = false
                    panel.canChooseDirectories = true
                    panel.prompt = "Share This Project"
                    NSApp.activate(ignoringOtherApps: true)
                    if panel.runModal() == .OK, let url = panel.url {
                        controller.answerWebRequest(projectPath: url.path)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(brandAccent)
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(brandAccent.opacity(0.1))
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .stroke(brandAccent.opacity(0.35), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 9))
    }

    // MARK: - Approvals Banner

    @ViewBuilder
    private var approvalsSection: some View {
        if let state = controller.sessionState {
            VStack(alignment: .leading, spacing: 8) {
                if let req = state.request, req.isWaiting {
                    let namedCount = req.namedItems?.count ?? 0
                    VStack(alignment: .leading, spacing: 7) {
                        HStack {
                            Image(systemName: "envelope.badge.shield.half.filled")
                                .foregroundColor(.orange)
                            Text(req.trustedLabel.map { "Trusted: \($0) requested a pass" } ?? "Unverified name: \(req.displayName) requested a pass")
                                .font(.system(size: 13, weight: .semibold))
                            Spacer()
                        }
                        Text(req.holder)
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        if req.trustedLabel == nil {
                            Text("Compare this full key with the requester over a trusted channel before approving.")
                                .font(.caption)
                        }
                        if let want = req.want, !want.isEmpty {
                            Text(want)
                                .font(.system(size: 11.5))
                                .foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if req.undelivered == true {
                            Text("Delivery failed: retry or check the dashboard")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.orange)
                        } else if req.hasExplicitItems {
                            Text("\(namedCount) named item\(namedCount == 1 ? "" : "s")")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.secondary)
                        } else {
                            Text("Pick files in the dashboard before approving")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                        HStack(spacing: 6) {
                            Button("Deny") { controller.denyRequest() }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            if req.hasExplicitItems {
                                Button("Dashboard") { controller.openLocalDashboard() }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .help("Review or change items in the local browser dashboard")
                                Spacer()
                                Button(action: { controller.fulfilRequest(req) }) {
                                    Label(
                                        controller.requireTouchID
                                            ? "Touch ID"
                                            : (req.undelivered == true ? "Retry" : "Approve"),
                                        systemImage: controller.requireTouchID ? "touchid" : "checkmark"
                                    )
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.green)
                                .controlSize(.small)
                            } else {
                                Spacer()
                                Button(action: { controller.openLocalDashboard() }) {
                                    Label("Choose in Dashboard", systemImage: "safari")
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.green)
                                .controlSize(.small)
                            }
                        }
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.11))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .stroke(Color.orange.opacity(0.35), lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 9))
                }

                ForEach(state.pending) { guest in
                    VStack(alignment: .leading, spacing: 7) {
                        HStack {
                            Image(systemName: "hand.raised.fill")
                                .foregroundColor(.orange)
                            Text(pendingTitle(guest))
                                .font(.system(size: 13, weight: .semibold))
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer()
                        }
                        if let asked = guest.askedFor, !asked.isEmpty {
                            Text("\u{201C}\(asked)\u{201D}")
                                .font(.system(size: 12))
                                .italic()
                                .foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        let byId = state.itemsById
                        let offered = (guest.items ?? []).compactMap { byId[$0]?.label }
                        if !offered.isEmpty {
                            VStack(alignment: .leading, spacing: 3) {
                                ForEach(Array(offered.prefix(6).enumerated()), id: \.offset) { _, label in
                                    offeredRow(label)
                                }
                                // Approve gives every item, so the rest stay one click away.
                                if offered.count > 6 {
                                    DisclosureGroup("\(offered.count - 6) more") {
                                        VStack(alignment: .leading, spacing: 3) {
                                            ForEach(Array(offered.dropFirst(6).enumerated()), id: \.offset) { _, label in
                                                offeredRow(label)
                                            }
                                        }
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                    }
                                    .font(.system(size: 12))
                                }
                            }
                        }
                        // Labels are not unique, even for paired agents. Keep
                        // the full key available before every approval.
                        Text(guest.holder)
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        if guest.trustedLabel == nil {
                            Text("Not a paired agent. Approve only if this key matches theirs.")
                                .font(.caption)
                        }
                        HStack(spacing: 8) {
                            Button("Deny") { controller.denyPending(guest) }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            Spacer()
                            Button(action: { controller.approvePending(guest) }) {
                                Label(
                                    controller.requireTouchID ? "Touch ID" : "Approve",
                                    systemImage: controller.requireTouchID ? "touchid" : "checkmark"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.green)
                            .controlSize(.small)
                        }
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.11))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .stroke(Color.orange.opacity(0.35), lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 9))
                }

                ForEach(state.asking) { call in
                    VStack(alignment: .leading, spacing: 7) {
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "lock.shield.fill")
                                .foregroundColor(brandAccent)
                            Text("\(call.name) · \(state.toolLabel(for: call))")
                                .font(.system(size: 13, weight: .semibold))
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer()
                        }
                        ScrollView(.horizontal, showsIndicators: false) {
                            Text(call.prettyArguments)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(6)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.black.opacity(0.08))
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                        HStack(spacing: 8) {
                            Button("Deny") { controller.denyCall(call) }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            Spacer()
                            Button(action: { controller.approveCall(call) }) {
                                Label(
                                    controller.requireTouchID ? "Touch ID" : "Approve Call",
                                    systemImage: controller.requireTouchID ? "touchid" : "checkmark"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(brandAccent)
                            .controlSize(.small)
                        }
                    }
                    .padding(10)
                    .background(brandAccent.opacity(0.09))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .stroke(brandAccent.opacity(0.35), lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 9))
                }
            }
        }
    }

    private func activityListCard(title: String, lines: [ActivityEntry]) -> some View {
        let visible = showAllActivity ? lines : Array(lines.prefix(12))
        return VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(title)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                Spacer()
                if lines.count > 12 {
                    Button(showAllActivity ? "Show less" : "Show all (\(lines.count))") {
                        showAllActivity.toggle()
                    }
                    .font(.system(size: 11))
                    .buttonStyle(.borderless)
                }
            }
            ForEach(visible) { row in
                HStack(spacing: 6) {
                    Text(row.time)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(.secondary)
                    Circle()
                        .fill(row.warning ? Color.orange : Color.green)
                        .frame(width: 5, height: 5)
                    Text(row.text)
                        .font(.system(size: 12))
                        .foregroundColor(.primary)
                        .lineLimit(2)
                    Spacer()
                }
            }
        }
        .padding(9)
        .background(Color.primary.opacity(0.04))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Error Banner & Footer

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(.orange)
                .font(.system(size: 12.5))
            Text(message)
                .font(.system(size: 12))
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button(action: { controller.sessionError = nil }) {
                Image(systemName: "xmark").font(.system(size: 10.5))
            }
            .buttonStyle(.borderless)
        }
        .padding(8)
        .background(Color.orange.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Helpers

    private func formField<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundColor(.secondary)
            content()
        }
    }

    /// Agent names held by more than one key.
    private var duplicateAgentNames: Set<String> {
        var seen: [String: Int] = [:]
        for guest in controller.trustedGuests { seen[guest.label, default: 0] += 1 }
        return Set(seen.filter { $0.value > 1 }.keys)
    }

    /// Asks before a destructive action; true when the person confirms.
    private func confirm(_ title: String, _ message: String, action: String) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: action).hasDestructiveAction = true
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func renameAgent(_ guest: TrustedGuest) {
        let alert = NSAlert()
        alert.messageText = "Rename \(guest.label)"
        alert.informativeText = "The name this Mac shows for the agent with key \(guest.shortKey)."
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
        field.stringValue = guest.label
        alert.accessoryView = field
        alert.addButton(withTitle: "Rename")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let name = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != guest.label else { return }
        controller.renameTrustedGuest(guest, to: name)
    }

    private var footerBar: some View {
        HStack {
            Button(action: {
                if let url = URL(string: "https://guest.tenuo.ai/guides") {
                    NSWorkspace.shared.open(url)
                }
            }) {
                Text("Guides")
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
            }
            .buttonStyle(.borderless)
            .help("Open the guestpass guides at guest.tenuo.ai")

            Spacer()

            SettingsLink {
                Image(systemName: "gearshape")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
            }
            .buttonStyle(.borderless)
            .help("Settings")
            .accessibilityLabel("Settings")

            Text("⌃⌥⌘G")
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(.secondary.opacity(0.75))

            Button("Quit") {
                controller.cleanupBeforeQuit()
                NSApp.terminate(nil)
            }
            .font(.system(size: 12))
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}

private struct FlowPills: View {
    let pills: [String]
    var body: some View {
        HStack(spacing: 4) {
            ForEach(pills.prefix(4), id: \.self) { pill in
                Text(pill)
                    .font(.system(size: 10.5, design: .monospaced))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.07))
                    .clipShape(Capsule())
            }
        }
    }
}


/// The app's settings, in the standard Settings window (⌘,).
struct SettingsView: View {
    @ObservedObject var controller: GuestpassController

    var body: some View {
        Form {
            Toggle("Require Touch ID or password to approve", isOn: $controller.requireTouchID)
            LabeledContent("Show Guestpass", value: "⌃⌥⌘G")
            LabeledContent("Command-line tool", value: controller.binaryVersion)
            LabeledContent("Terminal PATH") {
                HStack(spacing: 8) {
                    Text(controller.cliPathStatus)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if controller.cliPathLocation == nil, controller.bundledBinaryPath != nil {
                        Button("Install CLI") {
                            controller.installCliToPath()
                        }
                        .controlSize(.small)
                    }
                }
            }
            if let message = controller.cliInstallMessage {
                Text(message)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        .frame(width: 420)
        .fixedSize()
        .onAppear {
            controller.refreshCliPathStatus()
        }
    }
}
