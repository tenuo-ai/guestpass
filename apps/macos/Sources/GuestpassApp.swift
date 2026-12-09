import AppKit
import SwiftUI
import UserNotifications

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    weak var controller: GuestpassController?
    var openMainWindow: (() -> Void)?
    private var hotKey: GlobalHotKey?
    private var sigtermSource: DispatchSourceSignal?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        if Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().delegate = self
        }
        signal(SIGTERM, SIG_IGN)
        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        term.setEventHandler { [weak self] in
            MainActor.assumeIsolated {
                self?.controller?.cleanupBeforeQuit()
            }
            NSApp.terminate(nil)
        }
        term.resume()
        sigtermSource = term
        hotKey = GlobalHotKey { [weak self] in
            self?.bringToFront()
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        Task { @MainActor [weak self] in
            self?.bringToFront()
        }
        completionHandler()
    }

    @MainActor
    func bringToFront() {
        NSApp.activate(ignoringOtherApps: true)
        // The Guestpass window (scene id "main"), never Settings, which
        // can also become main once it has been opened.
        let windows = NSApp.windows.filter { $0.canBecomeMain }
        let main = windows.first { $0.identifier?.rawValue.hasPrefix("main") == true }
            ?? windows.first { $0.identifier?.rawValue.localizedCaseInsensitiveContains("settings") != true }
        if let main, main.isVisible {
            main.makeKeyAndOrderFront(nil)
        } else if let openMainWindow {
            openMainWindow()
        } else {
            main?.makeKeyAndOrderFront(nil)
        }
        controller?.hotkeyFocusTick += 1
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated {
            controller?.cleanupBeforeQuit()
        }
    }
}

private struct SceneRootView: View {
    @ObservedObject var controller: GuestpassController
    let appDelegate: AppDelegate
    let activateOnAppear: Bool
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        PopoverView(controller: controller)
            .onAppear {
                appDelegate.controller = controller
                appDelegate.openMainWindow = { openWindow(id: "main") }
                if activateOnAppear {
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
    }
}

@main
struct GuestpassApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var controller = GuestpassController()

    var body: some Scene {
        Window("Guestpass", id: "main") {
            SceneRootView(controller: controller, appDelegate: appDelegate, activateOnAppear: true)
                .onOpenURL { url in
                    controller.handleDeepLink(url)
                    appDelegate.bringToFront()
                }
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        MenuBarExtra {
            SceneRootView(controller: controller, appDelegate: appDelegate, activateOnAppear: false)
        } label: {
            HStack(spacing: 4) {
                if controller.pendingApprovalCount > 0 {
                    Image(systemName: "bell.badge.fill")
                } else {
                    Image(nsImage: makeMenuBarBoardingPassImage(active: controller.isSharing))
                }
                if let text = controller.menuBarLabelText {
                    Text(text)
                        .monospacedDigit()
                }
            }
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView(controller: controller)
        }
    }
}

