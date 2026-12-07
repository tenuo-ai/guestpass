import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var controller: GuestpassController?
    private var hotKey: GlobalHotKey?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        hotKey = GlobalHotKey { [weak self] in
            self?.bringToFront()
        }
    }

    @MainActor
    func bringToFront() {
        NSApp.activate(ignoringOtherApps: true)
        for window in NSApp.windows where window.canBecomeMain {
            window.makeKeyAndOrderFront(nil)
            break
        }
        controller?.hotkeyFocusTick += 1
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated {
            controller?.cleanupBeforeQuit()
        }
    }
}

@main
struct GuestpassApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var controller = GuestpassController()

    var body: some Scene {
        Window("Guestpass", id: "main") {
            PopoverView(controller: controller)
                .onAppear {
                    appDelegate.controller = controller
                    NSApp.activate(ignoringOtherApps: true)
                }
                .onOpenURL { url in
                    controller.handleDeepLink(url)
                }
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        MenuBarExtra {
            PopoverView(controller: controller)
                .onAppear {
                    appDelegate.controller = controller
                }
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
    }
}

