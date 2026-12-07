import AppKit
import Combine
import SwiftUI

@main
struct MontereyApp {
    @MainActor
    static func main() {
        let app = NSApplication.shared
        let delegate = MontereyAppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }
}

@MainActor
private final class MontereyAppDelegate: AppDelegate {
    private let vpn = VPNModel()
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 890, height: 680),
                                  styleMask: [.titled, .closable, .miniaturizable, .resizable],
                                  backing: .buffered, defer: false)
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let popover = NSPopover()
    private var observation: AnyCancellable?
    private var menuLanguage: AppLanguage?

    func applicationDidFinishLaunching(_ notification: Notification) {
        model = vpn
        window.title = "SSTP VPN"
        window.isReleasedWhenClosed = false
        window.contentMinSize = NSSize(width: 760, height: 530)
        window.contentViewController = NSHostingController(rootView: VPNWindow(model: vpn))
        window.center()

        popover.behavior = .transient
        popover.contentViewController = NSHostingController(rootView: TunnelMenu(model: vpn) { [weak self] in
            self?.showWindow()
        })
        statusItem.button?.target = self
        statusItem.button?.action = #selector(togglePopover)
        observation = vpn.$state.combineLatest(vpn.$theme, vpn.$languageOverride)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.refreshPresentation()
            }
        refreshPresentation()
        showWindow()
    }

    func applicationDidBecomeActive(_ notification: Notification) { vpn.refreshEngine() }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { showWindow() }
        return true
    }

    private func showWindow() {
        popover.performClose(nil)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func togglePopover() {
        guard let button = statusItem.button else { return }
        if popover.isShown { popover.performClose(nil) }
        else { popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY) }
    }

    private func refreshPresentation() {
        let appearance: NSAppearance?
        switch vpn.theme {
        case .system: appearance = nil
        case .light: appearance = NSAppearance(named: .aqua)
        case .dark: appearance = NSAppearance(named: .darkAqua)
        }
        window.appearance = appearance
        popover.appearance = appearance
        let title = "SSTP VPN · \(vpn.state.label)"
        let icon = NSImage(systemSymbolName: vpn.state.symbol, accessibilityDescription: title)
            ?? NSImage(systemSymbolName: "shield", accessibilityDescription: title)
        icon?.isTemplate = true
        statusItem.button?.image = icon
        statusItem.button?.toolTip = title
        statusItem.button?.setAccessibilityLabel(title)
        let language = L10n.language
        if menuLanguage != language {
            installMenus()
            menuLanguage = language
        }
    }

    private func installMenus() {
        let menu = NSMenu()
        let application = NSMenu(title: "SSTP VPN")
        application.addItem(withTitle: L("Выйти"), action: #selector(NSApp.terminate(_:)), keyEquivalent: "q")
        let edit = NSMenu(title: L("Правка"))
        edit.addItem(withTitle: L("Отменить действие"), action: Selector(("undo:")), keyEquivalent: "z")
        let redo = edit.addItem(withTitle: L("Повторить действие"), action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        edit.addItem(.separator())
        edit.addItem(withTitle: L("Вырезать"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: L("Скопировать"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: L("Вставить"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: L("Выделить всё"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let windowMenu = NSMenu(title: L("Окно"))
        windowMenu.addItem(withTitle: L("Закрыть окно"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        for submenu in [application, edit, windowMenu] {
            let item = NSMenuItem(title: submenu.title, action: nil, keyEquivalent: "")
            item.submenu = submenu
            menu.addItem(item)
        }
        NSApp.mainMenu = menu
        NSApp.windowsMenu = windowMenu
    }
}
