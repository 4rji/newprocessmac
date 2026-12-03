import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

enum Tab: String { case processes, events, research }

@main
struct NewProcessApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var monitor = Monitor()

    @AppStorage("tab") private var tab = Tab.processes
    @AppStorage("tableFontSize") private var fontSize = 13.0

    var body: some Scene {
        Window("NewProcess", id: "main") {
            ContentView(tab: $tab, fontSize: fontSize)
                .environmentObject(monitor)
                .frame(minWidth: 900, minHeight: 500)
                .onAppear {
                    monitor.start()
                    NSApp.activate(ignoringOtherApps: true)
                }
        }
        .defaultSize(width: 1100, height: 650)
        .commands {
            CommandGroup(before: .toolbar) {
                Button("Processes") { tab = .processes }.keyboardShortcut("1")
                Button("Events") { tab = .events }.keyboardShortcut("2")
                Button("Research") { tab = .research }.keyboardShortcut("3")
                Divider()
                Button("Increase Text Size") { fontSize += 1 }
                    .keyboardShortcut("+")
                    .disabled(fontSize >= 24)
                Button("Decrease Text Size") { fontSize -= 1 }
                    .keyboardShortcut("-")
                    .disabled(fontSize <= 9)
                Divider()
            }
        }
    }
}
