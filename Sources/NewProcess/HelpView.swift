import SwiftUI

private struct Entry: View {
    let icon: String?
    let title: String
    let text: String
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon ?? "circle.fill")
                .frame(width: 22)
                .foregroundStyle(icon == nil ? .clear : .accentColor)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).bold()
                Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct Section_: View {
    let title: String
    let content: [Entry]
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.title3.bold()).padding(.top, 6)
            ForEach(0..<content.count, id: \.self) { content[$0] }
        }
    }
}

struct HelpView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("NewProcess Help").font(.largeTitle.bold())
                    Text("NewProcess watches every process on this Mac once per second, shows what starts and what ends, and writes everything to a log file. It is the app version of the newprocessMac script.")
                        .fixedSize(horizontal: false, vertical: true)

                    Text("Use ⌘+ or ⌘− to adjust the text size in all three tables.")

                    Section_(title: "The three views", content: [
                        Entry(icon: "list.bullet", title: "Processes (⌘1)",
                              text: "The live list of what is running right now. New processes show NEW in green for a few seconds. Processes that ended stay listed as ENDED (orange) for 5 minutes, then disappear. Click a column header to sort. Newest first is the default."),
                        Entry(icon: "clock.arrow.circlepath", title: "Events (⌘2)",
                              text: "The history of this session, newest on top: one line each time a process STARTED (green) or ENDED (orange). Use it to see short-lived processes that already left the Processes list. It keeps the last 5000 events. The full history is in the log file."),
                        Entry(icon: "doc.text.magnifyingglass", title: "Research (⌘3)",
                              text: "Searches the log file, so you can look back at everything NewProcess recorded, including days ago and other sessions. Type in the search box: the text must appear as typed, in any part of the line (pid:123, ppid:123 and user:root match those fields exactly and can be combined with text), or switch on Regex for one regular expression. Narrow by event (START, END, KILL, HIDDEN, SCAN, MONITOR) and by time. Results show newest first, up to 5000, and update as you type. Right-click a row to copy it or to search its PID, parent or user. Under the search row, the Hide buttons work like grep -v: each one removes a kind of noise from the results (Apple system programs, Spotlight, XPC services, app helpers, shells, basic tools such as sleep and awk, or everything run by root). Type a word in the Hide box and press Return to hide every line that contains it, or right-click a row and choose Hide This Program. Click a hidden word to show it again, Show all to clear everything. The Apple button goes by where the program runs from (/System, /usr/bin, ...), not by its signature. Hiding only changes what you see here, never the log file. Live (on by default) follows the log: new lines appear within a second and go through the same search and Hide filters; switch it off to freeze the list while you read. Reload reads the file again; Open log file… searches another log, such as /var/log/newprocess.log (needs sudo to read)."),
                    ])

                    Section_(title: "Toolbar buttons", content: [
                        Entry(icon: "pause.fill", title: "Pause / Resume",
                              text: "Stops or restarts monitoring. While paused nothing is detected and nothing is logged. What starts during the pause appears as NEW after Resume."),
                        Entry(icon: "xmark.bin", title: "Show ended",
                              text: "Show or hide the ENDED rows in Processes. Ended processes are always logged, whatever you see."),
                        Entry(icon: "apple.logo", title: "Hide Apple",
                              text: "Hides processes whose program file is signed by Apple itself (macOS system software), so third-party and unsigned programs stand out. It checks the signature, not the folder. It only changes what you see: hidden processes are still monitored and logged. Note: a script run by an Apple program such as /bin/bash or /usr/bin/python3 is hidden too, because the program running is Apple's."),
                        Entry(icon: "eye.slash", title: "Scan hidden",
                              text: "Asks the kernel about every PID from 1 to 99999 and compares the answers with the process list. A PID that exists but is not listed is hidden from tools such as Activity Monitor, which is what rootkits do. Takes about a second. A hit can be a false positive: check it with ps -p PID and lsof -p PID. Results go to the log as HIDDEN."),
                        Entry(icon: "trash", title: "Clear",
                              text: "In Processes: removes the ENDED rows. In Events: empties the event list. Not available in Research. The log file is never touched."),
                        Entry(icon: "folder", title: "Logs",
                              text: "Opens Finder on the folder that holds the log file, with the file selected. The path is also shown at the bottom right. Starts, ends and kills are all recorded there. Run the app as root to log to /var/log/newprocess.log; otherwise it uses ~/Library/Logs/newprocess.log. The file is private (mode 600) because command lines can contain secrets."),
                        Entry(icon: "questionmark.circle", title: "Help (?)", text: "Shows this page. Shortcut: Command-?."),
                        Entry(icon: "magnifyingglass", title: "Filter box",
                              text: "Type part of a PID, user name or command to narrow both views."),
                    ])

                    Section_(title: "Right-click a process (or double-click for Details)", content: [
                        Entry(icon: "info.circle", title: "Details…",
                              text: "Executable path and who signed it (read from the kernel, so a process cannot fake it as it can fake its name), working directory, parent chain, children and network sockets. The details window also has Locate Binary, Terminate and Kill."),
                        Entry(icon: "magnifyingglass.circle", title: "Locate Binary in Finder",
                              text: "Selects the program file of the process in Finder. Reveal App Bundle selects the .app that contains it. Open Binary Folder in Terminal opens its folder in Terminal."),
                        Entry(icon: "doc.on.doc", title: "Copy PID / Command / Binary Path", text: "Copies the value to the clipboard. With several rows selected it copies all of them."),
                        Entry(icon: "stop.circle", title: "Terminate (TERM)",
                              text: "Asks the process to exit and clean up. It may refuse or ignore it. Asks you to confirm first."),
                        Entry(icon: "xmark.octagon", title: "Kill (KILL)",
                              text: "Forces the process to end at once. It cannot be ignored and the process gets no chance to save data. Asks you to confirm first. Before sending, the app checks that the PID still belongs to the same process. For processes of other users it offers to retry as administrator."),
                        Entry(icon: "pause.circle", title: "Suspend (STOP) / Resume (CONT)",
                              text: "Freezes a process without ending it, and wakes it up again."),
                    ])

                    Section_(title: "Colors", content: [
                        Entry(icon: nil, title: "Green row / NEW", text: "Started in the last few seconds."),
                        Entry(icon: nil, title: "Orange row / ENDED", text: "No longer running."),
                        Entry(icon: nil, title: "User in red", text: "The process runs as root. Green user: any other user."),
                    ])

                    Section_(title: "Limits", content: [
                        Entry(icon: "exclamationmark.triangle", title: "Polling, not tracing",
                              text: "The list is read once per second, so a process that starts and ends between two reads is not detected. Details for processes of other users (working directory, sockets, command line) need root: start the app with sudo."),
                        Entry(icon: "checkmark.shield", title: "Review before sharing",
                              text: "Everything shown and logged is raw system data. Review it before sharing it outside your team: command lines can contain secrets."),
                    ])
                }
                .padding(24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            HStack {
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction).keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(width: 700, height: 680)
    }
}
