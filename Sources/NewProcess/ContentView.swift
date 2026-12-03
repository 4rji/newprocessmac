import SwiftUI

private let timeFmt: DateFormatter = {
    let f = DateFormatter()
    f.dateFormat = "HH:mm:ss"
    return f
}()
private let startFmt: DateFormatter = {
    let f = DateFormatter()
    f.dateFormat = "MMM d HH:mm:ss"
    return f
}()

struct ContentView: View {
    @EnvironmentObject var monitor: Monitor
    @Binding var tab: Tab
    let fontSize: CGFloat
    @State private var selection = Set<String>()
    @State private var eventSelection = Set<UUID>()
    @State private var sortOrder = [KeyPathComparator(\Row.started, order: .reverse)]
    @State private var search = ""
    @State private var researchQuery = ""
    @AppStorage("showEnded") private var showEnded = true
    @AppStorage("hideApple") private var hideApple = false
    @State private var showHelp = false
    @State private var detailsFor: ProcInfo?

    private func matches(_ p: ProcInfo) -> Bool {
        if hideApple && p.isApple { return false }
        return search.isEmpty || String(p.pid).contains(search)
            || p.user.localizedCaseInsensitiveContains(search)
            || p.command.localizedCaseInsensitiveContains(search)
    }

    private var visibleRows: [Row] {
        monitor.rows
            .filter { (showEnded || $0.state != .ended) && matches($0.info) }
            .sorted(using: sortOrder)
    }

    private var visibleEvents: [Event] { monitor.events.filter { matches($0.info) } }

    var body: some View {
        VStack(spacing: 0) {
            Group {
                switch tab {
                case .processes: processTable
                case .events: eventTable
                case .research: ResearchView(query: $researchQuery, fontSize: fontSize)
                }
            }
            Divider()
            statusBar
        }
        .searchable(text: tab == .research ? $researchQuery : $search,
                    prompt: tab == .research ? "Search the log: words, pid:123, user:root (or regex)" : "Filter by PID, user or command")
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Picker("View", selection: $tab) {
                    Text("Processes").tag(Tab.processes)
                    Text("Events").tag(Tab.events)
                    Text("Research").tag(Tab.research)
                }
                .pickerStyle(.segmented)
                .frame(width: 290)
            }
            ToolbarItemGroup {
                Toggle(isOn: $monitor.paused) {
                    Label(monitor.paused ? "Resume" : "Pause", systemImage: monitor.paused ? "play.fill" : "pause.fill")
                }
                .toggleStyle(PillToggleStyle())
                .help(monitor.paused ? "Resume monitoring" : "Pause monitoring")

                Toggle(isOn: $showEnded) { Label("Show ended", systemImage: "xmark.bin") }
                    .toggleStyle(PillToggleStyle())
                    .help("Show terminated processes")

                Toggle(isOn: $hideApple) { Label("Hide Apple", systemImage: "apple.logo") }
                    .toggleStyle(PillToggleStyle())
                    .help("Hide processes whose binary is signed by Apple (macOS system software)")

                Button { monitor.scanHidden() } label: { Label("Scan hidden", systemImage: "eye.slash") }
                    .disabled(monitor.scanning)
                    .help("Scan PIDs 1-99999 for processes hidden from the process list")

                Button {
                    if tab == .events { monitor.clearEvents() } else { monitor.clearEnded() }
                } label: { Label("Clear", systemImage: "trash") }
                    .disabled(tab == .research)
                    .help(tab == .events ? "Clear events" : "Clear ended processes")

                Button {
                    if monitor.log.isWorking { Actions.revealLog(monitor.log.path) }
                    else { Actions.message("No log file", "NewProcess could not open a log file.", style: .warning) }
                } label: { Label("Logs", systemImage: "folder") }
                    .help("Open the folder that holds the log file")

                Button { showHelp = true } label: { Label("Help", systemImage: "questionmark.circle") }
                    .keyboardShortcut("?", modifiers: .command)
                    .help("What every button does")
            }
            // Text next to each icon: icon-only toolbar buttons are too easy to miss.
        }
        .labelStyle(.titleAndIcon)
        .sheet(isPresented: $showHelp) { HelpView() }
        .sheet(item: $detailsFor) { p in DetailsView(proc: p).environmentObject(monitor) }
    }

    // MARK: processes

    private var processTable: some View {
        Table(visibleRows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("", sortUsing: KeyPathComparator(\Row.stateRank)) { r in
                StateBadge(state: r.state, fontSize: fontSize - 2)
            }.width(48 * fontSize / 13)
            TableColumn("PID", sortUsing: KeyPathComparator(\Row.pid)) { r in
                Text(String(r.pid)).monospacedDigit().foregroundStyle(tint(r))
            }.width(min: 50, ideal: 62, max: 90)
            TableColumn("PPID", sortUsing: KeyPathComparator(\Row.ppid)) { r in
                Text(String(r.ppid)).monospacedDigit().foregroundStyle(.secondary)
            }.width(min: 50, ideal: 62, max: 90)
            TableColumn("User", sortUsing: KeyPathComparator(\Row.user)) { r in
                Text(r.user).foregroundStyle(r.user == "root" ? Color.red : Color.green)
            }.width(min: 60, ideal: 90, max: 160)
            TableColumn("Started", sortUsing: KeyPathComparator(\Row.started)) { r in
                Text(startFmt.string(from: r.started)).foregroundStyle(.secondary)
            }.width(min: 100, ideal: 120, max: 160)
            TableColumn("Command", sortUsing: KeyPathComparator(\Row.command)) { r in
                Text(r.command)
                    .lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(tint(r))
                    .help(r.command)
            }
        }
        .font(.system(size: fontSize))
        .contextMenu(forSelectionType: String.self) { ids in
            let picked = monitor.rows.filter { ids.contains($0.id) }
            if !picked.isEmpty {
                ProcessMenu(procs: picked.map(\.info), ended: picked.contains { $0.state == .ended }) { detailsFor = $0 }
            }
        } primaryAction: { ids in
            if let r = monitor.rows.first(where: { ids.contains($0.id) }) { detailsFor = r.info }
        }
    }

    private func tint(_ r: Row) -> Color {
        switch r.state {
        case .new: return .green
        case .ended: return .orange
        case .running: return .primary
        }
    }

    // MARK: events

    private var eventTable: some View {
        Table(visibleEvents, selection: $eventSelection) {
            TableColumn("Time") { e in Text(timeFmt.string(from: e.time)).monospacedDigit().foregroundStyle(.secondary) }
                .width(70 * fontSize / 13)
            TableColumn("Event") { e in
                Text(e.kind == .start ? "+ START" : "- END")
                    .bold().foregroundStyle(e.kind == .start ? Color.green : Color.orange)
            }.width(70 * fontSize / 13)
            TableColumn("PID") { e in Text(String(e.info.pid)).monospacedDigit() }.width(min: 50, ideal: 62, max: 90)
            TableColumn("PPID") { e in Text(String(e.info.ppid)).monospacedDigit().foregroundStyle(.secondary) }
                .width(min: 50, ideal: 62, max: 90)
            TableColumn("User") { e in
                Text(e.info.user).foregroundStyle(e.info.user == "root" ? Color.red : Color.green)
            }.width(min: 60, ideal: 90, max: 160)
            TableColumn("Command") { e in
                Text(e.info.command).lineLimit(1).truncationMode(.middle).help(e.info.command)
            }
        }
        .font(.system(size: fontSize))
        .contextMenu(forSelectionType: UUID.self) { ids in
            let picked = monitor.events.filter { ids.contains($0.id) }
            if !picked.isEmpty {
                ProcessMenu(procs: picked.map(\.info), ended: false) { detailsFor = $0 }
            }
        } primaryAction: { ids in
            if let e = monitor.events.first(where: { ids.contains($0.id) }) { detailsFor = e.info }
        }
    }

    // MARK: status

    private var statusBar: some View {
        HStack(spacing: 12) {
            Text("\(monitor.rows.filter { $0.state != .ended }.count) running")
            if hideApple {
                Text("\(monitor.rows.filter { $0.state != .ended && $0.info.isApple }.count) Apple hidden")
            }
            Text("\(monitor.events.count) events")
            if monitor.paused { Text("PAUSED").foregroundStyle(.orange).bold() }
            if !monitor.scanSummary.isEmpty {
                Text(monitor.scanSummary).foregroundStyle(monitor.scanSummary.contains("HIDDEN") ? .red : .secondary)
            }
            Spacer()
            if monitor.log.isWorking {
                Button { Actions.revealLog(monitor.log.path) } label: {
                    Text("Log: \(monitor.log.path)").lineLimit(1).truncationMode(.head)
                }
                .buttonStyle(.link)
                .help("Reveal log in Finder")
            } else {
                Text("Cannot write log file").foregroundStyle(.red)
            }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 10).padding(.vertical, 5)
    }
}

private struct StateBadge: View {
    let state: RowState
    let fontSize: CGFloat
    var body: some View {
        switch state {
        case .new: Text("NEW").font(.system(size: fontSize, weight: .bold)).foregroundStyle(.green)
        case .ended: Text("ENDED").font(.system(size: fontSize, weight: .bold)).foregroundStyle(.orange)
        case .running: Text("")
        }
    }
}

/// Right-click menu shared by both tables.
private struct ProcessMenu: View {
    let procs: [ProcInfo]
    let ended: Bool
    let showDetails: (ProcInfo) -> Void
    @EnvironmentObject var monitor: Monitor

    var body: some View {
        let first = procs[0]
        let one = procs.count == 1

        Button("Details…") { showDetails(first) }.disabled(!one)
        Divider()
        Button("Locate Binary in Finder") { Actions.reveal(first) }.disabled(!one)
        if one, first.bundlePath != nil {
            Button("Reveal App Bundle in Finder") { Actions.revealBundle(first) }
        }
        Button("Open Binary Folder in Terminal") { Actions.openFolderInTerminal(first) }.disabled(!one)
        Divider()
        Button("Copy PID") { Actions.copy(procs.map { String($0.pid) }.joined(separator: " ")) }
        Button("Copy Command") { Actions.copy(procs.map(\.command).joined(separator: "\n")) }
        Button("Copy Binary Path") { Actions.copy(procs.map(\.path).joined(separator: "\n")) }
        Divider()
        Button("Terminate (TERM)") { send("TERM") }.disabled(ended)
        Button("Kill (KILL)") { send("KILL") }.disabled(ended)
        Button("Suspend (STOP)") { send("STOP") }.disabled(ended)
        Button("Resume (CONT)") { send("CONT") }.disabled(ended)
    }

    private func send(_ name: String) {
        let log = monitor.log
        Task { await Actions.signal(name, procs, log: log) }
    }
}

struct DetailsView: View {
    let proc: ProcInfo
    @EnvironmentObject var monitor: Monitor
    @Environment(\.dismiss) private var dismiss
    @State private var text = "Loading…"

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("\(proc.name)  (PID \(proc.pid))").font(.headline)
            ScrollView {
                Text(text)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
            .background(Color(nsColor: .textBackgroundColor))
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.secondary.opacity(0.3)))

            HStack {
                Button("Locate Binary") { Actions.reveal(proc) }
                Button("Terminate") { send("TERM") }
                Button("Kill", role: .destructive) { send("KILL") }
                Spacer()
                Button("Refresh") { Task { await load() } }
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding()
        .frame(minWidth: 760, minHeight: 520)
        .task { await load() }
    }

    private func load() async {
        let p = proc
        text = await Task.detached { Details.gather(p) }.value
    }

    private func send(_ name: String) {
        let log = monitor.log
        let p = proc
        Task {
            await Actions.signal(name, [p], log: log)
            await load()
        }
    }
}

/// Toolbar toggle: slightly darker/lighter pill when on, nothing when off.
struct PillToggleStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            configuration.label
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background(RoundedRectangle(cornerRadius: 6)
                    .fill(Color.primary.opacity(configuration.isOn ? 0.2 : 0)))
        }
        .buttonStyle(.plain)
    }
}
