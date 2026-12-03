import SwiftUI

// MARK: - Log model

struct LogEntry: Identifiable {
    let id: Int  // line order in the file
    let time: Date
    let kind: String
    let raw: String
    let lower: String
    let pid: Int32?
    let ppid: Int32?
    let user: String
    let cmd: String      // command line of the process, empty for lines that have none
    let detail: String

    var pidSort: Int32 { pid ?? 0 }
    var ppidSort: Int32 { ppid ?? 0 }
}

enum LogParser {
    /// Value of "key=" at the start of s or after a space, up to the next space.
    private static func value(_ key: String, in s: Substring) -> Substring? {
        var from = s.startIndex
        while let r = s.range(of: key, range: from..<s.endIndex) {
            if r.lowerBound == s.startIndex || s[s.index(before: r.lowerBound)] == " " {
                return s[r.upperBound...].prefix { $0 != " " }
            }
            from = r.upperBound
        }
        return nil
    }

    /// What one read of the log returns.
    struct Chunk {
        var entries: [LogEntry]
        var offset: UInt64   // file position after the last complete line read
        var nextId: Int
        var truncated = false
        var reset = false    // file shrank or rotated: replace everything
    }

    static let maxBytes: UInt64 = 64 << 20

    /// Reads the log (last 64 MB at most). Lines have the form
    /// "2026-12-01 09:37:37 START   pid=1 ppid=2 user=x cmd=...".
    static func read(_ path: String) throws -> Chunk {
        let h = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? h.close() }
        let size = try h.seekToEnd()
        let truncated = size > maxBytes
        var start = truncated ? size - maxBytes : 0
        try h.seek(toOffset: start)
        var data = try h.readToEnd() ?? Data()
        if truncated, let nl = data.firstIndex(of: 0x0A) {  // drop the cut first line
            data = data.subdata(in: (nl + 1)..<data.endIndex)
            start += UInt64(nl + 1)
        }
        var c = consume(data, base: start, startId: 0)
        c.truncated = truncated
        return c
    }

    /// Only what was appended after offset. Used to follow the log live.
    static func readNew(_ path: String, from offset: UInt64, startId: Int) throws -> Chunk {
        let h = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? h.close() }
        let size = try h.seekToEnd()
        if size < offset {
            var c = try read(path)
            c.reset = true
            return c
        }
        guard size > offset else { return Chunk(entries: [], offset: offset, nextId: startId) }
        try h.seek(toOffset: offset)
        return consume(try h.readToEnd() ?? Data(), base: offset, startId: startId)
    }

    /// Parses the complete lines of data. A last line still being written is left for next time.
    private static func consume(_ data: Data, base: UInt64, startId: Int) -> Chunk {
        guard let last = data.lastIndex(of: 0x0A) else { return Chunk(entries: [], offset: base, nextId: startId) }
        let whole = data.subdata(in: data.startIndex..<(last + 1))
        let parsed = parse(String(decoding: whole, as: UTF8.self), startId: startId)
        return Chunk(entries: parsed.entries, offset: base + UInt64(whole.count), nextId: parsed.nextId)
    }

    private static func parse(_ text: String, startId: Int) -> (entries: [LogEntry], nextId: Int) {
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
        fmt.locale = Locale(identifier: "en_US_POSIX")

        var out: [LogEntry] = []
        var n = startId
        text.enumerateLines { line, _ in
            n += 1
            guard line.utf8.count > 20, let t = fmt.date(from: String(line.prefix(19))) else { return }
            let rest = line.dropFirst(20)
            let kind = String(rest.prefix { $0 != " " })
            let body = rest.dropFirst(kind.count).drop { $0 == " " }

            let pid = value("pid=", in: body).flatMap { Int32($0) }
            let ppid = value("ppid=", in: body).flatMap { Int32($0) }
            let user = value("user=", in: body) ?? value("target=", in: body) ?? ""

            let detail: String
            var cmd = ""
            if let r = body.range(of: " cmd=") {
                detail = String(body[r.upperBound...])
                cmd = detail
            } else if kind == "KILL", let r = body.range(of: " target=") {
                // by=.. signal=.. pid=.. result=.. target=USER COMMAND
                let after = body[r.upperBound...]
                cmd = after.firstIndex(of: " ").map { String(after[after.index(after: $0)...]) } ?? ""
                let sig = String(value("signal=", in: body) ?? "")
                let res = String(value("result=", in: body) ?? "")
                detail = "\(sig) \(res): \(cmd)"
            } else {
                detail = String(body)
            }
            out.append(LogEntry(id: n, time: t, kind: kind, raw: line, lower: line.lowercased(),
                                pid: pid, ppid: ppid, user: String(user), cmd: cmd, detail: detail))
        }
        return (out, n)
    }
}

// MARK: - Search

enum TimeWindow: String, CaseIterable, Identifiable {
    case hour = "Last hour", day = "Last 24 hours", week = "Last 7 days", all = "All time"
    var id: String { rawValue }
    var since: Date? {
        switch self {
        case .hour: return Date().addingTimeInterval(-3600)
        case .day: return Date().addingTimeInterval(-86400)
        case .week: return Date().addingTimeInterval(-7 * 86400)
        case .all: return nil
        }
    }
}

/// One-click "grep -v" filters. They look at the command line recorded in the log,
/// so the Apple one goes by program location, not by signature.
enum HidePreset: String, CaseIterable, Identifiable {
    case apple, spotlight, xpc, helpers, shells, utilities, root
    var id: String { rawValue }

    var title: String {
        switch self {
        case .apple: return "Apple system"
        case .spotlight: return "Spotlight"
        case .xpc: return "XPC services"
        case .helpers: return "App helpers"
        case .shells: return "Shells"
        case .utilities: return "Basic tools"
        case .root: return "root"
        }
    }

    var help: String {
        switch self {
        case .apple: return "Hide programs that run from /System, /usr/bin, /usr/sbin, /usr/libexec, /bin, /sbin or /Library/Apple"
        case .spotlight: return "Hide Spotlight indexing (mdworker, mds, corespotlightd)"
        case .xpc: return "Hide XPC services (paths containing .xpc/)"
        case .helpers: return "Hide browser and Electron helper processes (Helper, --type=...)"
        case .shells: return "Hide shell sessions (zsh, bash, sh)"
        case .utilities: return "Hide short command-line tools (sleep, awk, sed, grep, ls, ps, cat, head, tail, ...)"
        case .root: return "Hide everything run by root"
        }
    }

    private static let applePrefixes = ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/"]
    private static let spotlightWords = ["mdworker", "MDSImporterWorker", "mds_stores", "/mds ", "corespotlightd", "spotlightknowledged"]
    private static let shellNames: Set<String> = ["zsh", "-zsh", "bash", "-bash", "sh", "-sh"]
    private static let toolNames: Set<String> = ["sleep", "awk", "sed", "grep", "egrep", "cat", "ls", "ps", "head", "tail", "date",
                                                 "tr", "cut", "sort", "uniq", "wc", "env", "stat", "uname", "sw_vers", "pgrep",
                                                 "lsof", "whoami", "id", "mktemp", "dirname", "basename", "readlink", "which", "diff"]

    func matches(_ e: LogEntry) -> Bool {
        if self == .root { return e.user == "root" }
        guard !e.cmd.isEmpty else { return false }  // only lines that describe a process
        let first = e.cmd.prefix { $0 != " " }
        let name = (String(first) as NSString).lastPathComponent
        switch self {
        case .apple: return Self.applePrefixes.contains { e.cmd.hasPrefix($0) }
        case .spotlight: return Self.spotlightWords.contains { e.cmd.contains($0) }
        case .xpc: return e.cmd.contains(".xpc/")
        case .helpers: return e.cmd.contains("Helper") || e.cmd.contains(" --type=")
        case .shells: return Self.shellNames.contains(name) || Self.shellNames.contains(String(first))
        case .utilities: return Self.toolNames.contains(name)
        case .root: return false
        }
    }
}

enum LogSearch {
    static let cap = 5000
    static let kinds = ["All", "START", "END", "KILL", "HIDDEN", "SCAN", "MONITOR"]
    struct Output { var rows: [LogEntry]; var total: Int; var hidden: Int; var badRegex: Bool }

    /// Plain mode: the text must appear as typed (case-insensitive). pid:N, ppid:N and
    /// user:NAME match those fields exactly. Regex mode: one case-insensitive regex.
    static func run(_ entries: [LogEntry], query: String, kind: String, since: Date?, regex: Bool,
                    hide: [HidePreset] = [], excludes: [String] = []) -> Output {
        let q = query.trimmingCharacters(in: .whitespaces)
        var re: NSRegularExpression?
        var words: [String] = []
        var pids: [Int32] = [], ppids: [Int32] = [], users: [String] = []

        if regex && !q.isEmpty {
            guard let r = try? NSRegularExpression(pattern: q, options: [.caseInsensitive]) else {
                return Output(rows: [], total: 0, hidden: 0, badRegex: true)
            }
            re = r
        } else {
            var phrase: [String] = []
            for t in q.lowercased().split(separator: " ").map(String.init) {
                if t.hasPrefix("pid:"), let n = Int32(t.dropFirst(4)) { pids.append(n) }
                else if t.hasPrefix("ppid:"), let n = Int32(t.dropFirst(5)) { ppids.append(n) }
                else if t.hasPrefix("user:") { users.append(String(t.dropFirst(5))) }
                else { phrase.append(t) }
            }
            if !phrase.isEmpty { words = [phrase.joined(separator: " ")] }
        }

        var rows: [LogEntry] = []
        var total = 0
        var hidden = 0
        for e in entries.reversed() {  // newest first
            if kind != "All" && e.kind != kind { continue }
            if let s = since, e.time < s { continue }
            if let re {
                if re.firstMatch(in: e.raw, range: NSRange(e.raw.startIndex..., in: e.raw)) == nil { continue }
            } else {
                if !pids.allSatisfy({ e.pid == $0 }) || !ppids.allSatisfy({ e.ppid == $0 }) { continue }
                if !users.isEmpty, !users.allSatisfy({ e.user.lowercased() == $0 }) { continue }
                if !words.allSatisfy({ e.lower.contains($0) }) { continue }
            }
            // grep -v part: counted apart so the footer can say how much was hidden
            if hide.contains(where: { $0.matches(e) }) || excludes.contains(where: { e.lower.contains($0) }) {
                hidden += 1
                continue
            }
            total += 1
            if rows.count < cap { rows.append(e) }
        }
        return Output(rows: rows, total: total, hidden: hidden, badRegex: false)
    }
}

// MARK: - View

@MainActor
private final class ResearchModel: ObservableObject {
    @Published var entries: [LogEntry] = []
    @Published var version = 0
    @Published var loading = false
    @Published var error: String?
    @Published var truncated = false
    private var offset: UInt64 = 0
    private var nextId = 0

    func load(_ path: String) async {
        loading = true
        defer { loading = false }
        let result = await Task.detached { Result { try LogParser.read(path) } }.value
        switch result {
        case .success(let r):
            entries = r.entries
            truncated = r.truncated
            offset = r.offset
            nextId = r.nextId
            error = nil
        case .failure(let e):
            entries = []
            error = "Cannot read \(path): \(e.localizedDescription). A log written by root needs sudo to read."
        }
        version += 1
    }

    /// Adds the lines written since the last read. Errors are ignored: the next poll retries.
    func poll(_ path: String) async {
        guard !loading, error == nil else { return }
        let (off, id) = (offset, nextId)
        let result = await Task.detached { Result { try LogParser.readNew(path, from: off, startId: id) } }.value
        guard case .success(let c) = result else { return }
        offset = c.offset
        nextId = c.nextId
        if c.reset {
            entries = c.entries
            truncated = c.truncated
        } else if !c.entries.isEmpty {
            entries.append(contentsOf: c.entries)
            if entries.count > 500_000 { entries.removeFirst(100_000) }  // fable: bounds memory on days-long sessions
        } else {
            return
        }
        version += 1
    }
}

private struct LiveKey: Hashable {
    let live: Bool
    let source: String
}

private struct FilterKey: Hashable {
    let query: String
    let kind: String
    let window: TimeWindow
    let regex: Bool
    let hide: String
    let excludes: String
    let version: Int
}

private let logTimeFmt: DateFormatter = {
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    return f
}()

struct ResearchView: View {
    @EnvironmentObject var monitor: Monitor
    @Binding var query: String
    let fontSize: CGFloat
    @StateObject private var model = ResearchModel()
    @State private var kind = "All"
    @State private var window = TimeWindow.all
    @State private var useRegex = false
    @AppStorage("researchLive") private var live = true
    @State private var customPath: String?
    @AppStorage("researchHide") private var hideRaw = ""          // enabled presets, comma separated
    @AppStorage("researchExcludes") private var excludesRaw = ""   // custom words, one per line
    @State private var newExclude = ""
    @State private var output = LogSearch.Output(rows: [], total: 0, hidden: 0, badRegex: false)
    @State private var selection = Set<Int>()
    @State private var sortOrder = [KeyPathComparator(\LogEntry.time, order: .reverse)]

    private var source: String { customPath ?? monitor.log.path }

    var body: some View {
        VStack(spacing: 0) {
            controls
            hideRow
            Divider()
            Table(output.rows.sorted(using: sortOrder), selection: $selection, sortOrder: $sortOrder) {
                TableColumn("Time", sortUsing: KeyPathComparator(\LogEntry.time)) { e in
                    Text(logTimeFmt.string(from: e.time)).monospacedDigit().foregroundStyle(.secondary)
                }.width(min: 130, ideal: 140, max: 170)
                TableColumn("Event", sortUsing: KeyPathComparator(\LogEntry.kind)) { e in
                    Text(e.kind).bold().foregroundStyle(color(e.kind))
                }.width(min: 60, ideal: 70, max: 90)
                TableColumn("PID", sortUsing: KeyPathComparator(\LogEntry.pidSort)) { e in
                    Text(e.pid.map(String.init) ?? "").monospacedDigit()
                }.width(min: 50, ideal: 62, max: 90)
                TableColumn("PPID", sortUsing: KeyPathComparator(\LogEntry.ppidSort)) { e in
                    Text(e.ppid.map(String.init) ?? "").monospacedDigit().foregroundStyle(.secondary)
                }.width(min: 50, ideal: 62, max: 90)
                TableColumn("User", sortUsing: KeyPathComparator(\LogEntry.user)) { e in
                    Text(e.user).foregroundStyle(e.user == "root" ? Color.red : Color.green)
                }.width(min: 60, ideal: 90, max: 160)
                TableColumn("Details") { e in
                    Text(e.detail).lineLimit(1).truncationMode(.middle).help(e.raw)
                }
            }
            .font(.system(size: fontSize))
            .contextMenu(forSelectionType: Int.self) { ids in
                let picked = output.rows.filter { ids.contains($0.id) }
                if !picked.isEmpty { rowMenu(picked) }
            }
            .overlay {
                if output.rows.isEmpty && !model.loading {
                    Text(model.error ?? (output.badRegex ? "Invalid regex" : "No matches")).foregroundStyle(.secondary)
                }
            }
            Divider()
            footer
        }
        .task { await reload() }
        .task(id: LiveKey(live: live, source: source)) {
            // Follow the log: the log writer is flushed and new lines are read every second.
            guard live else { return }
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled else { return }
                monitor.log.flush()
                await model.poll(source)
            }
        }
        .task(id: FilterKey(query: query, kind: kind, window: window, regex: useRegex,
                                   hide: hideRaw, excludes: excludesRaw, version: model.version)) {
            try? await Task.sleep(nanoseconds: 200_000_000)  // wait while typing
            guard !Task.isCancelled else { return }
            let (entries, q, k, w, r) = (model.entries, query, kind, window.since, useRegex)
            let (h, x) = (Array(hiddenPresets), excludes.map { $0.lowercased() })
            output = await Task.detached {
                LogSearch.run(entries, query: q, kind: k, since: w, regex: r, hide: h, excludes: x)
            }.value
        }
    }

    private var controls: some View {
        HStack(spacing: 10) {
            Picker("Event", selection: $kind) {
                ForEach(LogSearch.kinds, id: \.self) { Text($0 == "All" ? "All events" : $0).tag($0) }
            }
            .frame(width: 130)
            Picker("Time", selection: $window) {
                ForEach(TimeWindow.allCases) { Text($0.rawValue).tag($0) }
            }
            .frame(width: 150)
            Toggle(isOn: $useRegex) { Text("Regex") }
                .toggleStyle(PillToggleStyle())
                .help("Treat the search text as a regular expression")
            Toggle(isOn: $live) { Label("Live", systemImage: "dot.radiowaves.left.and.right") }
                .toggleStyle(PillToggleStyle())
                .help("Follow the log: new lines appear and are filtered as they are written")
            Spacer()
            if model.loading { ProgressView().controlSize(.small) }
            Button { Task { await reload() } } label: { Label("Reload", systemImage: "arrow.clockwise") }
                .help("Read the log file again")
            Button(action: chooseFile) { Label("Open log file…", systemImage: "doc.text.magnifyingglass") }
                .help("Search another log file, for example /var/log/newprocess.log")
            if customPath != nil {
                Button("Current log") { customPath = nil; Task { await reload() } }
            }
        }
        .labelStyle(.titleAndIcon)
        .padding(.horizontal, 10).padding(.vertical, 6)
    }

    // MARK: hide filters

    private var hiddenPresets: Set<HidePreset> {
        Set(hideRaw.split(separator: ",").compactMap { HidePreset(rawValue: String($0)) })
    }
    private var excludes: [String] { excludesRaw.split(separator: "\n").map(String.init) }

    private func binding(_ p: HidePreset) -> Binding<Bool> {
        Binding(
            get: { hiddenPresets.contains(p) },
            set: { on in
                var s = hiddenPresets
                if on { s.insert(p) } else { s.remove(p) }
                hideRaw = s.map(\.rawValue).sorted().joined(separator: ",")
            })
    }

    private func addExclude(_ term: String) {
        let t = term.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty, !excludes.contains(t) else { return }
        excludesRaw = (excludes + [t]).joined(separator: "\n")
    }

    private var hideRow: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                Text("Hide").foregroundStyle(.secondary)
                ForEach(HidePreset.allCases) { p in
                    Toggle(isOn: binding(p)) { Text(p.title) }
                        .toggleStyle(PillToggleStyle())
                        .help(p.help)
                }
                Divider().frame(height: 16)
                ForEach(excludes, id: \.self) { t in
                    Button { excludesRaw = excludes.filter { $0 != t }.joined(separator: "\n") } label: {
                        HStack(spacing: 4) { Text(t); Image(systemName: "xmark").font(.caption2) }
                            .padding(.horizontal, 8).padding(.vertical, 3)
                            .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.2)))
                    }
                    .buttonStyle(.plain)
                    .help("Click to show these lines again")
                }
                TextField("Hide lines containing…", text: $newExclude)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 190)
                    .onSubmit { addExclude(newExclude); newExclude = "" }
                    .help("Press Return to hide every line that contains this text")
                if !hideRaw.isEmpty || !excludesRaw.isEmpty {
                    Button("Show all") { hideRaw = ""; excludesRaw = "" }
                }
            }
            .padding(.horizontal, 10).padding(.bottom, 6)
        }
    }

    private var footer: some View {
        HStack(spacing: 12) {
            Text("\(output.total) matches" + (output.total > LogSearch.cap ? " (newest \(LogSearch.cap) shown)" : "")
                 + (output.hidden > 0 ? ", \(output.hidden) hidden by filters" : "")
                 + " of \(model.entries.count) lines")
            if model.truncated { Text("only the last 64 MB was read").foregroundStyle(.orange) }
            if output.badRegex { Text("Invalid regex").foregroundStyle(.red) }
            Spacer()
            Text(source).lineLimit(1).truncationMode(.head)
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 10).padding(.vertical, 5)
    }

    @ViewBuilder
    private func rowMenu(_ rows: [LogEntry]) -> some View {
        Button("Copy Line") { Actions.copy(rows.map(\.raw).joined(separator: "\n")) }
        Button("Copy Details") { Actions.copy(rows.map(\.detail).joined(separator: "\n")) }
        if let pid = rows.first?.pid {
            Divider()
            Button("Search This PID") { query = "pid:\(pid)" }
            if let ppid = rows.first?.ppid { Button("Search Its Parent PID") { query = "pid:\(ppid)" } }
        }
        if let user = rows.first?.user, !user.isEmpty {
            Button("Search This User") { query = "user:\(user)" }
        }
        if let cmd = rows.first?.cmd, !cmd.isEmpty {
            Divider()
            Button("Hide This Program") { addExclude(String(cmd.prefix { $0 != " " })) }
        }
    }

    private func color(_ kind: String) -> Color {
        switch kind {
        case "START": return .green
        case "END": return .orange
        case "KILL", "HIDDEN": return .red
        default: return .secondary
        }
    }

    private func reload() async {
        monitor.log.flush()
        await model.load(source)
    }

    private func chooseFile() {
        let p = NSOpenPanel()
        p.canChooseDirectories = false
        p.allowsMultipleSelection = false
        p.message = "Choose a newprocess log file"
        if p.runModal() == .OK, let u = p.url {
            customPath = u.path
            Task { await reload() }
        }
    }
}
