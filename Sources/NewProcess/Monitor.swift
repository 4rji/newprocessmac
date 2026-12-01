import SwiftUI

enum RowState: Int { case new = 0, ended = 1, running = 2 }

struct Row: Identifiable, Hashable {
    var info: ProcInfo
    var state: RowState
    var changedAt: Date

    var id: String { info.id }
    var pid: Int32 { info.pid }
    var ppid: Int32 { info.ppid }
    var user: String { info.user }
    var started: Date { info.started }
    var command: String { info.command }
    var stateRank: Int { state.rawValue }
}

struct Event: Identifiable {
    enum Kind { case start, end }
    let id = UUID()
    let time: Date
    let kind: Kind
    let info: ProcInfo
}

@MainActor
final class Monitor: ObservableObject {
    @Published var rows: [Row] = []
    @Published var events: [Event] = []
    @Published var paused = false
    @Published var interval = 1.0
    @Published var scanning = false
    @Published var scanSummary = ""

    let log = LogWriter()
    private var task: Task<Void, Never>?
    private var primed = false

    private let newHighlight: TimeInterval = 8      // seconds a new row stays green
    private let endedRetention: TimeInterval = 300  // seconds an ended row stays listed
    private let maxEvents = 5000

    func start() {
        guard task == nil else { return }
        log.write("MONITOR", "started pid=\(getpid()) user=\(NSUserName()) app=NewProcess")
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification,
                                               object: nil, queue: .main) { [log] _ in
            log.write("MONITOR", "stopped pid=\(getpid())")
            log.flush()
        }
        task = Task.detached(priority: .utility) { [self] in
            let sampler = Sampler()
            while !Task.isCancelled {
                let (isPaused, secs) = await MainActor.run { (self.paused, self.interval) }
                if !isPaused { await self.apply(sampler.snapshot()) }
                try? await Task.sleep(nanoseconds: UInt64(secs * 1_000_000_000))
            }
        }
    }

    private func apply(_ snap: [ProcInfo]) {
        guard !snap.isEmpty else { return }
        let now = Date()

        guard primed else {
            rows = snap.map { Row(info: $0, state: .running, changedAt: now) }
            primed = true
            return
        }

        let current = Dictionary(snap.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var known = Set<String>()
        var changed = false
        var started: [ProcInfo] = []
        var ended: [ProcInfo] = []
        var next: [Row] = []
        next.reserveCapacity(rows.count + 8)

        for var r in rows {
            known.insert(r.id)
            switch r.state {
            case .ended:
                if now.timeIntervalSince(r.changedAt) > endedRetention { changed = true; continue }
            case .new, .running:
                if current[r.id] == nil {
                    r.state = .ended; r.changedAt = now; changed = true
                    ended.append(r.info)
                } else if r.state == .new, now.timeIntervalSince(r.changedAt) > newHighlight {
                    r.state = .running; changed = true
                }
            }
            next.append(r)
        }
        for p in snap where !known.contains(p.id) {
            next.append(Row(info: p, state: .new, changedAt: now))
            started.append(p)
            changed = true
        }

        if changed { rows = next }

        if !started.isEmpty || !ended.isEmpty {
            let new = started.map { Event(time: now, kind: .start, info: $0) }
                + ended.map { Event(time: now, kind: .end, info: $0) }
            events.insert(contentsOf: new.reversed(), at: 0)
            if events.count > maxEvents { events.removeLast(events.count - maxEvents) }
            if !started.isEmpty { log.writeMany("START", started.map(\.logLine), at: now) }
            if !ended.isEmpty { log.writeMany("END", ended.map(\.logLine), at: now) }
        }
    }

    func clearEnded() { rows.removeAll { $0.state == .ended } }
    func clearEvents() { events.removeAll() }

    func scanHidden() {
        guard !scanning else { return }
        scanning = true
        scanSummary = "Scanning PIDs 1-\(HiddenScan.pidMax)…"
        Task.detached { [self] in
            let found = HiddenScan.run()
            await MainActor.run {
                self.scanning = false
                self.scanSummary = found.isEmpty ? "Hidden scan: none found" : "Hidden scan: \(found.count) HIDDEN"
                for h in found { self.log.write("HIDDEN", "pid=\(h.pid) cmd=\(h.cmd) exe=\(h.exe)") }
                self.log.write("SCAN", "hidden=\(found.count) checked=1-\(HiddenScan.pidMax)")
                Actions.showScanResult(found)
            }
        }
    }
}

/// Brute force: a PID that answers signal 0 but is missing from the kernel's
/// process list is hidden, as a rootkit makes it. Can give false positives.
enum HiddenScan {
    static let pidMax: Int32 = 99999
    typealias Hit = (pid: Int32, cmd: String, exe: String)

    static func answers(_ pid: Int32) -> Bool { kill(pid, 0) == 0 || errno == EPERM }

    static func stillHidden(_ pids: [Int32]) -> [Int32] {
        let listed = Set(Sampler.allPIDs())
        return pids.filter { answers($0) && !listed.contains($0) }
    }

    static func run() -> [Hit] {
        let listed = Set(Sampler.allPIDs())
        var suspects = (1...pidMax).filter { answers($0) && !listed.contains($0) }
        // Ended during the scan, or born right now: ask again, then again after a pause.
        suspects = stillHidden(suspects)
        if !suspects.isEmpty {
            Thread.sleep(forTimeInterval: 1)
            suspects = stillHidden(suspects)
        }
        return suspects.map { pid in
            let cmd = Sampler.clean(runTool("/bin/ps", ["-ww", "-o", "command=", "-p", String(pid)]))
                .trimmingCharacters(in: .whitespaces)
            let sig = runTool("/usr/bin/codesign", ["-dv", String(pid)])
            let exe = sig.split(separator: "\n").first { $0.hasPrefix("Executable=") }
                .map { Sampler.clean(String($0.dropFirst("Executable=".count))) } ?? ""
            return (pid, cmd, exe)
        }
    }
}
