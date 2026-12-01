import Foundation

/// Appends to /var/log/newprocess.log when writable (root), otherwise
/// ~/Library/Logs/newprocess.log. Same line format as the newprocessMac script.
/// Mode 600: command lines can hold secrets.
final class LogWriter: @unchecked Sendable {
    let path: String
    private var handle: FileHandle?
    private let queue = DispatchQueue(label: "newprocess.log")
    private let fmt = DateFormatter()

    init() {
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
        fmt.locale = Locale(identifier: "en_US_POSIX")

        let fm = FileManager.default
        let home = NSHomeDirectory() + "/Library/Logs"
        try? fm.createDirectory(atPath: home, withIntermediateDirectories: true)

        var chosen = ""
        for p in ["/var/log/newprocess.log", home + "/newprocess.log"] {
            if !fm.fileExists(atPath: p) {
                _ = fm.createFile(atPath: p, contents: nil, attributes: [.posixPermissions: 0o600])
            }
            if let h = FileHandle(forWritingAtPath: p) {
                _ = try? h.seekToEnd()
                handle = h
                chosen = p
                break
            }
        }
        path = chosen
    }

    var isWorking: Bool { handle != nil }

    func write(_ label: String, _ text: String, at date: Date = Date()) {
        writeMany(label, [text], at: date)
    }

    func writeMany(_ label: String, _ lines: [String], at date: Date = Date()) {
        queue.async { [self] in
            let ts = fmt.string(from: date)
            let tag = label.padding(toLength: 7, withPad: " ", startingAt: 0)
            let text = lines.map { "\(ts) \(tag) \($0)\n" }.joined()
            try? handle?.write(contentsOf: Data(text.utf8))
        }
    }

    func flush() { queue.sync {} }
}

extension ProcInfo {
    var logLine: String { "pid=\(pid) ppid=\(ppid) user=\(user) cmd=\(command)" }
}
