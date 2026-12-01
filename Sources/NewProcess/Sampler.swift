import Foundation
import Darwin
import Security

struct ProcInfo: Hashable, Identifiable {
    let pid: Int32
    let ppid: Int32
    let user: String
    let startSec: Int
    let command: String
    let path: String
    let isApple: Bool  // binary signed by Apple itself ("anchor apple")

    // PID + start time: a reused PID counts as a new process.
    var id: String { "\(pid)|\(startSec)" }
    var started: Date { Date(timeIntervalSince1970: TimeInterval(startSec)) }

    var name: String {
        if !path.isEmpty { return (path as NSString).lastPathComponent }
        return String(command.split(separator: " ").first ?? "?")
    }

    /// ".../Foo.app" if the binary lives inside an app bundle.
    var bundlePath: String? {
        guard let r = path.range(of: ".app/") else { return nil }
        return String(path[..<r.lowerBound]) + ".app"
    }
}

/// Reads the process list with libproc (no ps). Call from one task only.
final class Sampler: @unchecked Sendable {
    private var users: [uid_t: String] = [:]
    private var cache: [String: (cmd: String, path: String)] = [:]
    private var appleCache: [String: Bool] = [:]

    static func allPIDs() -> [Int32] {
        let n = proc_listallpids(nil, 0)
        guard n > 0 else { return [] }
        var pids = [Int32](repeating: 0, count: Int(n) + 128)
        let got = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        guard got > 0 else { return [] }
        return pids.prefix(Int(got)).filter { $0 > 0 }
    }

    static func bsdInfo(_ pid: Int32) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return info
    }

    /// Start time of a live (non-zombie) PID, nil if gone.
    static func startSec(_ pid: Int32) -> Int? {
        guard let b = bsdInfo(pid), b.pbi_status != 5 else { return nil }  // 5 = SZOMB
        return Int(b.pbi_start_tvsec)
    }

    static func path(_ pid: Int32) -> String {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return "" }
        return String(cString: buf)
    }

    static func name(_ pid: Int32) -> String {
        var buf = [CChar](repeating: 0, count: 256)
        guard proc_name(pid, &buf, 256) > 0 else { return "" }
        return String(cString: buf)
    }

    /// Full command line from KERN_PROCARGS2. nil for processes we may not read.
    static func commandLine(_ pid: Int32) -> String? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, u_int(mib.count), &buf, &size, nil, 0) == 0, size > 4 else { return nil }
        var argc: Int32 = 0
        memcpy(&argc, buf, 4)
        var i = 4
        while i < size && buf[i] != 0 { i += 1 }  // exec path
        while i < size && buf[i] == 0 { i += 1 }  // padding
        var parts: [String] = []
        var cur: [UInt8] = []
        while i < size && parts.count < Int(argc) {
            if buf[i] == 0 {
                parts.append(String(decoding: cur, as: UTF8.self))
                cur = []
            } else {
                cur.append(buf[i])
            }
            i += 1
        }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    /// True if the file at path is signed by Apple itself. Checks the signature, not
    /// the location, so a fake in /usr/local is not trusted. Cached per path by the caller.
    static func signedByApple(_ path: String) -> Bool {
        var code: SecStaticCode?
        var req: SecRequirement?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
              let code,
              SecRequirementCreateWithString("anchor apple" as CFString, [], &req) == errSecSuccess,
              let req else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSBasicValidateOnly), req) == errSecSuccess
    }

    private func isApple(_ path: String) -> Bool {
        guard !path.isEmpty else { return false }
        if let c = appleCache[path] { return c }
        let ok = Sampler.signedByApple(path)
        appleCache[path] = ok
        return ok
    }

    /// Printable text only: a hostile process could put escape codes in its name.
    static func clean(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter {
            $0.value >= 0x20 && $0.value != 0x7f && !(0x80...0x9f).contains($0.value)
        }))
    }

    private func user(_ uid: uid_t) -> String {
        if let u = users[uid] { return u }
        let name = getpwuid(uid).map { String(cString: $0.pointee.pw_name) } ?? String(uid)
        users[uid] = name
        return name
    }

    func snapshot() -> [ProcInfo] {
        let me = getpid()
        let now = Date().timeIntervalSince1970
        var out: [ProcInfo] = []
        var newCache: [String: (cmd: String, path: String)] = [:]

        for pid in Sampler.allPIDs() {
            guard pid != me, let b = Sampler.bsdInfo(pid), b.pbi_status != 5 else { continue }
            if Int32(bitPattern: b.pbi_ppid) == me { continue }  // our own helpers (lsof, codesign...)

            let start = Int(b.pbi_start_tvsec)
            let key = "\(pid)|\(start)"
            let cmd: String, path: String
            if let c = cache[key] {
                (cmd, path) = c
            } else {
                path = Sampler.clean(Sampler.path(pid))
                var c = Sampler.commandLine(pid).map(Sampler.clean) ?? ""
                if c.isEmpty { c = path }
                if c.isEmpty { c = Sampler.clean(Sampler.name(pid)) }
                cmd = c
                // A young process may still be between fork and exec: do not cache yet.
                if now - Double(start) > 5 { newCache[key] = (cmd, path) }
            }
            if cache[key] != nil { newCache[key] = (cmd, path) }

            out.append(ProcInfo(pid: pid, ppid: Int32(bitPattern: b.pbi_ppid), user: user(b.pbi_uid),
                                startSec: start, command: cmd, path: path, isApple: isApple(path)))
        }
        cache = newCache
        return out
    }
}

/// Run a tool and return stdout+stderr.
func runTool(_ exe: String, _ args: [String]) -> String {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do { try p.run() } catch { return "" }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return String(decoding: data, as: UTF8.self)
}
