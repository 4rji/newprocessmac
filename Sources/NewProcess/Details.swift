import Foundation

/// Everything worth knowing about one PID. Blocking: call off the main thread.
enum Details {
    private static func firstValue(_ prefix: String, in text: String) -> String? {
        text.split(separator: "\n").first { $0.hasPrefix(prefix) }
            .map { String($0.dropFirst(prefix.count)) }
    }

    static func gather(_ p: ProcInfo) -> String {
        let pid = String(p.pid)
        guard Sampler.startSec(p.pid) == p.startSec else {
            return "PID \(pid) is not running (it ended, or the PID was reused).\n\nLast known:\n  user: \(p.user)\n  cmd:  \(p.command)\n  exe:  \(p.path)\n"
        }

        var o = ""
        o += runTool("/bin/ps", ["-ww", "-p", pid, "-o", "pid,ppid,user,tty,stat,%cpu,%mem,etime,lstart"])
        o += "\nCommand: \(p.command)\n"

        // codesign asks the kernel for the executable: the name ps shows can be faked.
        let sig = runTool("/usr/bin/codesign", ["-dv", "--verbose=2", pid])
        let exe = firstValue("Executable=", in: sig).map(Sampler.clean)
        let cwd = runTool("/usr/sbin/lsof", ["-a", "-p", pid, "-d", "cwd", "-Fn"])
            .split(separator: "\n").first { $0.hasPrefix("n") }.map { String($0.dropFirst()) }
        o += "Exe:     \(exe ?? (p.path.isEmpty ? "(not readable)" : p.path))\n"
        o += "Cwd:     \(cwd ?? "(not readable, try root)")\n"

        var signer = firstValue("Authority=", in: sig)
        let team = firstValue("TeamIdentifier=", in: sig)
        if var s = signer {
            if let t = team, t != "not set" { s += ", team \(t)" }
            signer = s
        } else if sig.contains("Signature=adhoc") {
            signer = "ad-hoc (no identity behind it: anyone can sign like this)"
        } else if sig.contains("not signed") {
            signer = "not signed"
        }
        o += "Signed:  \(signer ?? "(unknown)")\n"

        o += "\nStarted by (parent, grandparent, ...):\n"
        var parent = p.ppid
        var depth = 0
        if parent <= 0 { o += "  (none)\n" }
        while parent > 0, depth < 25 {
            o += runTool("/bin/ps", ["-ww", "-o", "pid=,user=,command=", "-p", String(parent)])
                .split(separator: "\n").map { "  \($0)\n" }.joined()
            parent = Int32(Sampler.bsdInfo(parent)?.pbi_ppid ?? 0)
            depth += 1
        }

        o += "\nChildren:\n"
        let kids = runTool("/usr/bin/pgrep", ["-P", pid]).split(separator: "\n").joined(separator: ",")
        if kids.isEmpty {
            o += "  (none)\n"
        } else {
            o += runTool("/bin/ps", ["-ww", "-o", "pid=,user=,command=", "-p", kids])
                .split(separator: "\n").map { "  \($0)\n" }.joined()
        }

        o += "\nNetwork sockets:\n"
        // lsof columns: 5 = IPv4/IPv6, 8 = TCP/UDP, 9 = addresses, 10 = state
        let socks = runTool("/usr/sbin/lsof", ["-a", "-p", pid, "-i", "-nP"]).split(separator: "\n").dropFirst()
            .compactMap { line -> String? in
                let c = line.split(separator: " ", omittingEmptySubsequences: true)
                guard c.count >= 9 else { return nil }
                return "  " + [c[4], c[7], c[8]].joined(separator: " ") + (c.count > 9 ? " \(c[9])" : "") + "\n"
            }
        o += socks.isEmpty ? "  (none visible; sockets of other users need root)\n" : socks.joined()
        return o
    }
}
