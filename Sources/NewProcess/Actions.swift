import AppKit

@MainActor
enum Actions {
    static func message(_ title: String, _ text: String, style: NSAlert.Style = .informational) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.alertStyle = style
        a.runModal()
    }

    static func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    static func reveal(_ p: ProcInfo) {
        guard !p.path.isEmpty, FileManager.default.fileExists(atPath: p.path) else {
            message("Binary not found", "No readable path for PID \(p.pid) (\(p.name)). It may have ended, or it belongs to another user: run the app with sudo to read it.")
            return
        }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: p.path)])
    }

    static func revealBundle(_ p: ProcInfo) {
        guard let b = p.bundlePath else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: b)])
    }

    static func openFolderInTerminal(_ p: ProcInfo) {
        guard !p.path.isEmpty else { return }
        _ = runTool("/usr/bin/open", ["-a", "Terminal", (p.path as NSString).deletingLastPathComponent])
    }

    static func revealLog(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    static func showScanResult(_ found: [HiddenScan.Hit]) {
        if found.isEmpty {
            message("Hidden process scan", "Checked PIDs 1-\(HiddenScan.pidMax): none found.")
            return
        }
        let list = found.map { "PID \($0.pid)  \($0.cmd)  \($0.exe)" }.joined(separator: "\n")
        message("\(found.count) HIDDEN process(es)",
                "These PIDs answer signal 0 but are not in the process list, as with a rootkit. A hit can be a false positive: check with ps -p PID and lsof -p PID.\n\n\(list)",
                style: .critical)
    }

    // MARK: signals

    private static func number(_ name: String) -> Int32 {
        switch name {
        case "TERM": return SIGTERM
        case "KILL": return SIGKILL
        case "STOP": return SIGSTOP
        default: return SIGCONT
        }
    }

    /// Send TERM, KILL, STOP or CONT. TERM and KILL ask first. Every send is logged.
    static func signal(_ name: String, _ procs: [ProcInfo], log: LogWriter) async {
        guard !procs.isEmpty else { return }

        if name == "TERM" || name == "KILL" {
            let verb = name == "KILL" ? "Kill" : "Terminate"
            let a = NSAlert()
            a.messageText = procs.count == 1
                ? "\(verb) \(procs[0].name) (PID \(procs[0].pid))?"
                : "\(verb) \(procs.count) processes?"
            let list = procs.prefix(6).map { "\($0.pid)  \($0.user)  \($0.command)" }.joined(separator: "\n")
            a.informativeText = list + (procs.count > 6 ? "\n…" : "") + "\n\n"
                + (name == "KILL" ? "KILL is forced and cannot be ignored." : "TERM asks it to exit and clean up. It may refuse.")
            a.alertStyle = .warning
            a.addButton(withTitle: verb)
            a.addButton(withTitle: "Cancel")
            guard a.runModal() == .alertFirstButtonReturn else { return }
        }

        var problems: [String] = []
        for p in procs {
            // The PID could have been reused since the list was drawn.
            guard Sampler.startSec(p.pid) == p.startSec else {
                problems.append("PID \(p.pid) is not running anymore. Nothing sent.")
                continue
            }
            var sent = kill(p.pid, number(name)) == 0
            if !sent, errno == EPERM || errno == EACCES {
                let a = NSAlert()
                a.messageText = "Not permitted"
                a.informativeText = "PID \(p.pid) (\(p.name)) belongs to \(p.user). Retry as administrator?"
                a.addButton(withTitle: "Retry as admin")
                a.addButton(withTitle: "Cancel")
                if a.runModal() == .alertFirstButtonReturn { sent = killAsAdmin(name, p.pid) }
            }
            guard sent else {
                log.write("KILL", "by=\(NSUserName()) signal=\(name) pid=\(p.pid) result=failed target=\(p.user) \(p.command)")
                problems.append("Could not send \(name) to PID \(p.pid).")
                continue
            }

            try? await Task.sleep(nanoseconds: 500_000_000)
            let alive = Sampler.startSec(p.pid) == p.startSec
            let result: String
            switch name {
            case "STOP", "CONT": result = "sent"
            default:
                result = alive ? "still-running" : "gone"
                if alive { problems.append("Sent \(name), but PID \(p.pid) is still running." + (name == "TERM" ? " Some programs ignore TERM: use Kill." : "")) }
            }
            log.write("KILL", "by=\(NSUserName()) signal=\(name) pid=\(p.pid) result=\(result) target=\(p.user) \(p.command)")
        }
        if !problems.isEmpty { message("Signal result", problems.joined(separator: "\n"), style: .warning) }
    }

    private static func killAsAdmin(_ name: String, _ pid: Int32) -> Bool {
        // name is one of four fixed words and pid is an Int32: no injection.
        let src = "do shell script \"/bin/kill -\(name) \(pid)\" with administrator privileges"
        var err: NSDictionary?
        NSAppleScript(source: src)?.executeAndReturnError(&err)
        return err == nil
    }
}
