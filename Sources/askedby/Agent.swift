import Darwin
import Foundation
import AskedbyCore

struct AgentFailure: Error { let message: String }

/// The per-user LaunchAgent that keeps the recorder running.
enum Agent {
    static let label = "io.github.lolpopach.askedby"
    static var folder: String { home + "/Library/LaunchAgents" }
    static var plist: String { "\(folder)/\(label).plist" }
    private static var domain: String { "gui/\(getuid())" }

    @discardableResult
    private static func launchctl(_ arguments: String...) throws -> (status: Int32, output: String) {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = arguments
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = out
        p.standardError = out
        do { try p.run() } catch { throw AgentFailure(message: "could not run /bin/launchctl: \(error.localizedDescription)") }
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return (p.terminationStatus, text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static func isLoaded() throws -> Bool { try launchctl("print", "\(domain)/\(label)").status == 0 }

    /// The file launchd is told to run, or nil without a plist.
    static var program: String? {
        guard let d = FileManager.default.contents(atPath: plist), let p = try? PropertyListSerialization.propertyList(from: d, format: nil) as? [String: Any] else { return nil }
        return (p["ProgramArguments"] as? [String])?.first
    }

    /// How this program was started, with links kept: Homebrew's link survives an upgrade, the file behind it does not.
    private static var executable: String {
        var size: UInt32 = 0
        _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size))
        _NSGetExecutablePath(&buffer, &size)
        return URL(fileURLWithPath: String(cString: buffer)).path
    }

    /// What launchd gets to read.
    static func content(program: String, fullArguments: Bool) -> [String: Any] {
        [
            "Label": label,
            "ProgramArguments": [program, "record"] + (fullArguments ? ["--full-arguments"] : []),
            "RunAtLoad": true,
            // Exit status 0 ends it. If the file is missing, launchd waits for it instead of trying again and again.
            "KeepAlive": ["SuccessfulExit": false],
            "ThrottleInterval": 30,
        ]
    }

    /// Why launchd should not be told to run this file at every login.
    static func objection(to program: String) -> String? {
        var info = stat()
        guard stat(program, &info) == 0 else { return "\(program) cannot be read." }
        if info.st_uid != 0 && info.st_uid != getuid() { return "\(program) belongs to another user, who could replace it." }
        if info.st_mode & 0o022 != 0 { return "other users can change \(program). Try chmod go-w." }
        // Who can change a folder can put another file there. Administrators can do that anywhere anyway.
        for start in Set([program, realpath(program, nil).map { defer { free($0) }; return String(cString: $0) } ?? program]) {
            var folder = (start as NSString).deletingLastPathComponent
            while !folder.isEmpty {
                guard stat(folder, &info) == 0 else { return "\(folder) cannot be read." }
                if info.st_uid != 0 && info.st_uid != getuid() { return "\(folder) belongs to another user, who could replace the program in it." }
                let isAdminGroup = info.st_gid == 0 || info.st_gid == 80, isSticky = info.st_mode & S_ISVTX != 0
                if !isSticky, info.st_mode & 0o002 != 0 || (info.st_mode & 0o020 != 0 && !isAdminGroup) { return "other users can change \(folder), and with it the program. Try chmod go-w." }
                if folder == "/" { break }
                folder = (folder as NSString).deletingLastPathComponent
            }
        }
        return nil
    }

    /// A place that is emptied by macOS or by the next build.
    static func isTemporary(_ program: String) -> Bool {
        ["/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"].contains(where: program.hasPrefix) || program.contains("/.build/")
    }

    enum Started { case listening, stillStarting }

    static func on(fullArguments: Bool, progress: (String) -> Void) throws -> (program: String, Started) {
        guard getuid() != 0 else { throw AgentFailure(message: "run this without sudo. The recorder works for one user, without extra rights.") }
        guard LogTool.isAdmin else { throw AgentFailure(message: "macOS lets only administrators read the system log, and this account is not one.") }
        let program = executable
        if let why = objection(to: program) { throw AgentFailure(message: printable(why)) }
        var info = stat()
        if lstat(folder, &info) == 0, info.st_mode & S_IFMT != S_IFDIR { throw AgentFailure(message: "\(folder) is not a folder but a link or a file, so askedby does not write there.") }
        _ = try History.open(create: true) // says what is wrong before anything else is created
        try unload()
        let data = try PropertyListSerialization.data(fromPropertyList: content(program: program, fullArguments: fullArguments), format: .xml, options: 0)
        do {
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
            // Written next to it and renamed, so a link at this path is replaced and not followed.
            try data.write(to: URL(fileURLWithPath: plist), options: .atomic)
        } catch { throw AgentFailure(message: "could not write \(plist): \(error.localizedDescription)") }

        progress("starting the recorder ...")
        let start = Date(), begin = DispatchTime.now().uptimeNanoseconds
        let loaded = try launchctl("bootstrap", domain, plist)
        guard loaded.status == 0 else {
            _ = try? off(deleteHistory: false)
            throw AgentFailure(message: "launchd did not accept the agent: \(printable(loaded.output)). Nothing was left installed.")
        }
        // Do not claim success before the recorder reads the log.
        var isRunning = false
        while DispatchTime.now().uptimeNanoseconds - begin < 30_000_000_000 {
            let h = try? History.open()
            isRunning = h?.recorder != nil
            if isRunning, let since = h?.state?.recordingSince, since > start { return (program, .listening) }
            usleep(100_000)
        }
        // A slow Mac is no reason to take it away again.
        if isRunning, (try? History.open())?.state?.error == nil { return (program, .stillStarting) }
        let why = (try? History.open())?.state?.error
        _ = try? off(deleteHistory: false)
        throw AgentFailure(message: "the recorder did not start\(why.map { ": " + printable($0) } ?? ""). It was removed again.")
    }

    /// Waits until the recorder is really gone.
    private static func unload() throws {
        guard try isLoaded() else { return }
        let r = try launchctl("bootout", "\(domain)/\(label)")
        for _ in 0..<100 {
            if try !isLoaded() { return }
            usleep(100_000)
        }
        throw AgentFailure(message: "launchd did not stop the recorder: \(printable(r.output))")
    }

    /// Returns what was removed.
    static func off(deleteHistory: Bool) throws -> [String] {
        var gone: [String] = []
        if try isLoaded() { try unload(); gone.append("LaunchAgent \(label)") }
        if unlink(plist) == 0 { gone.append(plist) } else if errno != ENOENT {
            throw AgentFailure(message: "could not remove \(plist): \(String(cString: strerror(errno)))")
        }
        let path = History.parent + "/askedby"
        if let h = try History.open() {
            if h.recorder != nil { throw AgentFailure(message: "a recorder that launchd does not know is still running. Stop it first: pid \(h.recorder!).") }
            gone += h.remove(events: deleteHistory).map { "\(path)/\($0)" }
        }
        if rmdir(path) == 0 { gone.append(path) } else if errno == ENOTEMPTY, deleteHistory { warn("\(path) was kept because it holds files that askedby did not create.") }
        return gone
    }
}

/// CPU time and memory of one process, as the kernel counts them.
struct Usage: Codable {
    var pid: Int32
    var cpuSeconds: Double
    var memoryBytes: UInt64
    var wakeups: UInt64

    init?(_ pid: Int32) {
        var info = rusage_info_v4()
        let ok = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(pid, RUSAGE_INFO_V4, $0) } }
        guard ok == 0 else { return nil }
        var base = mach_timebase_info_data_t()
        mach_timebase_info(&base)
        self.pid = pid
        cpuSeconds = Double(info.ri_user_time + info.ri_system_time) * Double(base.numer) / Double(base.denom) / 1e9
        memoryBytes = info.ri_phys_footprint
        wakeups = info.ri_pkg_idle_wkups + info.ri_interrupt_wkups
    }

    /// The process and its children, here the recorder and its `log stream`.
    static func family(_ pid: Int32) -> [Usage] {
        var children = [Int32](repeating: 0, count: 64)
        let n = proc_listchildpids(pid, &children, Int32(children.count * 4))
        return ([pid] + children.prefix(Int(max(0, min(n, 64)))).filter { $0 > 0 }).compactMap(Usage.init)
    }
}

/// `askedby status --json`.
struct Status: Codable {
    var schema = 1
    var askedby = version
    var installed: Bool
    var running: Bool
    var program: String?
    var programExists: Bool?
    var recorderVersion: String?
    var recordingSince: Date?
    var checkedAt: Date?
    var dropped: Int
    var error: String?
    var processes: [Usage]
    var records: Int
    var oldestRecord: Date?
    var historyBytes: Int
    var historyPath: String

    init() throws {
        let h = try History.open(), pid = h?.recorder, state = h?.state, events = try h?.events() ?? []
        installed = try Agent.isLoaded()
        running = pid != nil
        program = Agent.program
        programExists = program.map { access($0, X_OK) == 0 }
        recorderVersion = running ? state?.version : nil
        recordingSince = running ? state?.recordingSince : nil
        checkedAt = running ? state?.checkedAt : nil
        dropped = running ? state?.dropped ?? 0 : 0
        error = state?.error
        processes = pid.map(Usage.family) ?? []
        records = events.count
        oldestRecord = events.first?.time
        historyBytes = h?.bytes ?? 0
        historyPath = History.parent + "/askedby/history.ndjson"
    }

    func text(_ r: Renderer, now: Date) -> String {
        var rows: [(String, String)] = []
        if running {
            rows.append(("recorder", recordingSince.map { "recording since \(r.ago($0, now))" } ?? "running, but not reading the log"))
            if recordingSince != nil {
                rows.append(("last test", checkedAt.map { "a test line came back from the log at \(r.ago($0, now))" + (now.timeIntervalSince($0) > 90 ? ". That is too long ago: prompts may be missing" : "") } ?? "not yet"))
            }
            if dropped > 0 { rows.append(("skipped", "\(dropped) log lines or requests, because there were too many at once")) }
            for p in processes {
                rows.append((p.pid == processes[0].pid ? "cost" : "", String(format: "%.2f s CPU, %.1f MB memory, pid %d", p.cpuSeconds, Double(p.memoryBytes) / 1e6, p.pid) + (p.pid == processes[0].pid ? "" : " (/usr/bin/log)")))
            }
        } else if installed || program != nil {
            rows.append(("recorder", "installed, but not running"))
            if programExists == false { rows.append(("", "\(r.short(program!)) is missing. Run `askedby on` from its new place.")) }
        } else { rows.append(("recorder", "off. `askedby on` starts it")) }
        if let program, running { rows.append(("program", r.short(program))) }
        if let error { rows.append(("last error", printable(error))) }
        if records > 0 || running {
            rows.append(("history", "\(records) prompt\(records == 1 ? "" : "s"), \(historyBytes) bytes" + (oldestRecord.map { ", oldest \(r.ago($0, now))" } ?? "")))
            rows.append(("", r.short(historyPath)))
        }
        return rows.map { r.table($0.0, [$0.1], column: 16) }.joined()
    }
}
