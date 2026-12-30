import Darwin
import Foundation
import AskedbyCore

/// A running process, read from the kernel.
struct Proc {
    let pid: Int32
    let parent: Int32
    let start: Date
    let path: String?
    let name: String
    /// Changes when a pid is used again and when a process starts another program, also the same file again.
    let version: Int32?

    init?(_ pid: Int32) {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard pid > 0, sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid else { return nil }
        self.pid = pid
        parent = info.kp_eproc.e_ppid
        let t = info.kp_proc.p_starttime
        start = Date(timeIntervalSince1970: Double(t.tv_sec) + Double(t.tv_usec) / 1e6)
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN)), found: String?, before: Int32?, after = Self.version(of: pid), tries = 0
        // Path and version have to be those of one program.
        repeat {
            before = after; tries += 1
            found = proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : nil
            after = Self.version(of: pid)
        } while before != after && tries < 5
        path = before == after ? found : nil
        version = after
        let short = withUnsafeBytes(of: info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        name = path.map { ($0 as NSString).lastPathComponent } ?? short
    }

    /// What the kernel says about a pid and a path from the log.
    enum Check {
        case same(Proc)
        /// It has exited, or its file is gone and the kernel has no path any more.
        case cannotCheck
        /// The same process, but another program.
        case differs(String)
    }

    /// Does the process that had this pid at `time` run the program that the log names?
    static func check(_ time: Date, pid: Int32, path: String) -> Check {
        guard let p = Proc(pid), p.start <= time, let now = p.path else { return .cannotCheck }
        return same(path, now) ? .same(p) : .differs(now)
    }

    /// The log and the kernel can spell one path differently: /tmp is a link to /private/tmp, and the data volume has two names.
    static func same(_ a: String, _ b: String) -> Bool {
        func strip(_ s: String) -> Substring {
            var s = s[...]
            for prefix in ["/System/Volumes/Data", "/private"] where s.hasPrefix(prefix + "/") { s = s.dropFirst(prefix.count) }
            return s
        }
        return Array(strip(a).utf8) == Array(strip(b).utf8)
    }

    /// argv as the process sees it. A process can rewrite it; `path` cannot be faked.
    var arguments: [String]? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return nil }
        return Self.arguments(in: buffer[..<size])
    }

    /// `argc`, the path of the program, zeros, `argv`, the environment. The environment is full of secrets, so this has to stop
    /// exactly at argc, and an empty argv[0] must not pass for one of the zeros. The kernel fills up to 8 bytes, counted from an
    /// "executable_path=" (16 bytes) that it leaves out here.
    static func arguments(in buffer: ArraySlice<UInt8>) -> [String]? {
        let argc = buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }, first = buffer.startIndex + 4
        guard let end = buffer[first...].firstIndex(of: 0) else { return nil }
        var i = first + (end - first + 8) / 8 * 8
        guard argc >= 0, i <= buffer.endIndex, buffer[end..<i].allSatisfy({ $0 == 0 }) else { return nil }
        var args: [String] = []
        while args.count < argc {
            guard let end = buffer[i...].firstIndex(of: 0) else { return nil }
            args.append(String(decoding: buffer[i..<end], as: UTF8.self))
            i = end + 1
        }
        return args
    }

    /// This process and everything above it, outermost first, without launchd.
    var ancestry: [Proc] {
        var list = [self]
        while let last = list.last, last.parent > 1, list.count < 64, let up = Proc(last.parent), up.start <= last.start { list.append(up) }
        return list.reversed()
    }

    /// From `struct proc_uniqidentifierinfo`, flavor PROC_PIDUNIQIDENTIFIERINFO.
    private static func unique(_ pid: Int32) -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: 56)
        return proc_pidinfo(pid, 17, 0, &buffer, Int32(buffer.count)) == 56 ? buffer : nil
    }

    /// LC_UUID of the main executable.
    var uuid: String? { Self.unique(pid)?.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)).uuidString } }

    private static func version(of pid: Int32) -> Int32? { unique(pid)?.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 32, as: Int32.self) } }

    /// Still the same program as when this was read.
    var isUnchanged: Bool { version != nil && Self.version(of: pid) == version }

    var user: uid_t? {
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        return proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size ? info.pbsi_uid : nil
    }

    /// Live processes that macOS counts as part of `app`, without the app itself.
    static func responsible(to app: Int32) -> [Proc] {
        typealias Lookup = @convention(c) (pid_t) -> pid_t
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid") else { return [] }
        let lookup = unsafeBitCast(symbol, to: Lookup.self)
        var pids = [Int32](repeating: 0, count: Int(proc_listallpids(nil, 0)) + 64)
        let n = proc_listallpids(&pids, Int32(pids.count * 4))
        return pids.prefix(Int(max(0, n))).filter { $0 != app && $0 > 1 && lookup($0) == app }.compactMap { Proc($0) }
    }
}

/// The name a person knows an executable by: the app's name when it is inside an app.
func displayName(_ path: String) -> String {
    let parts = path.components(separatedBy: "/Contents/")
    if parts.count > 1, parts[0].hasSuffix(".app") {
        let info = Bundle(path: parts[0])?.infoDictionary
        // The app chooses this name, so everything that shows it shows the path too. A name that cannot be seen is none.
        let names = ["CFBundleDisplayName", "CFBundleName"].compactMap { info?[$0] as? String }
        return names.first { $0.contains { $0.isLetter || $0.isNumber } } ?? ((parts[0] as NSString).lastPathComponent as NSString).deletingPathExtension
    }
    return (path as NSString).lastPathComponent
}

/// A process with its command line, read while it was alive. Masking is slow, so it waits until the step is shown.
struct Captured {
    let proc: Proc
    let arguments: [String]?
    init(_ proc: Proc) {
        self.proc = proc
        // It may have started another program since `proc` was read.
        let now = proc.arguments
        arguments = proc.isUnchanged ? now : nil
    }

    /// `full`: every argument, with likely secrets masked. Otherwise only the program, script and subcommands.
    func step(full: Bool) -> Event.Step {
        Event.Step(pid: proc.pid, name: proc.name, path: proc.path, command: arguments.map { full ? maskSecrets($0) : summarize($0, program: proc.path) })
    }
}
