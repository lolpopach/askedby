import Darwin
import Foundation
import WhoaskedCore

/// A running process, read from the kernel.
struct Proc {
    let pid: Int32
    let parent: Int32
    let start: Date
    let path: String?
    let name: String

    init?(_ pid: Int32) {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard pid > 0, sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid else { return nil }
        self.pid = pid
        parent = info.kp_eproc.e_ppid
        let t = info.kp_proc.p_starttime
        start = Date(timeIntervalSince1970: Double(t.tv_sec) + Double(t.tv_usec) / 1e6)
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        path = proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : nil
        let short = withUnsafeBytes(of: info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        name = path.map { ($0 as NSString).lastPathComponent } ?? short
    }

    /// The process that had this pid at `time`, unless it has exited since or has become another program.
    static func at(_ time: Date, pid: Int32, path: String?) -> Proc? {
        guard let p = Proc(pid), p.start <= time else { return nil }
        guard let path, let now = p.path else { return path == nil ? p : nil }
        return same(path, now) ? p : nil
    }

    /// The log and the kernel can spell one path differently: /tmp is a link to /private/tmp.
    static func same(_ a: String, _ b: String) -> Bool {
        func strip(_ s: String) -> Substring { s.hasPrefix("/private/") ? s.dropFirst(8) : s[...] }
        return strip(a) == strip(b)
    }

    /// argv as the process sees it. A process can rewrite it; `path` cannot be faked.
    var arguments: [String]? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return nil }
        let argc = buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        var i = 4
        while i < size, buffer[i] != 0 { i += 1 } // executable path
        while i < size, buffer[i] == 0 { i += 1 }
        var args: [String] = []
        // The environment follows argv and is full of secrets, so stop exactly at argc.
        while args.count < argc, i < size {
            let end = buffer[i..<size].firstIndex(of: 0) ?? size
            args.append(String(decoding: buffer[i..<end], as: UTF8.self))
            i = end + 1
        }
        return args
    }

    var step: Event.Step { Captured(self).step }

    /// This process and everything above it, outermost first, without launchd.
    var ancestry: [Proc] {
        var list = [self]
        while let last = list.last, last.parent > 1, list.count < 64, let up = Proc(last.parent), up.start <= last.start { list.append(up) }
        return list.reversed()
    }

    /// LC_UUID of the main executable.
    var uuid: String? {
        var buffer = [UInt8](repeating: 0, count: 56) // struct proc_uniqidentifierinfo, flavor PROC_PIDUNIQIDENTIFIERINFO
        guard proc_pidinfo(pid, 17, 0, &buffer, Int32(buffer.count)) == 56 else { return nil }
        return buffer.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)).uuidString }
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
        return info?["CFBundleDisplayName"] as? String ?? info?["CFBundleName"] as? String
            ?? ((parts[0] as NSString).lastPathComponent as NSString).deletingPathExtension
    }
    return (path as NSString).lastPathComponent
}

/// A process with its command line, read while it was alive. Masking is slow, so it waits until the step is shown.
struct Captured {
    let proc: Proc
    let arguments: [String]?
    init(_ proc: Proc) { self.proc = proc; arguments = proc.arguments }
    var step: Event.Step { Event.Step(pid: proc.pid, name: proc.name, path: proc.path, command: arguments.map(maskSecrets)) }
}
