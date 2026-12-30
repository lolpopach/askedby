import Darwin.membership
import Foundation
import AskedbyCore

struct LogFailure: Error { let message: String }

/// Runs /usr/bin/log directly, never through a shell.
enum LogTool {
    /// Only tests change this.
    static var path = "/usr/bin/log"

    static func process(_ arguments: [String]) -> (Process, Pipe, Pipe) {
        let p = Process(), out = Pipe(), err = Pipe()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = arguments
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = out
        p.standardError = err
        return (p, out, err)
    }

    /// `@unixtime`, one of the forms that `log help show` lists. The man page does not mention it.
    static func stamp(_ date: Date) -> String { "@\(Int(date.timeIntervalSince1970))" }

    static func show(from: Date, each: (LogEntry) -> Void) throws {
        let (p, out, err) = process(["show", "--info", "--style", "ndjson", "--start", stamp(from), "--predicate", Correlator.predicate])
        do { try p.run() } catch { throw LogFailure(message: "could not run /usr/bin/log: \(error.localizedDescription)") }
        // `log` writes little to stderr, far below the pipe's size, so reading it afterwards cannot block.
        forEachLine(of: out.fileHandleForReading) { if let e = LogEntry(ndjson: $0) { each(e) } }
        p.waitUntilExit()
        let complaint = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        if p.terminationStatus != 0 { throw LogFailure(message: complaint.isEmpty ? "/usr/bin/log exited with status \(p.terminationStatus)" : complaint) }
    }

    static func forEachLine(of handle: FileHandle, _ body: (Data) -> Void) {
        var buffer = Data(), open = true
        // Foundation frees much of what it hands out only when a pool ends, and `watch` never leaves this loop.
        while open {
            autoreleasepool {
                let chunk = handle.availableData
                open = !chunk.isEmpty
                buffer.append(chunk)
                guard let end = buffer.lastIndex(of: 0x0A) else { return }
                buffer[..<end].split(separator: 0x0A).forEach { body(Data($0)) }
                buffer = Data(buffer[(end + 1)...])
            }
        }
        if !buffer.isEmpty { body(buffer) }
    }

    /// macOS lets only administrators (and root) read the system log. Asks the directory, because `getgroups` can leave out groups.
    static let isAdmin: Bool = {
        if getuid() == 0 { return true }
        var user = [UInt8](repeating: 0, count: 16), admins = user, member: Int32 = 0
        guard mbr_uid_to_uuid(getuid(), &user) == 0, mbr_gid_to_uuid(80, &admins) == 0, mbr_check_membership(&user, &admins, &member) == 0 else { return true } // unknown: `log` itself will say so
        return member == 1
    }()
}

/// Keeps reading while someone else works. A pipe holds only about 40 log lines, and `log` drops what does not fit without a word.
final class LineQueue {
    private let lock = NSCondition()
    private var lines: [Data] = [], isDone = false, lost = 0
    private let limit: Int

    init(reading handle: FileHandle, limit: Int = 20_000) {
        self.limit = limit
        Thread { [self] in
            LogTool.forEachLine(of: handle) { line in
                lock.lock(); defer { lock.unlock() }
                if lines.count < limit { lines.append(line) } else { lost += 1 }
                lock.signal()
            }
            lock.lock(); isDone = true; lock.signal(); lock.unlock()
        }.start()
    }

    /// Waits for lines. nil at the end.
    func next() -> (lines: [Data], lost: Int)? {
        lock.lock(); defer { lock.unlock() }
        while lines.isEmpty, lost == 0, !isDone { lock.wait() }
        if lines.isEmpty, lost == 0 { return nil }
        defer { lines = []; lost = 0 }
        return (lines, lost)
    }
}
