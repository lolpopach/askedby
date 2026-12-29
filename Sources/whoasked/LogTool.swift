import Foundation
import WhoaskedCore

struct LogFailure: Error { let message: String }

/// Runs /usr/bin/log directly, never through a shell.
enum LogTool {
    static func process(_ arguments: [String]) -> (Process, Pipe, Pipe) {
        let p = Process(), out = Pipe(), err = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = arguments
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = out
        p.standardError = err
        return (p, out, err)
    }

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

    /// macOS lets only administrators (and root) read the system log.
    static var isAdmin: Bool {
        if getuid() == 0 { return true }
        var groups = [gid_t](repeating: 0, count: 256)
        let n = getgroups(256, &groups)
        return n < 0 || groups.prefix(Int(n)).contains(80)
    }
}
