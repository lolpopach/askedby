import Foundation
import WhoaskedCore

/// Follows the log and explains each prompt as it appears.
final class Watcher {
    private let correlator = Correlator()
    private var inspector = Inspector()
    private var captured: [ObjectIdentifier: [Captured]] = [:]
    private var shown: [ObjectIdentifier: Event] = [:]
    private var shownBlocks = Set<String>()
    private var stream: Process?
    private let lock = NSLock()
    private var stopping = false
    private var last = Date()
    private let all: Bool
    private let emit: (Event, _ isUpdate: Bool) -> Void

    init(all: Bool, emit: @escaping (Event, Bool) -> Void) { self.all = all; self.emit = emit }

    /// Ends the `log` child, which would otherwise outlive us.
    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopping = true
        if let stream, stream.isRunning { stream.terminate() }
    }

    func run(ready: () -> Void) throws -> Never {
        var wait: UInt32 = 1, first = true
        while true {
            let started = Date()
            let (p, out, err) = LogTool.process(["stream", "--level", "info", "--style", "ndjson", "--predicate", Correlator.predicate])
            lock.lock()
            if stopping { exit(0) }
            do { try p.run() } catch { lock.unlock(); throw LogFailure(message: "could not run /usr/bin/log: \(error.localizedDescription)") }
            stream = p
            lock.unlock()

            var skipUntil = Date.distantPast
            if first { ready(); first = false } else {
                // The new stream already buffers, so together the two cover the gap.
                try? LogTool.show(from: last) { if $0.time > self.last { self.take($0, live: false) } }
                skipUntil = last
            }
            LogTool.forEachLine(of: out.fileHandleForReading) { line in
                if let e = LogEntry(ndjson: line), e.time > skipUntil { take(e, live: true) }
            }
            p.waitUntilExit()
            let complaint = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            lock.lock(); let done = stopping; lock.unlock()
            if done { exit(0) }
            wait = Date().timeIntervalSince(started) > 60 ? 1 : min(wait * 2, 30)
            warn("`log stream` ended (\(complaint.isEmpty ? "status \(p.terminationStatus)" : printable(complaint))). Restarting in \(wait) s.")
            sleep(wait)
        }
    }

    private func take(_ entry: LogEntry, live: Bool) {
        last = max(last, entry.time)
        if entry.isFromNetworkAgent {
            correlator.ingest(entry)
            for b in correlator.blocks where b.bundleID != nil && shownBlocks.insert("\(b.pid) \(b.uuid)").inserted { emit(inspector.event(b), false) }
            return
        }
        guard let r = correlator.ingest(entry) else { return }
        let id = ObjectIdentifier(r)
        // First thing: a short-lived process may be gone a moment later.
        if let asker = r.asker, captured[id]?.last?.proc.pid != asker.pid, let p = Proc.at(r.time, pid: asker.pid, path: asker.path) {
            captured[id] = p.ancestry.map(Captured.init)
        }
        if var event = shown[id] {
            if event.answer == nil, let result = r.result {
                event.time = entry.time
                event.answer = Event.Answer(value: result.value, reason: result.reason)
                shown[id] = event
                emit(event, true)
            } else if r.delayed, !event.delayed {
                event.delayed = true
                shown[id] = event
                emit(event, true)
            }
        } else if r.kind == .prompt || (all && r.result != nil) {
            let event = inspector.event(r, captured: captured[id])
            shown[id] = event
            emit(event, false)
        }
        if correlator.requests.count > 200 { tidy(entry.time) }
    }

    /// Prompts can wait for hours, silent checks are finished at once.
    private func tidy(_ now: Date) {
        correlator.forget(before: now.addingTimeInterval(-60), keep: { self.shown[ObjectIdentifier($0)] != nil && now.timeIntervalSince($0.time) < 86400 && $0.result == nil })
        shownBlocks.formIntersection(correlator.blocks.map { "\($0.pid) \($0.uuid)" })
        let alive = Set(correlator.requests.map(ObjectIdentifier.init))
        captured = captured.filter { alive.contains($0.key) }
        shown = shown.filter { alive.contains($0.key) }
    }
}
