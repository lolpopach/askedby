import Foundation
import AskedbyCore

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
    private var last: Date
    private let all: Bool, backfill: Bool
    private let emit: (Event, _ isUpdate: Bool) -> Void

    /// With `from`, first reads what the log still has since then.
    init(all: Bool, from: Date? = nil, emit: @escaping (Event, Bool) -> Void) {
        self.all = all; self.emit = emit; backfill = from != nil; last = from ?? Date()
    }

    /// Starts a new stream, which first reads what the log has collected in the meantime.
    func restart() {
        lock.lock(); defer { lock.unlock() }
        if let stream, stream.isRunning { stream.terminate() }
    }

    /// Ends the `log` child, which would otherwise outlive us.
    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopping = true
        if let stream, stream.isRunning { stream.terminate() }
    }

    /// `attached` gets the time since when nothing is missed, for every new stream. `ended` gets the reason why one stopped.
    func run(attached: (Date) -> Void, ended: (String) -> Void) throws -> Never {
        var wait: UInt32 = 1, first = !backfill
        while true {
            let started = Date()
            let (p, out, err) = LogTool.process(["stream", "--level", "info", "--style", "ndjson", "--predicate", Correlator.predicate])
            lock.lock()
            if stopping { exit(0) }
            do { try p.run() } catch { lock.unlock(); throw LogFailure(message: "could not run /usr/bin/log: \(error.localizedDescription)") }
            stream = p
            lock.unlock()

            var skipUntil = Date.distantPast, isAttached = false
            LogTool.forEachLine(of: out.fileHandleForReading) { line in
                if !isAttached {
                    // `log` prints a header and is attached about 10 ms later. From then on it buffers, so together the two cover the gap.
                    isAttached = true
                    usleep(50_000)
                    let since = Date()
                    last = min(last, since) // someone may have set the clock back
                    if !first {
                        // An hour is far more than the log keeps, and bounds the work after a long quiet time.
                        try? LogTool.show(from: max(last, since.addingTimeInterval(-3600))) { if $0.time > self.last { self.take($0) } }
                        finishBackfill()
                        skipUntil = last
                    }
                    first = false
                    attached(since)
                }
                if let e = LogEntry(ndjson: line), e.time > skipUntil { take(e) }
            }
            p.waitUntilExit()
            let complaint = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            lock.lock(); let done = stopping; lock.unlock()
            if done { exit(0) }
            wait = Date().timeIntervalSince(started) > 60 ? 1 : min(wait * 2, 30)
            ended("`log stream` ended (\(complaint.isEmpty ? "status \(p.terminationStatus)" : printable(complaint))). Restarting in \(wait) s.")
            sleep(wait)
        }
    }

    private func take(_ entry: LogEntry) {
        last = max(last, entry.time)
        if entry.isFromNetworkAgent {
            correlator.ingest(entry)
            for b in correlator.blocks where b.bundleID != nil && shownBlocks.insert("\(b.pid) \(b.uuid)").inserted {
                var event = inspector.event(b)
                event.count = nil // it has only just begun
                emit(event, false)
            }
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
                event.answer = Event.Answer(value: result.value, reason: result.reason, time: entry.time)
                if r.kind == .prompt { event.kind = .prompt }
                shown[id] = event
                emit(event, true)
            } else if r.delayed, !event.delayed {
                event.delayed = true
                shown[id] = event
                emit(event, true)
            }
        } else if r.kind == .prompt || ((all || r.kind == .maybe) && r.result != nil) {
            show(r)
        }
        if correlator.requests.count > 200 { tidy(entry.time) }
    }

    private func show(_ r: Request) {
        let event = inspector.event(r, captured: captured[ObjectIdentifier(r)])
        shown[ObjectIdentifier(r)] = event
        emit(event, false)
    }

    /// Live, the line that proves a prompt always comes. Here it can be gone, and no line will follow.
    private func finishBackfill() {
        for r in correlator.requests where r.kind == .maybe && shown[ObjectIdentifier(r)] == nil && last.timeIntervalSince(r.time) > 5 { show(r) }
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
