import Foundation
import os
import AskedbyCore

/// Follows the log and explains each prompt as it appears.
final class Watcher {
    static let subsystem = "io.github.lolpopach.askedby"

    private let correlator = Correlator()
    private let inspector: Inspector
    private var captured: [Int: [Captured]] = [:]
    /// By `serial`, because an id can come back.
    private var shown: [Int: Event] = [:]
    private var shownBlocks = Set<ObjectIdentifier>()
    private var lines = 0
    /// The newest line, and the newest one of the kinds that macOS keeps for minutes.
    private var last: Date, lastLasting: LogEntry?
    private let all: Bool, backfill: Bool, pulse: Double, patience: Double, arguments: [String]
    private let emit: (Event, _ isUpdate: Bool) -> Void

    private let lock = NSLock()
    private var stream: Process?, stopping = false
    private var beat = 0, beatSeen = 0, isCatchingUp = false
    private var lost = 0

    /// Lines, requests and blocks that were given up because there were too many.
    var dropped: Int { lock.lock(); defer { lock.unlock() }; return lost }

    /// With `from`, first reads what the log still has since then. `pulse`: seconds between two tests of the stream,
    /// `patience`: how long a test may take.
    init(all: Bool, from: Date? = nil, fullArguments: Bool, pulse: Double = 60, patience: Double = 10, emit: @escaping (Event, Bool) -> Void) {
        self.all = all; self.emit = emit; self.pulse = pulse; self.patience = patience; backfill = from != nil; last = from ?? Date()
        inspector = Inspector(fullArguments: fullArguments)
        // Its own test lines, and nobody else's.
        arguments = ["stream", "--level", "info", "--style", "ndjson", "--predicate",
                     "(\(Correlator.predicate)) OR (processIdentifier == \(getpid()) AND subsystem == \"\(Self.subsystem)\")"]
    }

    /// SIGKILL, because a stopped process does not react to anything else.
    private func end(_ p: Process?) { if let p, p.isRunning { kill(p.processIdentifier, SIGKILL) } }

    /// Ends the `log` child, which would otherwise outlive us.
    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopping = true
        end(stream)
    }

    /// `log stream` can hang or lose lines without a word. So write a line to the log and see if it comes back.
    private func startPulse(_ checked: @escaping () -> Void) -> DispatchSourceTimer {
        let logger = Logger(subsystem: Self.subsystem, category: "test")
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "pulse"))
        timer.schedule(deadline: .now() + min(5, pulse), repeating: pulse, leeway: .milliseconds(Int(pulse * 100)))
        timer.setEventHandler { [self] in
            lock.lock(); beat += 1; let n = beat, tested = stream; lock.unlock()
            logger.info("test line \(n, privacy: .public)")
            var left = Int(patience * 10)
            while left > 0 {
                usleep(100_000)
                lock.lock(); let isBack = beatSeen >= n; if !isCatchingUp { left -= 1 }; lock.unlock()
                if isBack { return checked() }
            }
            lock.lock(); defer { lock.unlock() }
            if tested === stream { end(tested) } // `run` starts a new one
        }
        timer.resume()
        return timer
    }

    enum Attached {
        /// Lines from now on.
        case new
        /// Every request since the last stream ended was still in the log.
        case withoutGap
        /// Lines may be missing since the last stream ended.
        case withGap(String)
    }

    /// Returns after `stop`. `attached`: a new stream runs. `checked`: a test line came back. `ended`: why a stream stopped.
    func run(attached: @escaping (Attached) -> Void, checked: @escaping () -> Void = {}, ended: (String) -> Void) throws {
        let timer = startPulse(checked)
        defer { timer.cancel() }
        var wait: UInt32 = 1, first = true
        while true {
            let started = DispatchTime.now().uptimeNanoseconds
            let (p, out, err) = LogTool.process(arguments)
            lock.lock()
            if stopping { lock.unlock(); return }
            do { try p.run() } catch { lock.unlock(); throw LogFailure(message: "could not run /usr/bin/log: \(error.localizedDescription)") }
            stream = p
            lock.unlock()

            var skipUntil = Date.distantPast, skipEnd = started, isAttached = false
            let queue = LineQueue(reading: out.fileHandleForReading)
            while let batch = queue.next() { autoreleasepool {
                if !isAttached {
                    // `log` prints a header and is attached about 10 ms later. From then on it buffers, so together the two cover the gap.
                    isAttached = true
                    usleep(50_000)
                    if first {
                        attached(.new)
                        if backfill { _ = catchUp() }
                    } else {
                        attached(catchUp())
                    }
                    if backfill || !first { skipUntil = last; skipEnd = DispatchTime.now().uptimeNanoseconds + 10_000_000_000 }
                    first = false
                }
                for line in batch.lines {
                    guard let e = LogEntry(ndjson: line) else { continue }
                    if e.pid == getpid() { heard(e); continue }
                    // Buffered lines that `catchUp` has read already. Not for long: someone may set the clock back.
                    if e.time <= skipUntil, DispatchTime.now().uptimeNanoseconds < skipEnd { continue }
                    take(e)
                }
                lock.lock(); lost += batch.lost + correlator.takeDropped(); lock.unlock()
            } }
            p.waitUntilExit()
            let complaint = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            lock.lock(); let done = stopping; lock.unlock()
            if done { return }
            wait = DispatchTime.now().uptimeNanoseconds - started > 60_000_000_000 ? 1 : min(wait * 2, 30)
            ended("`log stream` ended (\(complaint.isEmpty ? "status \(p.terminationStatus)" : printable(complaint))). Restarting in \(wait) s.")
            sleep(wait)
        }
    }

    private func heard(_ e: LogEntry) {
        guard let n = Int(e.message.split(separator: " ").last ?? "") else { return }
        lock.lock(); beatSeen = max(beatSeen, n); lock.unlock()
    }

    /// Reads what the log has collected since the last line. No request is missing if the last lasting line is still there: macOS
    /// drops the oldest first. The AUTHREQ lines do not last (5 s on a busy Mac), so a prompt from the gap can end up as `maybe`.
    private func catchUp() -> Attached {
        lock.lock(); isCatchingUp = true; lock.unlock()
        defer { lock.lock(); isCatchingUp = false; lock.unlock() }
        let now = Date(), marker = lastLasting
        last = min(last, now) // someone may have set the clock back
        // An hour is far more than the log keeps, and bounds the work after a long quiet time.
        let from = max(min(last, marker?.time ?? last).addingTimeInterval(-1), now.addingTimeInterval(-3600)), end = last
        var found = false
        do {
            try LogTool.show(from: from) { e in
                // The two commands give the same line times that are a few microseconds apart.
                if let marker, abs(e.time.timeIntervalSince(marker.time)) < 0.001, e.thread == marker.thread, e.message == marker.message { found = true }
                if e.time > end { take(e) }
            }
        } catch { return .withGap((error as? LogFailure)?.message ?? "\(error)") }
        finishBackfill()
        return found ? .withoutGap : .withGap("macOS had already dropped lines from before")
    }

    private func take(_ entry: LogEntry) {
        last = max(last, entry.time)
        if entry.isFromTCC, !entry.isShortLived { lastLasting = entry }
        lines += 1
        if lines % 500 == 0 { tidy(entry.time) }
        if entry.isFromNetworkAgent {
            if let b = correlator.ingestBlock(entry), b.bundleID != nil, shownBlocks.insert(ObjectIdentifier(b)).inserted {
                var event = inspector.event(b)
                event.count = nil // it has only just begun
                emit(event, false)
            }
            return
        }
        guard let r = correlator.ingest(entry) else { return }
        // First thing: a short-lived process may be gone a moment later.
        if all || r.canPrompt, captured[r.serial] == nil, let line = Inspector.capture(r) { captured[r.serial] = line }
        if let old = shown[r.serial] {
            var new = old.adding(Event(r))
            if old.attribution == .missing, case .proven = r.verdict { new = old.adding(inspector.event(r, captured: captured[r.serial])) }
            if new != old { shown[r.serial] = new; emit(new, true) }
        } else if r.kind == .prompt || ((all || r.kind == .maybe) && r.isFinished) {
            show(r)
        }
    }

    private func show(_ r: Request) {
        let event = inspector.event(r, captured: captured[r.serial])
        shown[r.serial] = event
        emit(event, false)
    }

    /// Live, the line that proves a prompt always comes. Here it can be gone, and no line will follow.
    private func finishBackfill() {
        for r in correlator.requests where r.kind == .maybe && shown[r.serial] == nil && last.timeIntervalSince(r.time) > 5 { show(r) }
    }

    /// Prompts can wait for hours, silent checks are finished at once.
    private func tidy(_ now: Date) {
        correlator.forget(before: now.addingTimeInterval(-60), keep: { self.shown[$0.serial] != nil && now.timeIntervalSince($0.time) < 86400 && $0.result == nil })
        shownBlocks.formIntersection(correlator.blocks.map { ObjectIdentifier($0) })
        let alive = Set(correlator.requests.map(\.serial))
        captured = captured.filter { alive.contains($0.key) }
        shown = shown.filter { alive.contains($0.key) }
    }
}
