import Foundation

/// Turns lines that come in live into events: a prompt as soon as it is known, and again when there is news about it, also when a
/// later line puts it in doubt. `Captured` is what was seen of a process while it was still there.
public final class Follower<Captured> {
    public let correlator: Correlator
    private var captured: [Int: Captured] = [:]
    /// By `serial`, because an id can come back.
    private var shown: [Int: Event] = [:]
    private var shownBlocks: [ObjectIdentifier: Event] = [:]
    private var lines = 0
    private let all: Bool
    private let capture: (Request) -> Captured?, look: (Request, Captured?) -> Event, lookAtBlock: (NetworkBlock) -> Event
    private let emit: (Event, _ isUpdate: Bool) -> Void

    public init(all: Bool, correlator: Correlator = Correlator(), capture: @escaping (Request) -> Captured?, look: @escaping (Request, Captured?) -> Event, lookAtBlock: @escaping (NetworkBlock) -> Event, emit: @escaping (Event, Bool) -> Void) {
        self.all = all; self.correlator = correlator; self.capture = capture; self.look = look; self.lookAtBlock = lookAtBlock; self.emit = emit
    }

    public func take(_ entry: LogEntry) {
        lines += 1
        if lines % 500 == 0 { tidy(entry.time) }
        if entry.isFromNetworkAgent {
            if let b = correlator.ingestBlock(entry), b.bundleID != nil, shownBlocks[ObjectIdentifier(b)] == nil {
                var event = lookAtBlock(b)
                event.count = nil // it has only just begun
                shownBlocks[ObjectIdentifier(b)] = event
                emit(event, false)
            }
            return retract()
        }
        let found = correlator.ingest(entry)
        retract()
        guard let r = found else { return }
        // First thing: a short-lived process may be gone a moment later.
        if all || r.canPrompt, captured[r.serial] == nil, let line = capture(r) { captured[r.serial] = line }
        if shown[r.serial] != nil { update(r) } else if r.prompted || ((all || r.kind == .maybe) && r.isFinished) { show(r) }
    }

    /// Lines before `time` are known to be missing.
    public func missed(until time: Date) {
        correlator.isIncomplete = false
        correlator.flood(at: time)
        retract()
    }

    private func show(_ r: Request) {
        let event = look(r, captured[r.serial])
        shown[r.serial] = event
        emit(event, false)
    }

    private func update(_ r: Request) {
        guard let old = shown[r.serial] else { return }
        var new = old.adding(Event(r))
        if old.attribution == .missing, case .proven = r.verdict { new = old.adding(look(r, captured[r.serial])) }
        if new != old { shown[r.serial] = new; emit(new, true) }
    }

    /// Takes back what a later line has put in doubt.
    private func retract() {
        correlator.takeSpoiled().forEach(update)
        for b in correlator.takeSpoiledBlocks() {
            guard let old = shownBlocks[ObjectIdentifier(b)] else { continue }
            let new = old.adding(Event(b, app: nil, candidates: nil))
            if new != old { shownBlocks[ObjectIdentifier(b)] = new; emit(new, true) }
        }
    }

    /// Live, the line that proves a prompt always comes. Here it can be gone, and no line will follow.
    public func finishBackfill(_ now: Date) {
        for r in correlator.requests where r.kind == .maybe && shown[r.serial] == nil && now.timeIntervalSince(r.time) > 5 { show(r) }
    }

    /// Prompts can wait for hours, and for a day a second request in the same activity can put one in doubt.
    private func tidy(_ now: Date) {
        correlator.forget(before: now.addingTimeInterval(-60), keep: { self.shown[$0.serial] != nil && $0.kind != .check && now.timeIntervalSince($0.time) < 86400 })
        let blocks = Set(correlator.blocks.map { ObjectIdentifier($0) }), alive = Set(correlator.requests.map(\.serial))
        shownBlocks = shownBlocks.filter { blocks.contains($0.key) }
        captured = captured.filter { alive.contains($0.key) }
        shown = shown.filter { alive.contains($0.key) }
    }
}
