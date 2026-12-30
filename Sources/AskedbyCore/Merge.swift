import Darwin
import Foundation

/// When this Mac was started. After that, macOS uses the same ids again.
private let lastBoot: Date = {
    var t = timeval(), size = MemoryLayout<timeval>.size
    return sysctlbyname("kern.boottime", &t, &size, nil, 0) == 0 ? Date(timeIntervalSince1970: Double(t.tv_sec)) : .distantPast
}()

/// Events by id. Nothing else joins two events: not the time, the permission or the process.
public struct EventList {
    /// nil: left out, because the same request is there in full.
    private(set) var slots: [Event?] = []
    public var events: [Event] { slots.compactMap { $0 } }
    private let bootedAt: Date
    private var index: [String: [Int]] = [:]
    /// By activity: requests with a message id, and lines that nobody can tie to one.
    private var complete: [Substring: [Int]] = [:], loose: [Substring: [Int]] = [:]

    public init(_ events: [Event] = [], bootedAt: Date? = nil) { self.bootedAt = bootedAt ?? lastBoot; events.forEach { merge($0) } }

    /// What is known about this very request, not about another one that had the same id.
    public func known(_ event: Event) -> Event? { position(of: event).flatMap { slots[$0] } }

    /// Only the one nearest in time: what lies between two requests with the same id belongs to neither for certain.
    func position(of event: Event) -> Int? {
        if event.id.hasSuffix("/-") { return loose[activity(event), default: []].first { isSameLine(event, slots[$0]!) } }
        return index[event.id]?.min { abs(slots[$0]!.time.timeIntervalSince(event.time)) < abs(slots[$1]!.time.timeIntervalSince(event.time)) }
            .flatMap { slots[$0]!.isSameRequest(event, bootedAt: bootedAt) ? $0 : nil }
    }

    /// `<tccd's pid>.<activity>/<message id>`, or `<tccd's pid>.<activity>-<time>/-` for a line that nothing ties to a request.
    private func activity(_ event: Event) -> Substring { event.id.prefix { $0 != "/" && $0 != "-" } }

    /// Returns the merged event when it says something new.
    @discardableResult
    public mutating func merge(_ event: Event) -> Event? { place(event).news }

    /// `at` is nil if the event is left out.
    mutating func place(_ event: Event) -> (at: Int?, news: Event?) {
        var event = event
        if let i = position(of: event) {
            if event.id.hasSuffix("/-") { return (i, nil) }
            let old = slots[i]!, merged = old.adding(event)
            slots[i] = merged
            return (i, merged == old ? nil : merged)
        }
        if event.kind != .localNetwork {
            let activity = activity(event)
            if event.id.hasSuffix("/-") {
                if complete[activity, default: []].contains(where: { isLeftover(event, of: slots[$0]!) }) { return (nil, nil) }
            } else {
                // One request per activity, as in `Correlator`: with a second one, nobody knows which line was about which.
                for i in complete[activity, default: []] where !isLongAgo(slots[i]!, event) {
                    slots[i]!.doubtActivity()
                    event.doubtActivity()
                }
                let gone = loose[activity, default: []].filter { isLeftover(slots[$0]!, of: event) }
                if !gone.isEmpty { loose[activity]!.removeAll { gone.contains($0) } }
                for i in gone { index[slots[i]!.id] = nil; slots[i] = nil }
            }
        }
        slots.append(event)
        add(event, at: slots.count - 1)
        return (slots.count - 1, event)
    }

    /// So long ago, or before a restart, that the numbers mean something else.
    private func isLongAgo(_ a: Event, _ b: Event) -> Bool {
        let (a, b) = (min(a.time, b.time), max(a.time, b.time))
        return b.timeIntervalSince(a) > 86400 || a < bootedAt && b >= bootedAt
    }

    /// Lines that nobody can tie to a request, next to one that is there in full, are not another request. They are left out, not
    /// joined, and only if nothing speaks against it: a refusal or a prompt never disappears.
    private func isLeftover(_ rest: Event, of whole: Event) -> Bool {
        rest.attribution == .missing && abs(rest.time.timeIntervalSince(whole.time)) < 5
            && (rest.service == whole.service || rest.service == Event.unknownService) && (rest.kind != .prompt || whole.kind == .prompt)
    }

    /// `log stream` and `log show` give the same line times that are a few microseconds apart.
    private func isSameLine(_ a: Event, _ b: Event) -> Bool {
        abs(a.time.timeIntervalSince(b.time)) < 0.01 && a.service == b.service && a.kind == b.kind && a.delayed == b.delayed && a.blamed?.pid == b.blamed?.pid
    }

    private mutating func add(_ event: Event, at i: Int) {
        index[event.id, default: []].append(i)
        guard event.kind != .localNetwork else { return }
        if event.id.hasSuffix("/-") { loose[activity(event), default: []].append(i) } else { complete[activity(event), default: []].append(i) }
    }

    /// Keeps the newest.
    public mutating func keep(last n: Int) {
        guard slots.count > n else { return }
        slots = events.suffix(n)
        (index, complete, loose) = ([:], [:], [:])
        for (i, e) in slots.enumerated() { add(e!, at: i) }
    }
}

private let timeFormat = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

func decode<T: Decodable>(_ type: T.Type, _ data: Data) -> T? {
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .custom { try timeFormat.parse($0.singleValueContainer().decode(String.self)) }
    return try? decoder.decode(type, from: data)
}
