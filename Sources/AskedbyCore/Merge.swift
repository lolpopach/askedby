import Foundation

/// Events by id. Nothing else joins two events: not the time, the permission or the process.
public struct EventList {
    public private(set) var events: [Event] = []
    private var index: [String: Int] = [:]
    /// By activity: requests with a message id, and leftovers whose message id was lost.
    private var complete: [Substring: [Int]] = [:], leftover: [Substring: Int] = [:]

    public init(_ events: [Event] = []) { events.forEach { merge($0) } }

    public subscript(id: String) -> Event? { index[id].map { events[$0] } }

    func position(of id: String) -> Int? { index[id] }

    /// `<tccd's pid>.<activity>/<message id, or - if it was lost>`. Another tccd's activity is another one.
    private func parts(_ id: String) -> (activity: Substring, hasNoID: Bool) { (id.prefix { $0 != "/" }, id.hasSuffix("/-")) }

    /// Returns the merged event when it says something new.
    @discardableResult
    public mutating func merge(_ event: Event) -> Event? {
        // An id can come back after a restart of the Mac. A day apart it is another request.
        func near(_ i: Int) -> Bool { abs(events[i].time.timeIntervalSince(event.time)) < 86400 }
        if let i = index[event.id], near(i) {
            let merged = events[i].adding(event)
            if merged == events[i] { return nil }
            events[i] = merged
            return merged
        }
        // Leftovers of a request that is there in full are not another request. They are left out, not joined. One activity can hold
        // several requests, so only if nothing speaks against it: a refusal or a prompt never disappears.
        func isLeftover(_ rest: Event, of whole: Event) -> Bool {
            rest.attribution == .missing && abs(rest.time.timeIntervalSince(whole.time)) < 5
                && (rest.service == whole.service || rest.service == Event.unknownService) && (rest.kind != .prompt || whole.kind == .prompt)
        }
        let (activity, hasNoID) = parts(event.id)
        if event.kind != .localNetwork {
            if hasNoID, let all = complete[activity], all.contains(where: { isLeftover(event, of: events[$0]) }) { return nil }
            if !hasNoID, let i = leftover[activity], isLeftover(events[i], of: event) {
                index[events[i].id] = nil
                leftover[activity] = nil
                add(event, at: i)
                return event
            }
        }
        events.append(event)
        add(event, at: events.count - 1)
        return event
    }

    private mutating func add(_ event: Event, at i: Int) {
        events[i] = event
        index[event.id] = i
        guard event.kind != .localNetwork else { return }
        let (activity, hasNoID) = parts(event.id)
        if hasNoID { leftover[activity] = i } else { complete[activity, default: []].append(i) }
    }

    /// Keeps the newest.
    public mutating func keep(last n: Int) {
        guard events.count > n else { return }
        events.removeFirst(events.count - n)
        (index, complete, leftover) = ([:], [:], [:])
        for (i, e) in events.enumerated() { add(e, at: i) }
    }
}

private let timeFormat = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

func decode<T: Decodable>(_ type: T.Type, _ data: Data) -> T? {
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .custom { try timeFormat.parse($0.singleValueContainer().decode(String.self)) }
    return try? decoder.decode(type, from: data)
}
