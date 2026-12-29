import Foundation

extension Event {
    /// The same prompt, seen twice: live and in the log, or before and after a restart.
    /// Log lines expire one by one, so two readings can start at slightly different lines and one can lack a process.
    public func isSamePrompt(as other: Event) -> Bool {
        let gap = abs(time.timeIntervalSince(other.time))
        guard service == other.service, target == nil || other.target == nil || target == other.target else { return false }
        if kind == .localNetwork { return other.kind == .localNetwork && blamed?.pid == other.blamed?.pid && grantee == other.grantee && gap < 3600 }
        return gap < 2 && (askedBy == nil || other.askedBy == nil || askedBy?.pid == other.askedBy?.pid)
    }

    /// Keeps what was seen first, when the processes were still there, and adds what is new.
    public func adding(_ new: Event) -> Event {
        var e = self
        if new.kind == .prompt { e.kind = .prompt }
        e.askedBy = askedBy ?? new.askedBy
        if e.askedBy != nil { e.askedByNote = nil }
        e.blamed = blamed ?? new.blamed
        e.grantee = grantee ?? new.grantee
        e.target = target ?? new.target
        if ancestry.isEmpty, !new.ancestry.isEmpty { e.ancestry = new.ancestry; e.ancestryNote = new.ancestryNote }
        e.answer = answer ?? new.answer
        e.delayed = delayed || new.delayed
        e.count = [count, new.count].compactMap { $0 }.max()
        return e
    }
}

extension Array where Element == Event {
    /// Returns the merged event when it says something new.
    @discardableResult
    public mutating func merge(_ event: Event) -> Event? {
        guard let i = lastIndex(where: { $0.isSamePrompt(as: event) }) else { append(event); return event }
        let merged = self[i].adding(event)
        if merged == self[i] { return nil }
        self[i] = merged
        return merged
    }
}

private let timeFormat = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

func decode<T: Decodable>(_ type: T.Type, _ data: Data) -> T? {
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .custom { try timeFormat.parse($0.singleValueContainer().decode(String.self)) }
    return try? decoder.decode(type, from: data)
}
