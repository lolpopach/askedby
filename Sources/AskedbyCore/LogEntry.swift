import Foundation

/// One line of `log show --style ndjson` or `log stream --style ndjson`.
public struct LogEntry: Sendable {
    public let time: Date
    public let process: String
    public let pid: Int32
    public let thread: UInt64
    public let activity: UInt64
    public let message: String

    public init(time: Date, process: String, pid: Int32, thread: UInt64, activity: UInt64, message: String) {
        self.time = time; self.process = process; self.pid = pid
        self.thread = thread; self.activity = activity; self.message = message
    }

    /// nil for lines that are not log events (the header of `log stream`, the trailer of `log show`).
    public init?(ndjson line: Data) {
        guard line.first == UInt8(ascii: "{"),
              let o = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
              let message = o["eventMessage"] as? String,
              let process = o["processImagePath"] as? String,
              let stamp = o["timestamp"] as? String, let time = Self.parse(stamp),
              let pid = (o["processID"] as? NSNumber)?.int32Value
        else { return nil }
        self.init(time: time, process: process, pid: pid,
                  thread: (o["threadID"] as? NSNumber)?.uint64Value ?? 0,
                  activity: (o["activityIdentifier"] as? NSNumber)?.uint64Value ?? 0, message: message)
    }

    /// Any program can write to the log under Apple's subsystem names, so the sender's path decides.
    public var isFromTCC: Bool {
        process.hasPrefix(Self.tccFolder) && process.hasSuffix("/tccd")
    }
    public var isFromNetworkAgent: Bool { process == Self.networkAgent }
    /// These lines prove a prompt, and macOS drops them within seconds or minutes, before all others.
    public var isShortLived: Bool { isFromTCC && message.hasPrefix("AUTHREQ_") }
    static let tccFolder = "/System/Library/PrivateFrameworks/TCC.framework/", networkAgent = "/usr/libexec/UserEventAgent"

    /// "2026-12-30 01:11:45.523000+0700". By hand because DateFormatter drops the microseconds,
    /// which are needed to tell a process from a later one with the same pid.
    static func parse(_ s: String) -> Date? {
        let n = s.split(whereSeparator: { !$0.isASCII || !$0.isNumber }).map(String.init), whole = n.compactMap { Int32($0) }
        guard n.count == 8, whole.count == 8, let sign = s.last(where: { $0 == "+" || $0 == "-" }), n[7].count == 4,
              let zone = Int(n[7]), let fraction = Double("0." + n[6]) else { return nil }
        var t = tm()
        t.tm_year = whole[0] &- 1900; t.tm_mon = whole[1] &- 1; t.tm_mday = whole[2]
        t.tm_hour = whole[3]; t.tm_min = whole[4]; t.tm_sec = whole[5]
        let offset = (zone / 100 * 60 + zone % 100) * 60 * (sign == "-" ? -1 : 1)
        return Date(timeIntervalSince1970: Double(timegm(&t) - offset) + fraction)
    }
}
