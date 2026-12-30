import Foundation

/// One permission request, put together from several log lines.
public final class Request {
    public enum Kind: String, Codable, Sendable {
        /// macOS logged that it was prompting.
        case prompt
        /// macOS had no stored answer, but the line that says whether it prompted is not in the log (any more).
        case maybe
        /// Answered silently.
        case check
    }

    public let time: Date
    /// Counts up, so that it is never used twice in one run.
    public let serial: Int
    /// The same request has the same id in the live stream and in the log: tccd's pid, the activity and the message id.
    public var id: String { "\(origin)/\(messageID ?? "-")" }
    let origin: String
    var messageID: String?
    var evidence = Evidence()

    public var service: String? { evidence.service }
    public var grantee: String? { evidence.grantee }
    public var verdict: Verdict { evidence.verdict }
    /// Log lines that could not be trusted.
    public var unreadable: [String] { evidence.lines }
    /// tccd held the dialog back. Seen when the screen was locked.
    public internal(set) var delayed = false
    /// `authValue` and `authReason` of the final answer.
    public internal(set) var result: (value: Int, reason: Int)?

    /// false once a line says that this request never shows anything.
    public var canPrompt: Bool { preflight != true && !neverPrompts }

    var prompted = false, sawContext = false, neverPrompts = false
    var preflight: Bool?
    var storedAnswerUnknown = false
    public internal(set) var answerDelay: TimeInterval = 0

    init(time: Date, serial: Int, origin: String) { self.time = time; self.serial = serial; self.origin = origin }

    public var kind: Kind {
        if prompted { return .prompt }
        if sawContext || neverPrompts || preflight == true || !storedAnswerUnknown { return .check }
        if let result {
            // No stored answer at first, then one from the user: only a prompt does that.
            if result.reason == 2 { return .prompt }
            // tccd answers by itself within milliseconds. Anything slower may have waited for a person.
            return answerDelay < 1 ? .check : .maybe
        }
        return .maybe
    }
}

/// Blocked traffic to the local network. macOS logs neither who sent it nor whether it showed a prompt.
public final class NetworkBlock {
    /// The app macOS holds responsible, not the process that sent the traffic.
    public let pid: Int32
    public var id: String { "lan/\(pid)/\(uuid)" }
    /// LC_UUID of that app's main executable.
    public let uuid: String
    public let first: Date
    public internal(set) var last: Date
    public internal(set) var count = 1
    /// Set when macOS could tie the traffic to an app. Without it macOS ignores the block and cannot prompt.
    public internal(set) var bundleID: String?

    init(pid: Int32, uuid: String, time: Date) { self.pid = pid; self.uuid = uuid; first = time; last = time }
}

/// Turns log lines into requests. Feed it lines in the order in which they were logged.
public final class Correlator {
    public private(set) var requests: [Request] = []
    public private(set) var blocks: [NetworkBlock] = []
    /// Oldest line that can prove a prompt. On macOS 27.3.1 these were gone within minutes.
    public private(set) var oldestPromptLine: Date?
    public private(set) var oldestLine: Date?
    /// Requests and blocks that were given up unfinished because there were too many.
    public private(set) var dropped = 0

    /// `dropped` since the last call.
    public func takeDropped() -> Int { defer { dropped = 0 }; return dropped }

    private var byContext: [String: Request] = [:]
    private var byMessageID: [String: Request] = [:]
    private var blockByThread: [UInt64: NetworkBlock] = [:]
    private var blockByProcess: [String: NetworkBlock] = [:]
    private var serial = 0
    private let limit: Int
    private let wantsChecks: Bool

    /// Holds at most `limit` requests. `wantsChecks`: finished silent checks count as a loss too.
    public init(limit: Int = 2000, wantsChecks: Bool = false) { self.limit = limit; self.wantsChecks = wantsChecks }

    /// What `log` needs to send. The path keeps out other programs that call themselves tccd.
    /// Info lines outlive the AUTHREQ lines, so both are read.
    public static let predicate = """
        (processImagePath BEGINSWITH "\(LogEntry.tccFolder)" AND process == "tccd" AND subsystem == "com.apple.TCC" AND (eventMessage BEGINSWITH "AUTHREQ_" \
        OR eventMessage BEGINSWITH "AttributionChain: " OR eventMessage BEGINSWITH "Handling access request" \
        OR eventMessage BEGINSWITH "Delaying prompt" OR eventMessage BEGINSWITH "Prompting for access" \
        OR (eventMessage BEGINSWITH "REQUEST_MSG" AND eventMessage CONTAINS "TCCAccessRequest") \
        OR (eventMessage BEGINSWITH "REPLY_MSG" AND eventMessage CONTAINS "auth_value") \
        OR (eventMessage BEGINSWITH "Service kTCC" AND eventMessage CONTAINS "does not allow prompting"))) \
        OR (processImagePath == "\(LogEntry.networkAgent)" AND subsystem == "com.apple.networkextension" \
        AND (eventMessage BEGINSWITH "Got local network blocked" OR eventMessage BEGINSWITH "Found bundle ID" \
        OR eventMessage BEGINSWITH "Failed to find bundle ID"))
        """

    /// Returns the request that the line belongs to, if any.
    @discardableResult
    public func ingest(_ e: LogEntry) -> Request? {
        if e.isFromNetworkAgent { ingestBlock(e); return nil }
        guard e.isFromTCC else { return nil }
        oldestLine = oldestLine ?? e.time
        let m = e.message
        if m.hasPrefix("AUTHREQ_") { oldestPromptLine = oldestPromptLine ?? e.time }

        if m.hasPrefix("REQUEST_MSG: msgID=") {
            let r = add(e)
            // "(null)" when one tccd passes a request on to the other.
            if let id = field("msgID", in: m), id != "(null)" {
                r.messageID = id
                byMessageID[key(e, id)] = r
                r.evidence.message(id: id, m)
            }
            r.evidence.request(m)
            r.preflight = only(m, "\n\tpreflight=").map { $0.hasPrefix("true") }
            return r
        }
        if let text = after("AttributionChain: ", m) {
            let r = current(e)
            r.evidence.chain(text, m)
            return r
        }
        if let text = after("AUTHREQ_ATTRIBUTION: ", m) {
            let r = request(e)
            r.sawContext = true
            let head = ", attribution={"
            if let start = text.range(of: head), text.hasSuffix(", },") || hasCutMark(m) {
                r.evidence.chain(String(text[start.upperBound...].dropLast(hasCutMark(m) ? 0 : 3)), m)
            } else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_CTX: ") {
            let r = request(e)
            r.sawContext = true
            r.preflight = field("preflight", in: m).map { $0 == "yes" }
            return r
        }
        if let text = after("AUTHREQ_PROMPTING: ", m) {
            let r = request(e)
            r.prompted = true
            r.evidence.service(field("service", in: text).flatMap { serviceName($0) }, m)
            var tail = text[...]
            while tail.last == " " || tail.last == "," { tail.removeLast() }
            if let start = tail.range(of: ", subject=") { r.evidence.subject(String(tail[start.upperBound...]), m) }
            else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if let text = after("AUTHREQ_RESULT: ", m) {
            guard let value = field("authValue", in: text).flatMap({ Int($0) }), let reason = field("authReason", in: text).flatMap({ Int($0) }) else { return nil }
            // The result can come long after the other lines expired; alone it says nothing.
            guard let r = byMessageID[key(e, field("msgID", in: text) ?? "")] else { return nil }
            return answered(r, value, reason, e)
        }
        if m.hasPrefix("REPLY_MSG: ") {
            // One tab: the answer itself, not an entry in a list of stored answers.
            guard let value = only(m, "\n\tauth_value=").flatMap(leadingNumber), let reason = only(m, "\n\tauth_reason=").flatMap(leadingNumber),
                  let r = byContext[context(e)] else { return nil }
            return answered(r, value, reason, e)
        }
        if let text = after("Handling access request to ", m) {
            let r = current(e)
            r.evidence.service(serviceName(text), m)
            if let from = text.range(of: ", from "), let to = text.range(of: ", ReqResult(", options: .backwards), from.upperBound <= to.lowerBound {
                r.evidence.subject(String(text[from.upperBound..<to.lowerBound]), m)
                r.storedAnswerUnknown = text[to.upperBound...].hasPrefix("Auth Right: Unknown")
            } else { r.evidence.doubt(hasCutMark(m) ? cutOff : newFormat, m) }
            return r
        }
        if let text = after("Handling access request: ", m) {
            let r = current(e)
            r.evidence.service(serviceName(text), m)
            r.storedAnswerUnknown = text.contains(", authValue: 1,")
            return r
        }
        if m.hasPrefix("Delaying prompt for ") {
            let r = current(e)
            r.prompted = true
            r.delayed = true
            return r
        }
        if m.hasPrefix("Prompting for access to indirect object ") {
            let r = current(e)
            r.prompted = true
            r.evidence.indirect()
            return r
        }
        if m.hasPrefix("Service kTCC"), m.contains("does not allow prompting") {
            let r = current(e)
            r.neverPrompts = true
            return r
        }
        return nil
    }

    private func answered(_ r: Request, _ value: Int, _ reason: Int, _ e: LogEntry) -> Request {
        r.result = (value, reason)
        r.answerDelay = max(0, e.time.timeIntervalSince(r.time))
        return r
    }

    /// For a long-running watch: drop old requests, except those that are still waiting for an answer.
    public func forget(before cutoff: Date, keep: (Request) -> Bool) {
        requests.removeAll { $0.time < cutoff && !keep($0) }
        blocks.removeAll { $0.last < cutoff.addingTimeInterval(-3600) }
        rebuild()
    }

    /// Someone can cause requests faster than anyone could read them. Memory and time stay bounded, and the loss is counted.
    /// Always goes down to half, so that the work per line stays the same.
    private func makeRoom(_ now: Date) {
        let before = requests.count
        requests.removeAll { $0.kind == .check && ($0.result != nil || abs(now.timeIntervalSince($0.time)) > 5) }
        if wantsChecks { dropped += before - requests.count }
        let extra = requests.count - limit / 2
        if extra > 0 { requests.removeFirst(extra); dropped += extra }
        rebuild()
    }

    private func rebuild() {
        let alive = Set(requests.map(\.serial))
        byContext = byContext.filter { alive.contains($0.value.serial) }
        byMessageID = byMessageID.filter { alive.contains($0.value.serial) }
        blockByProcess = Dictionary(blocks.map { ("\($0.pid) \($0.uuid)", $0) }, uniquingKeysWith: { $1 })
        blockByThread = blockByThread.filter { blockByProcess["\($0.value.pid) \($0.value.uuid)"] === $0.value }
    }

    // MARK: Finding the request a line belongs to

    private func context(_ e: LogEntry) -> String { "\(e.pid) \(e.thread) \(e.activity)" }
    /// Two tccd processes (one per user, one for the system) forward requests to each other under the same id.
    private func key(_ e: LogEntry, _ id: String) -> String { "\(e.pid) \(id)" }

    private func add(_ e: LogEntry) -> Request {
        if requests.count >= limit { makeRoom(e.time) }
        serial += 1
        let r = Request(time: e.time, serial: serial, origin: "\(e.pid).\(e.activity)")
        requests.append(r)
        if e.activity != 0 { byContext[context(e)] = r } // without an activity nothing ties two lines together
        return r
    }

    /// Lines without an id belong to the request the same thread is working on, in the same activity.
    /// The clock can jump both ways, hence `abs`.
    private func current(_ e: LogEntry) -> Request {
        if let r = byContext[context(e)], abs(e.time.timeIntervalSince(r.time)) < 5 { return r }
        return add(e)
    }

    private func request(_ e: LogEntry) -> Request {
        guard let id = field("msgID", in: e.message), id != "(null)" else { return current(e) }
        // A pid that is used again brings its message ids back.
        if let r = byMessageID[key(e, id)], abs(e.time.timeIntervalSince(r.time)) < 5 { return r }
        var r = current(e)
        if let other = r.messageID, other != id { r = add(e) } // the first lines of this message were lost
        r.messageID = id
        r.evidence.message(id: id, e.message)
        byMessageID[key(e, id)] = r
        return r
    }

    // MARK: Local network

    /// Returns the block that the line belongs to, if any.
    @discardableResult
    public func ingestBlock(_ e: LogEntry) -> NetworkBlock? {
        guard e.isFromNetworkAgent else { return nil }
        if e.message.hasPrefix("Got local network blocked notification: ") {
            guard let pid = field("pid", in: e.message, separator: ": ").flatMap({ Int32($0) }),
                  let uuid = field("uuid", in: e.message, separator: ": ") else { return nil }
            let block: NetworkBlock
            if let known = blockByProcess["\(pid) \(uuid)"] { block = known; block.last = e.time; block.count += 1 } else {
                if blocks.count >= 500 {
                    // Blocks without a bundle id never lead to a prompt.
                    dropped += blocks.prefix(250).filter { $0.bundleID != nil }.count
                    blocks.removeFirst(250)
                    rebuild()
                }
                block = NetworkBlock(pid: pid, uuid: uuid, time: e.time)
                blocks.append(block)
                blockByProcess["\(pid) \(uuid)"] = block
            }
            blockByThread[e.thread] = block
            return block
        }
        if let id = after("Found bundle ID: ", e.message) {
            let block = blockByThread.removeValue(forKey: e.thread)
            block?.bundleID = id
            return block
        }
        if e.message.hasPrefix("Failed to find bundle ID") { blockByThread.removeValue(forKey: e.thread) }
        return nil
    }
}

// MARK: Small text helpers

private func after(_ prefix: String, _ text: String) -> String? {
    text.hasPrefix(prefix) ? String(text.dropFirst(prefix.count)) : nil
}

/// The value after the first `name=`, up to the next comma. Only for numbers and names that Apple writes.
private func field(_ name: String, in text: String, separator: String = "=") -> String? {
    guard let r = text.range(of: name + separator) else { return nil }
    return String(text[r.upperBound...].prefix(while: { $0 != "," && $0 != "\n" }))
}

/// The text after `key`, unless the key appears twice.
private func only(_ text: String, _ key: String) -> Substring? {
    let parts = text.components(separatedBy: key)
    return parts.count == 2 ? parts[1][...] : nil
}

private func leadingNumber(_ text: Substring) -> Int? { Int(text.prefix(while: \.isNumber)) }
