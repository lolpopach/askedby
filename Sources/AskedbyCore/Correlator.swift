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
    /// Without an activity nothing ties lines together, so then a request without a message id is known by its time.
    public var id: String {
        if let messageID { return "\(origin)/\(messageID)" }
        return origin.hasSuffix(".0") ? "\(origin)-\(Int(time.timeIntervalSince1970 * 1e6))/-" : "\(origin)/-"
    }
    let origin: String
    /// When its last line with a message id was logged. Lines without one belong to it only shortly after that.
    var touched: Date
    var messageID: String?
    var evidence = Evidence()

    public var service: String? { evidence.service }
    public var grantee: String? { evidence.grantee }
    public var verdict: Verdict { evidence.verdict }
    /// Log lines that could not be trusted.
    public var unreadable: [String] { evidence.lines }
    /// tccd held the dialog back. Seen when the screen was locked.
    public internal(set) var delayed = false
    /// `authValue` and `authReason` of the final answer. The line that is left of it in the end has no message id. Where macOS
    /// showed something, such a line counts only if it is the answer of a person and no other request was open there.
    public var result: (value: Int, reason: Int)? { !hasTiedResult && (hadCompany || prompted && lastAnswer?.reason != 2) ? nil : lastAnswer }
    var lastAnswer: (value: Int, reason: Int)?
    /// Two requests of the same thread and activity were unanswered at the same time.
    var hadCompany = false

    /// false once a line says that this request never shows anything.
    public var canPrompt: Bool { preflight != true && !neverPrompts }

    var prompted = false, sawContext = false, neverPrompts = false, hasTiedResult = false
    var preflight: Bool?
    var storedAnswerUnknown = false
    public internal(set) var answerDelay: TimeInterval = 0

    init(time: Date, serial: Int, origin: String) { self.time = time; touched = time; self.serial = serial; self.origin = origin }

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
    /// Where the next answer belongs to a request of which only the result line is left.
    private var foreignAnswers: Set<String> = []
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

        // First which request a line belongs to: only from what macOS itself writes at its start, which is never cut.
        // Then `whole`, without which nothing else of it can be read.
        if m.hasPrefix("REQUEST_MSG: ") {
            let r = request(e, isNew: true)
            guard let line = r.evidence.whole(m) else { return r }
            r.evidence.request(line, m)
            // Text inside this message can imitate the key, because macOS does not escape quotes. The form of the message
            // with a version number has no such key, so there it can only be an imitation. Two are one too many.
            if !line.contains("\tTCCD_MSG_SPI_VERSION="), let (_, value) = line.split("\n\tpreflight=") { r.preflight = r.preflight ?? (value.after("true\n") != nil) }
            return r
        }
        if m.hasPrefix("AttributionChain: ") {
            let r = current(e)
            if let text = r.evidence.whole(m)?.after("AttributionChain: ") { r.evidence.chain(text, tied: false, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_ATTRIBUTION: ") {
            let r = request(e)
            r.sawContext = true
            guard let line = r.evidence.whole(m) else { return r }
            if let id = r.messageID, let text = line.after("AUTHREQ_ATTRIBUTION: msgID=\(id), attribution={")?.before(" },") { r.evidence.chain(text, tied: true, m) }
            else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_CTX: ") {
            let r = request(e)
            r.sawContext = true
            guard let line = r.evidence.whole(m) else { return r }
            if let (_, value) = line.split(", preflight=") { r.preflight = value.after("yes,") != nil }
            if r.messageID != nil, let (_, name) = line.split(", service=") { r.evidence.service(serviceName(name.text), tied: true, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_PROMPTING: ") {
            let r = request(e)
            r.prompted = true
            // The name of the permission stands before any foreign text, so it can be shown even if the rest was cut.
            let start = "AUTHREQ_PROMPTING: msgID=\(r.messageID ?? "(null)"), service=", name = after(start, m).flatMap { serviceName($0) }
            r.evidence.service(name, tied: r.messageID != nil, m)
            guard let line = r.evidence.whole(m) else { return r }
            if let name, let text = line.after(start + name + ", subject="), let subject = text.before(", ") ?? text.before(",") { r.evidence.subject(subject, tied: r.messageID != nil, m) }
            else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_RESULT: ") {
            // The result can come long after the other lines expired; alone it says nothing.
            // Its REPLY_MSG comes next, and must not go to another request.
            guard let id = messageID(m), let r = byMessageID[key(e, id)] else {
                if foreignAnswers.count > 1000 { foreignAnswers = [] }
                foreignAnswers.insert(context(e))
                return nil
            }
            work(on: r, e)
            guard let line = WholeLine(m), let value = line.number(", authValue="), let reason = line.number(", authReason=") else { return nil }
            if r.hasTiedResult { return r }
            r.hasTiedResult = true
            return answered(r, value, reason, e)
        }
        if m.hasPrefix("REPLY_MSG: ") {
            // One tab: the answer itself, not an entry in a list of stored answers.
            guard let line = WholeLine(m), let value = line.number("\n\tauth_value="), let reason = line.number("\n\tauth_reason="),
                  foreignAnswers.remove(context(e)) == nil, let r = byContext.removeValue(forKey: context(e)) else { return nil } // the request is finished, what follows is another
            return r.result == nil ? answered(r, value, reason, e) : r
        }
        if let text = after("Handling access request to ", m) {
            let r = current(e), name = serviceName(text)
            r.evidence.service(name, tied: false, m)
            guard let line = r.evidence.whole(m) else { return r }
            if let name, let rest = line.after("Handling access request to \(name), from "), let (subject, result) = rest.split(", ReqResult("), result.before(")") != nil {
                r.evidence.subject(subject, tied: false, m)
                r.storedAnswerUnknown = result.after("Auth Right: Unknown") != nil
            } else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if let text = after("Handling access request: ", m) {
            let r = current(e)
            r.evidence.service(serviceName(text), tied: false, m)
            r.storedAnswerUnknown = r.evidence.whole(m)?.before(", authValue: 1,") != nil
            return r
        }
        if m.hasPrefix("Delaying prompt for ") {
            let r = prompting(e)
            r.delayed = true
            if let line = r.evidence.whole(m), let subject = line.after("Delaying prompt for "), subject.after("pid ") == nil { r.evidence.subject(subject, tied: false, m) }
            return r
        }
        if m.hasPrefix("Prompting for access to indirect object ") {
            let r = prompting(e)
            r.evidence.indirect()
            return r
        }
        if let text = after("Service ", m), let name = serviceName(text), m.contains("does not allow prompting") {
            let r = current(e)
            r.evidence.service(name, tied: false, m)
            r.neverPrompts = true
            return r
        }
        return nil
    }

    private func answered(_ r: Request, _ value: Int, _ reason: Int, _ e: LogEntry) -> Request {
        r.lastAnswer = (value, reason)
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
    /// Two tccd processes (one per user, one for the system) forward requests to each other under the same id, and a pid that is
    /// used again brings its message ids back.
    private func key(_ e: LogEntry, _ id: String) -> String { "\(e.pid).\(e.activity)/\(id)" }

    private func add(_ e: LogEntry) -> Request {
        if requests.count >= limit { makeRoom(e.time) }
        serial += 1
        let r = Request(time: e.time, serial: serial, origin: "\(e.pid).\(e.activity)")
        requests.append(r)
        work(on: r, e)
        return r
    }

    /// The next lines without an id belong to this one. Without an activity nothing ties two lines together.
    private func work(on r: Request, _ e: LogEntry) {
        guard e.activity != 0 else { return }
        if let old = byContext.updateValue(r, forKey: context(e)), old !== r, old.result == nil { old.hadCompany = true; r.hadCompany = true }
    }

    /// Lines without an id go to the request that the same thread is working on, in the same activity, until it is answered.
    /// The clock can jump both ways, hence `abs`.
    private func current(_ e: LogEntry) -> Request {
        if let r = byContext[context(e)], r.result == nil, abs(e.time.timeIntervalSince(r.touched)) < 5 { return r }
        return add(e)
    }

    /// For a line without an id that says that macOS shows something. The request must be one that was waiting for that.
    private func prompting(_ e: LogEntry) -> Request {
        var r = current(e)
        if r.messageID != nil, !r.prompted, !r.storedAnswerUnknown { r = add(e) }
        r.prompted = true
        return r
    }

    /// For a line with an id.
    private func request(_ e: LogEntry, isNew: Bool = false) -> Request {
        // "(null)" when one tccd passes a request on to the other.
        guard let id = messageID(e.message) else { return isNew ? add(e) : current(e) }
        let r: Request
        if let known = byMessageID[key(e, id)] { r = known } else {
            r = add(e) // not the request at hand, even if that has no id: its lines may be those of another message
            r.messageID = id
            r.evidence.message(id: id)
            byMessageID[key(e, id)] = r
        }
        r.touched = e.time
        work(on: r, e)
        return r
    }

    /// `AUTHREQ_…: msgID=614.1, …`, only at the start of the line.
    private func messageID(_ message: String) -> String? {
        guard let start = message.range(of: ": msgID="), message[..<start.lowerBound].allSatisfy({ $0.isASCII && ($0.isLetter || $0 == "_") }) else { return nil }
        let id = message[start.upperBound...].prefix { $0 != "," }, parts = id.split(separator: ".", omittingEmptySubsequences: false)
        return id.utf8.count < 40 && parts.count == 2 && parts.allSatisfy { !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } } ? String(id) : nil
    }

    // MARK: Local network

    /// Returns the block that the line belongs to, if any.
    @discardableResult
    public func ingestBlock(_ e: LogEntry) -> NetworkBlock? {
        guard e.isFromNetworkAgent else { return nil }
        if e.message.hasPrefix("Got local network blocked notification: ") {
            guard let pid = field("pid", in: e.message).flatMap({ Int32($0) }),
                  let uuid = field("uuid", in: e.message) else { return nil }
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

/// The value after the first `name: `, up to the next comma. Only for numbers and names that Apple writes.
private func field(_ name: String, in text: String) -> String? {
    guard let r = text.range(of: name + ": ") else { return nil }
    return String(text[r.upperBound...].prefix(while: { $0 != "," && $0 != "\n" }))
}
