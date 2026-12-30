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
    /// The same request has the same id in the live stream and in the log: tccd's pid, the activity and the message id. Where
    /// nothing ties lines together, a line is known by its time. After a restart of the Mac or of tccd an id can come back.
    public var id: String {
        if let messageID { return "\(origin)/\(messageID)" }
        return "\(origin)-\(Int(time.timeIntervalSince1970 * 1e6))/-"
    }
    let origin: String
    let messageID: String?
    /// The line with which the request begins was in the log. Tells two requests with the same id apart.
    public fileprivate(set) var startSeen = false
    /// When its last line was logged, and its last one with the message id.
    fileprivate var touched: Date, tiedAt: Date
    var evidence = Evidence()

    public var service: String? { evidence.service }
    public var grantee: String? { evidence.grantee }
    public var verdict: Verdict { evidence.verdict }
    /// Log lines that could not be trusted.
    public var unreadable: [String] { evidence.lines }
    /// tccd held the dialog back. Seen when the screen was locked.
    public fileprivate(set) var delayed = false
    /// `authValue` and `authReason` of the final answer: from a line with the message id. Automation has no such line.
    public fileprivate(set) var result: (value: Int, reason: Int)?
    public fileprivate(set) var answerDelay: TimeInterval = 0
    /// macOS has answered, even if the log does not say for certain what.
    public fileprivate(set) var isFinished = false

    /// false once a line says that this request never shows anything.
    public var canPrompt: Bool { preflight != true && !neverPrompts }

    fileprivate var prompted = false, sawContext = false, neverPrompts = false, answeredItself = false
    fileprivate var preflight: Bool?, storedAnswerUnknown = false
    /// Automation: "Handling access request" came, and after it the line about the one who asks.
    fileprivate var isHandled = false, isDescribed = false

    init(time: Date, serial: Int, origin: String, messageID: String?) {
        self.time = time; touched = time; tiedAt = time; self.serial = serial; self.origin = origin; self.messageID = messageID
        if let messageID { evidence.message(id: messageID) }
    }

    public var kind: Kind {
        if prompted { return .prompt }
        return sawContext || !canPrompt || !storedAnswerUnknown || answeredItself ? .check : .maybe
    }

    fileprivate func finish(_ e: LogEntry, reason: Int) {
        isFinished = true
        answerDelay = max(0, e.time.timeIntervalSince(time))
        // tccd answers by itself within milliseconds. Anything slower may have waited for a person.
        if answerDelay < 1, reason != 2 { answeredItself = true }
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
///
/// Which request a line belongs to:
///  1. A line with a message id belongs to the request with that id in the same tccd and activity, as long as that request
///     lasts: until its answer, or until another one begins with the same id.
///  2. Any other line belongs to the only request that ever was in its thread and activity (`places`), and only if the log has
///     the beginning of it. As soon as anything there says that a second one began, such lines prove nothing for either.
///  3. Without an activity, nothing ties two lines together.
/// Lines get lost, and with them the beginning of a second request. So what is shown needs even more: that there was a prompt,
/// and its answer, only count from lines with the id. Automation has no such lines. There the whole sequence has to be right.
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

    private var byMessageID: [String: Request] = [:]
    /// By tccd's pid, thread and activity: the only request that was ever there. nil: there were several, or its beginning is not in the log.
    private var places: [String: (owner: Request?, last: Date)] = [:]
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
            let id = messageID(m)
            // The same line again, not another request.
            if let id, let known = byMessageID[key(e, id)], known.startSeen, abs(e.time.timeIntervalSince(known.time)) < 0.001 { return known }
            let r = add(e, id: id)
            r.startSeen = true
            begin(r, e)
            guard let line = r.evidence.whole(m) else { return r }
            r.evidence.request(line, m)
            // Text inside this message can imitate the key, because macOS does not escape quotes. The form of the message
            // with a version number has no such key, so there it can only be an imitation. Two are one too many.
            if !line.contains("\tTCCD_MSG_SPI_VERSION="), let (_, value) = line.split("\n\tpreflight=") { r.preflight = value.after("true\n") != nil }
            return r
        }
        if m.hasPrefix("AUTHREQ_") { return ingestTied(e) }

        // From here on lines without an id.
        if m.hasPrefix("AttributionChain: ") {
            // They come before the prompt.
            guard let r = owner(e) else { return nil }
            if r.prompted { return spoil(e) }
            let text = r.evidence.whole(m)?.after("AttributionChain: ")
            if r.evidence.isAutomation {
                // The app that would be controlled describes itself before "Handling", the one that asks after it.
                let isTarget = text.flatMap { parseChain($0).value }.map { $0.asker == $0.requesting } ?? false
                if isTarget, r.isHandled { return spoil(e) }
                r.isDescribed = !isTarget && r.isHandled
            }
            if let text, !r.evidence.chain(text, tied: false, m) { return spoil(e) }
            return r
        }
        if m.hasPrefix("REPLY_MSG: ") {
            // One tab: the answer itself, not an entry in a list of stored answers.
            guard let r = owner(e), let line = WholeLine(m), let value = line.number("\n\tauth_value="), let reason = line.number("\n\tauth_reason=") else { return nil }
            if r.isFinished { return r.result == nil ? spoil(e) : r }
            r.finish(e, reason: reason)
            // Only a person answers a prompt.
            if r.evidence.isAutomation, r.prompted, reason == 2 { r.result = (value, reason) }
            return r
        }
        if let text = after("Handling access request to ", m) {
            let name = serviceName(text)
            func read(_ r: Request) -> Bool {
                guard r.evidence.service(name, tied: r.messageID == nil, m) else { return false }
                guard let line = r.evidence.whole(m) else { return true }
                if let name, let rest = line.after("Handling access request to \(name), from "), let (subject, result) = rest.split(", ReqResult("), result.before(")") != nil {
                    let isUnknown = result.after("Auth Right: Unknown") != nil
                    guard isUnknown || !r.prompted, r.evidence.subject(subject, tied: false, m) else { return false }
                    r.storedAnswerUnknown = isUnknown
                } else { r.evidence.doubt(newFormat, m) }
                return true
            }
            if let r = owner(e, automation: false) { if read(r) { return r }; spoil(e) }
            let r = add(e, id: nil)
            _ = read(r)
            return r
        }
        if let text = after("Handling access request: ", m) {
            var r = owner(e, automation: true)
            if let known = r, known.isHandled || known.isDescribed { r = spoil(e) }
            let it = r ?? add(e, id: nil)
            it.evidence.service(serviceName(text), tied: it.messageID == nil, m)
            it.isHandled = true
            it.storedAnswerUnknown = it.evidence.whole(m)?.before(", authValue: 1,") != nil
            return it
        }
        if m.hasPrefix("Prompting for access to indirect object ") {
            var r = owner(e, automation: true)
            if let known = r, !known.isDescribed || !known.storedAnswerUnknown || known.prompted || known.isFinished { r = spoil(e) }
            let it = r ?? add(e, id: nil)
            it.prompted = true
            return it
        }
        if m.hasPrefix("Delaying prompt for ") {
            // Whose prompt that was, the line with the id says. This one can be all that is left of another request.
            if let r = owner(e, automation: false) { r.delayed = true; return r }
            let r = add(e, id: nil)
            r.prompted = true; r.delayed = true
            return r
        }
        if let text = after("Service ", m), let name = serviceName(text), m.contains("does not allow prompting") {
            if let r = owner(e, automation: false) {
                if r.evidence.service(name, tied: false, m) { r.neverPrompts = true; return r }
                spoil(e)
            }
            let r = add(e, id: nil)
            r.evidence.service(name, tied: true, m)
            r.neverPrompts = true
            return r
        }
        return nil
    }

    /// `AUTHREQ_…: msgID=614.1, …`
    private func ingestTied(_ e: LogEntry) -> Request? {
        let m = e.message, id = messageID(m)
        if m.hasPrefix("AUTHREQ_PROMPTING: ") {
            // Without an activity or an id the line still says that there was a prompt, and for what.
            let r = request(e, isLate: true) ?? add(e, id: nil)
            r.prompted = true
            if r.preflight == true { r.evidence.doubt(Evidence.contradiction, m) } // that one never shows anything
            // The name of the permission stands before any foreign text, so it can be shown even if the rest was cut.
            let start = "AUTHREQ_PROMPTING: msgID=\(id ?? "(null)"), service=", name = after(start, m).flatMap { serviceName($0) }
            r.evidence.service(name, tied: true, m)
            guard let line = r.evidence.whole(m) else { return r }
            if let name, let text = line.after(start + name + ", subject="), let subject = text.before(", ") ?? text.before(",") { r.evidence.subject(subject, tied: true, m) }
            else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_RESULT: ") {
            // The result can come long after the other lines expired; alone it says nothing.
            guard let line = WholeLine(m), let value = line.number(", authValue="), let reason = line.number(", authReason=") else { return request(e, isLate: true, isNew: false) }
            // The same line again.
            if let id, let known = byMessageID[key(e, id)], let old = known.result, old == (value, reason), abs(e.time.timeIntervalSince(known.tiedAt)) < 5 { return known }
            guard let r = request(e, isLate: true, isNew: false) else { return nil }
            r.finish(e, reason: reason)
            r.result = (value, reason)
            return r
        }
        guard m.hasPrefix("AUTHREQ_ATTRIBUTION: ") || m.hasPrefix("AUTHREQ_CTX: ") else { return request(e, isNew: false) }
        guard let id, let r = request(e) else { return nil }
        r.sawContext = true
        guard let line = r.evidence.whole(m) else { return r }
        if m.hasPrefix("AUTHREQ_CTX: ") {
            if let (_, value) = line.split(", preflight=") { r.preflight = value.after("yes,") != nil }
            if let (_, name) = line.split(", service=") { r.evidence.service(serviceName(name.text), tied: true, m) }
        } else if let text = line.after("AUTHREQ_ATTRIBUTION: msgID=\(id), attribution={")?.before(" },") {
            r.evidence.chain(text, tied: true, m)
        } else { r.evidence.doubt(newFormat, m) }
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
        requests.removeAll { $0.kind == .check && ($0.isFinished || abs(now.timeIntervalSince($0.time)) > 5) }
        if wantsChecks { dropped += before - requests.count }
        let extra = requests.count - limit / 2
        if extra > 0 { requests.removeFirst(extra); dropped += extra }
        rebuild()
    }

    private func rebuild() {
        let alive = Set(requests.map(\.serial))
        for (place, it) in places { if let r = it.owner, !alive.contains(r.serial) { places[place]!.owner = nil } }
        byMessageID = byMessageID.filter { alive.contains($0.value.serial) }
        blockByProcess = Dictionary(blocks.map { ("\($0.pid) \($0.uuid)", $0) }, uniquingKeysWith: { $1 })
        blockByThread = blockByThread.filter { blockByProcess["\($0.value.pid) \($0.value.uuid)"] === $0.value }
    }

    // MARK: Finding the request a line belongs to

    private func place(_ e: LogEntry) -> String { "\(e.pid) \(e.thread) \(e.activity)" }
    /// Two tccd processes (one per user, one for the system) forward requests to each other under the same id.
    private func key(_ e: LogEntry, _ id: String) -> String { "\(e.pid).\(e.activity)/\(id)" }

    /// Without an activity the id is not used: a tccd that starts again counts from 1 again.
    private func add(_ e: LogEntry, id: String?) -> Request {
        if requests.count >= limit { makeRoom(e.time) }
        serial += 1
        let id = e.activity == 0 ? nil : id
        let r = Request(time: e.time, serial: serial, origin: "\(e.pid).\(e.activity)", messageID: id)
        requests.append(r)
        if let id { byMessageID[key(e, id)] = r }
        return r
    }

    /// A line with an id. nil without an activity, or if nothing is known of it and `isNew` is false. `isLate`: the prompt and the
    /// answer can come hours later, if no other request was seen in that place. Everything else follows within moments.
    private func request(_ e: LogEntry, isLate: Bool = false, isNew: Bool = true) -> Request? {
        guard e.activity != 0, let id = messageID(e.message) else { return nil }
        var r = byMessageID[key(e, id)]
        let known = r
        if let known {
            let isSoon = abs(e.time.timeIntervalSince(known.tiedAt)) < 5, waits = known.prompted && places[place(e)]?.owner === known
            if known.result != nil || !(isSoon || isLate && waits && known.evidence.isSameApp(e.message)) { r = nil }
        }
        if r == nil, isNew { r = add(e, id: id) }
        // An answer that comes too late to be sure is left out, but it speaks against nothing.
        if places[place(e)]?.owner !== r ?? known || known == nil { spoil(e) }
        r?.touched = e.time
        r?.tiedAt = e.time
        return r
    }

    /// A request begins. If anything was there before, lines without an id say nothing from now on.
    private func begin(_ r: Request, _ e: LogEntry) {
        guard e.activity != 0 else { return }
        if places[place(e)] != nil { spoil(e); return }
        places[place(e)] = (r, e.time)
        r.evidence.isAlone = true
        if places.count > 10_000 {
            // The oldest half. What comes later from there has no beginning, so it proves nothing.
            let middle = places.values.map(\.last).sorted()[5000]
            places = places.filter { $0.value.last > middle }
        }
    }

    /// The request that a line without an id belongs to. `automation`: only such a request, or only another one, has this kind of line.
    private func owner(_ e: LogEntry, automation: Bool? = nil) -> Request? {
        guard e.activity != 0 else { return nil }
        guard let r = places[place(e)]?.owner, automation == nil || r.evidence.isAutomation == automation, !r.isFinished || e.message.hasPrefix("REPLY_MSG: "),
              r.prompted || e.message.hasPrefix("REPLY_MSG: ") || abs(e.time.timeIntervalSince(r.touched)) < 5, e.time.timeIntervalSince(r.touched) > -0.001 else { return spoil(e) }
        r.touched = e.time
        places[place(e)]!.last = e.time
        return r
    }

    /// Something here is not from the only request, or its beginning is missing. For good.
    @discardableResult
    private func spoil(_ e: LogEntry) -> Request? {
        guard e.activity != 0 else { return nil }
        places[place(e)]?.owner?.evidence.leave()
        places[place(e)] = (nil, e.time)
        return nil
    }

    /// `AUTHREQ_…: msgID=614.1, …`, only at the start of the line.
    private func messageID(_ message: String) -> String? {
        guard let start = message.range(of: ": msgID="), message[..<start.lowerBound].allSatisfy({ $0.isASCII && ($0.isLetter || $0 == "_") }) else { return nil }
        let id = message[start.upperBound...].prefix { $0 != "," }, parts = id.split(separator: ".", omittingEmptySubsequences: false)
        return id.utf8.count < 40 && parts.count == 2 && parts.allSatisfy { !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } } ? String(id) : nil
    }

    // MARK: Local network

    static let blockGap: TimeInterval = 3600

    /// Returns the block that the line belongs to, if any.
    @discardableResult
    public func ingestBlock(_ e: LogEntry) -> NetworkBlock? {
        guard e.isFromNetworkAgent else { return nil }
        if e.message.hasPrefix("Got local network blocked notification: ") {
            guard let pid = field("pid", in: e.message).flatMap({ Int32($0) }),
                  let uuid = field("uuid", in: e.message) else { return nil }
            let block: NetworkBlock
            // The same app can get the same pid again. Hours later it is not the same block.
            if let known = blockByProcess["\(pid) \(uuid)"], abs(e.time.timeIntervalSince(known.last)) < Self.blockGap { block = known; block.last = e.time; block.count += 1 } else {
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
            guard let block = blockByThread.removeValue(forKey: e.thread), abs(e.time.timeIntervalSince(block.last)) < 5 else { return nil }
            block.bundleID = id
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
