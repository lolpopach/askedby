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
    public internal(set) var service: String?
    public internal(set) var chain: Chain?
    public internal(set) var grantee: String?
    /// tccd held the dialog back. Seen when the screen was locked.
    public internal(set) var delayed = false
    /// `authValue` and `authReason` of the final answer.
    public internal(set) var result: (value: Int, reason: Int)?
    /// Log lines that could not be read, or could be read in more than one way.
    public internal(set) var unreadable: [String] = []
    public internal(set) var isAmbiguous = false

    var prompted = false, sawContext = false, neverPrompts = false
    var preflight: Bool?
    var storedAnswerUnknown = false
    var blamed: Party?
    public internal(set) var answerDelay: TimeInterval = 0

    init(time: Date) { self.time = time }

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

    /// The process that asked, unless the lines contradict each other.
    public var asker: Party? { isAmbiguous ? nil : chain?.asker }
    public var blamedApp: Party? { isAmbiguous ? nil : chain?.blamed ?? blamed }
    /// For Automation, the app that would be controlled is the one that asks tccd.
    public var target: Party? { service == "kTCCServiceAppleEvents" && !isAmbiguous && chain?.accessing != nil ? chain?.requesting : nil }

    /// A program can hide a fake role in its path. The blamed process is logged a second time, so compare.
    func crossCheck() {
        if let blamed, let chain, chain.blamed != nil, chain.blamed?.pid != blamed.pid || chain.blamed?.path != blamed.path { isAmbiguous = true }
    }

    func note<T>(_ parsed: Parsed<T>, _ line: String) -> T? {
        switch parsed {
        case .ok(let v): return v
        case .ambiguous: isAmbiguous = true; unreadable.append(line); return nil
        case .unknown: unreadable.append(line); return nil
        }
    }
}

/// Blocked traffic to the local network. macOS logs neither who sent it nor whether it showed a prompt.
public final class NetworkBlock {
    /// The app macOS holds responsible, not the process that sent the traffic.
    public let pid: Int32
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

    private var byContext: [String: Request] = [:]
    private var byMessageID: [String: Request] = [:]
    private var blockByThread: [String: NetworkBlock] = [:]

    public init() {}

    /// What `log` needs to send. Info lines outlive the AUTHREQ lines, so both are read.
    public static let predicate = """
        (process == "tccd" AND subsystem == "com.apple.TCC" AND (eventMessage BEGINSWITH "AUTHREQ_" \
        OR eventMessage BEGINSWITH "AttributionChain: " OR eventMessage BEGINSWITH "Handling access request" \
        OR eventMessage BEGINSWITH "Delaying prompt" OR eventMessage BEGINSWITH "Prompting for access" \
        OR (eventMessage BEGINSWITH "REQUEST_MSG" AND eventMessage CONTAINS "TCCAccessRequest") \
        OR (eventMessage BEGINSWITH "REPLY_MSG" AND eventMessage CONTAINS "auth_value") \
        OR (eventMessage BEGINSWITH "Service kTCC" AND eventMessage CONTAINS "does not allow prompting"))) \
        OR (process == "UserEventAgent" AND subsystem == "com.apple.networkextension" \
        AND (eventMessage BEGINSWITH "Got local network blocked" OR eventMessage BEGINSWITH "Found bundle ID" \
        OR eventMessage BEGINSWITH "Failed to find bundle ID"))
        """

    /// Returns the request that the line belongs to, if any.
    @discardableResult
    public func ingest(_ e: LogEntry) -> Request? {
        if e.isFromNetworkAgent { ingestNetwork(e); return nil }
        guard e.isFromTCC else { return nil }
        oldestLine = oldestLine ?? e.time
        let m = e.message
        if m.hasPrefix("AUTHREQ_") { oldestPromptLine = oldestPromptLine ?? e.time }

        if m.hasPrefix("REQUEST_MSG: msgID=") {
            let r = add(e)
            byMessageID[key(e, field("msgID", in: m) ?? "")] = r
            r.preflight = only(m, "\n\tpreflight=").map { $0.hasPrefix("true") }
            r.service = only(m, "\n\tservice=\"").flatMap { serviceName($0) }
            return r
        }
        if let text = after("AttributionChain: ", m) {
            let r = current(e)
            // Automation logs several chains; the last one before the prompt is the one that matters.
            r.chain = r.note(parseChain(text), m) ?? r.chain
            r.crossCheck()
            return r
        }
        if let text = after("AUTHREQ_ATTRIBUTION: ", m) {
            let r = request(e)
            r.sawContext = true
            if let start = text.range(of: ", attribution={"), text.hasSuffix(", },") {
                r.chain = r.note(parseChain(String(text[start.upperBound...].dropLast(3))), m) ?? r.chain
            } else { _ = r.note(Parsed<Chain>.unknown, m) }
            r.crossCheck()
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
            r.service = field("service", in: text).flatMap { serviceName($0) } ?? r.service
            var tail = text[...]
            while tail.last == " " || tail.last == "," { tail.removeLast() }
            let subject = tail.range(of: ", subject=").map { parseSubject(String(tail[$0.upperBound...])) } ?? .unknown
            apply(r.note(subject, m), to: r)
            return r
        }
        if let text = after("AUTHREQ_RESULT: ", m) {
            guard let value = field("authValue", in: text).flatMap({ Int($0) }), let reason = field("authReason", in: text).flatMap({ Int($0) }) else { return nil }
            // The result can come long after the other lines expired; alone it says nothing.
            guard let r = byMessageID[key(e, field("msgID", in: text) ?? "")] else { return nil }
            r.result = (value, reason)
            r.answerDelay = e.time.timeIntervalSince(r.time)
            return r
        }
        if m.hasPrefix("REPLY_MSG: ") {
            // One tab: the answer itself, not an entry in a list of stored answers.
            guard let value = only(m, "\n\tauth_value=").flatMap(leadingNumber), let reason = only(m, "\n\tauth_reason=").flatMap(leadingNumber),
                  let r = byContext[context(e)] else { return nil }
            r.result = (value, reason)
            r.answerDelay = e.time.timeIntervalSince(r.time)
            return r
        }
        if let text = after("Handling access request to ", m) {
            let r = current(e)
            r.service = serviceName(String(text.prefix(while: { $0 != "," }))) ?? r.service
            if let from = text.range(of: ", from "), let to = text.range(of: ", ReqResult(", options: .backwards), from.upperBound <= to.lowerBound {
                apply(r.note(parseSubject(String(text[from.upperBound..<to.lowerBound])), m), to: r)
                r.storedAnswerUnknown = text[to.upperBound...].hasPrefix("Auth Right: Unknown")
            } else { _ = r.note(Parsed<Chain>.unknown, m) }
            return r
        }
        if let text = after("Handling access request: ", m) {
            let r = current(e)
            r.service = serviceName(String(text.prefix(while: { $0 != ":" }))) ?? r.service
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
            return r
        }
        if m.hasPrefix("Service kTCC"), m.contains("does not allow prompting") {
            let r = current(e)
            r.neverPrompts = true
            return r
        }
        return nil
    }

    /// For a long-running watch: drop old requests, except those that are still waiting for an answer.
    public func forget(before cutoff: Date, keep: (Request) -> Bool) {
        requests.removeAll { $0.time < cutoff && !keep($0) }
        blocks.removeAll { $0.last < cutoff.addingTimeInterval(-3600) }
        let alive = Set(requests.map(ObjectIdentifier.init))
        byContext = byContext.filter { alive.contains(ObjectIdentifier($0.value)) }
        byMessageID = byMessageID.filter { alive.contains(ObjectIdentifier($0.value)) }
    }

    // MARK: Finding the request a line belongs to

    private func context(_ e: LogEntry) -> String { "\(e.pid) \(e.thread) \(e.activity)" }
    /// Two tccd processes (one per user, one for the system) forward requests to each other under the same id.
    private func key(_ e: LogEntry, _ id: String) -> String { "\(e.pid) \(id)" }

    private func add(_ e: LogEntry) -> Request {
        let r = Request(time: e.time)
        requests.append(r)
        byContext[context(e)] = r
        return r
    }

    /// Lines without an id belong to the request the same thread is working on.
    private func current(_ e: LogEntry) -> Request {
        if let r = byContext[context(e)], e.time.timeIntervalSince(r.time) < 5 { return r }
        return add(e)
    }

    private func request(_ e: LogEntry) -> Request {
        let id = key(e, field("msgID", in: e.message) ?? "")
        // A pid that is used again brings its message ids back.
        if let r = byMessageID[id], e.time.timeIntervalSince(r.time) < 5 { return r }
        let r = current(e)
        byMessageID[id] = r
        return r
    }

    private func apply(_ subject: Subject?, to r: Request) {
        guard let subject else { return }
        r.grantee = subject.grantee
        r.blamed = subject.blamed
        r.crossCheck()
    }

    // MARK: Local network

    private func ingestNetwork(_ e: LogEntry) {
        if e.message.hasPrefix("Got local network blocked notification: ") {
            guard let pid = field("pid", in: e.message, separator: ": ").flatMap({ Int32($0) }),
                  let uuid = field("uuid", in: e.message, separator: ": ") else { return }
            let block: NetworkBlock
            if let known = blocks.first(where: { $0.pid == pid && $0.uuid == uuid }) { block = known; block.last = e.time; block.count += 1 }
            else { block = NetworkBlock(pid: pid, uuid: uuid, time: e.time); blocks.append(block) }
            blockByThread["\(e.thread)"] = block
        } else if let id = after("Found bundle ID: ", e.message) {
            blockByThread.removeValue(forKey: "\(e.thread)")?.bundleID = id
        } else if e.message.hasPrefix("Failed to find bundle ID") {
            blockByThread.removeValue(forKey: "\(e.thread)")
        }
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

private func serviceName<S: StringProtocol>(_ text: S) -> String? {
    let name = text.prefix { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }
    return name.hasPrefix("kTCCService") ? String(name) : nil
}
