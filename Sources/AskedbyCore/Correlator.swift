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
    /// Its lines came while so many were logged that some may be missing.
    fileprivate var isInFlood = false
    /// Lines were lost while it was open. An answer that comes now can be that of another request.
    fileprivate var missedLines = false
    var evidence = Evidence()

    public var service: String? { evidence.service }
    public var grantee: String? { evidence.grantee }
    public var verdict: Verdict { evidence.verdict }
    /// Log lines that could not be trusted.
    public var unreadable: [String] { evidence.lines }
    /// tccd held the dialog back. Seen when the screen was locked.
    public fileprivate(set) var delayed = false
    /// `authValue` and `authReason` of the final answer: only from a line with the message id, which Automation does not have.
    public fileprivate(set) var result: (value: Int, reason: Int)?
    public fileprivate(set) var answerDelay: TimeInterval = 0
    /// macOS has answered, even if the log does not say for certain what.
    public fileprivate(set) var isFinished = false

    /// false once a line says that this request never shows anything.
    public var canPrompt: Bool { preflight != true && !neverPrompts }

    /// A line of its own kind says that there was a prompt. That stays true, whatever else is in doubt.
    public fileprivate(set) var prompted = false
    fileprivate var sawContext = false, neverPrompts = false, answeredItself = false
    fileprivate var preflight: Bool?, storedAnswerUnknown = false
    /// Automation: "Handling access request" came, and after it the line about the one who asks.
    fileprivate var isHandled = false, isDescribed = false

    init(time: Date, serial: Int, origin: String, messageID: String?) {
        self.time = time; touched = time; tiedAt = time; self.serial = serial; self.origin = origin; self.messageID = messageID
        if let messageID { evidence.message(id: messageID) }
    }

    public var kind: Kind {
        if prompted { return isInFlood ? .maybe : .prompt }
        return sawContext || !canPrompt || !storedAnswerUnknown || answeredItself ? .check : .maybe
    }

    fileprivate func finish(_ e: LogEntry, reason: Int) {
        isFinished = true
        answerDelay = max(0, e.time.timeIntervalSince(time))
        // tccd answers by itself within milliseconds. Anything slower may have waited for a person.
        if answerDelay < 1, reason != 2 { answeredItself = true }
    }
}

extension Request {
    /// Another request used the same activity. Only what one line says all by itself is left.
    fileprivate func spoil() {
        evidence.refuse("the log lines may be from more than one request.")
        result = nil
    }

    fileprivate func flood() {
        isInFlood = true
        missedLines = true
        evidence.refuse("so much was logged at once that lines may be missing.")
        result = nil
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
    /// Came in a flood, so it has no `bundleID`, whatever the log says.
    var isInFlood = false

    init(pid: Int32, uuid: String, time: Date) { self.pid = pid; self.uuid = uuid; first = time; last = time }
}

/// Turns log lines into requests. Feed it lines in the order in which they were logged.
///
/// macOS 27.3.1 gives every request an activity of its own: 3,213 of 3,213 in half an hour, each on one thread and with one
/// message id. So the activity is what holds lines together, and it may hold only one request:
///  1. Everything counts only as long as nothing there speaks of a second request: another id, another thread, another beginning,
///     an id that comes back, lines after the answer or in an order that one request does not have. After that all of it is in
///     doubt for good, also what was shown already (`takeSpoiled`).
///  2. A line without an id counts only if the log has the beginning of the request.
///  3. That there was a prompt, and its answer, only count from lines with the id. Automation has no such lines. There a prompt
///     needs the whole sequence, and the answer stays unknown.
///  4. Without an activity, nothing ties two lines together.
///  5. When so much is logged at once that lines may get lost, nothing new is certain (`flood`).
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

    private struct Place: Hashable { let pid: Int32, activity: UInt64 }
    /// What is known about an activity.
    private struct Use {
        let thread: UInt64
        var last: Date
        /// nil if there is none yet, or if it was given up.
        var owner: Request?
        var id: String?
        /// Two requests, or one that can no longer be checked. Final.
        var isSpoiled = false
        var isAnswered = false, isClosed = false
        /// Hashes of its lines from this moment, to know one that is only logged or read twice.
        var lines: [Int32] = []
    }
    private var uses: [Place: Use] = [:]
    private var forgotten = Forgotten()
    private var spoiled: [Request] = [], spoiledBlocks: [NetworkBlock] = []
    /// The last block of each thread, until the line that says which app it was.
    private struct Sender: Hashable { let pid: Int32, thread: UInt64, activity: UInt64 }
    private var blockBySender: [Sender: NetworkBlock] = [:]
    private var blockByProcess: [String: NetworkBlock] = [:]
    private var serial = 0
    private let limit: Int
    private let wantsChecks: Bool, floodLimit: Int, activityLimit: Int

    /// Holds at most `limit` requests. `wantsChecks`: finished silent checks count as a loss too.
    public init(limit: Int = 2000, wantsChecks: Bool = false, floodLimit: Int = Correlator.floodLimit, activityLimit: Int = 10_000) {
        self.limit = limit; self.wantsChecks = wantsChecks; self.floodLimit = floodLimit; self.activityLimit = activityLimit
    }

    /// Requests that were in order before and are in doubt since the last call. Whoever has shown one has to take it back.
    public func takeSpoiled() -> [Request] { defer { spoiled = [] }; return spoiled }
    /// The same for the bundle ids of blocks.
    public func takeSpoiledBlocks() -> [NetworkBlock] { defer { spoiledBlocks = [] }; return spoiledBlocks }

    // MARK: Floods

    /// More lines in one second than this, and some may be missing. Measured on macOS 27.3.1: `log stream` lost nothing up to
    /// 16,000 lines in a second and more than half at 60,000, without saying so. The busiest second of ordinary use had 777
    /// lines of about 390 requests, and at most 9 lines belong to a request.
    public static let floodLimit = 5000
    /// The times of the last `floodLimit` lines, in a ring.
    private var times: [Date] = [], next = 0
    private var lastFlood = Date.distantPast
    /// Set while lines come after which others are known to be missing.
    public var isIncomplete = false
    private var isFlood = false

    private func count(_ time: Date) {
        if times.count < floodLimit { times.append(time) } else {
            if abs(time.timeIntervalSince(times[next])) < 1 { flood(at: time) }
            times[next] = time
            next = (next + 1) % floodLimit
        }
        isFlood = isIncomplete || abs(lastFlood.timeIntervalSince(time)) < 5
    }

    /// Lines may be missing around this time. What was found in the last moments is in doubt, and so is everything new for a while.
    public func flood(at time: Date) {
        let isNew = abs(lastFlood.timeIntervalSince(time)) >= 5
        lastFlood = time
        guard isNew else { return }
        for r in requests {
            if !r.isFinished { r.missedLines = true }
            if abs(r.touched.timeIntervalSince(time)) < 2 { r.flood(); spoiled.append(r) }
        }
        for b in blocks where abs(b.last.timeIntervalSince(time)) < 2 { b.isInFlood = true; b.bundleID = nil; spoiledBlocks.append(b) }
    }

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
        count(e.time)
        oldestLine = oldestLine ?? e.time
        if e.message.hasPrefix("AUTHREQ_") { oldestPromptLine = oldestPromptLine ?? e.time }
        let known = uses[place(e)]?.owner, wasCertain = known.map { $0.prompted && !$0.isInFlood } ?? false, wasAnswered = known?.result != nil
        let r = read(e)
        // The name of a prompt that was there before the flood stays. An answer that comes in it or after it does not count.
        if let r {
            if isFlood, !(wasCertain && r === known) { r.flood() }
            if r.missedLines, !(wasAnswered && r === known) { r.result = nil }
        }
        return r
    }

    private func read(_ e: LogEntry) -> Request? {
        let m = e.message
        // First which request a line belongs to: only from what macOS itself writes at its start, which is never cut.
        // Then `whole`, without which nothing else of it can be read.
        let begins = m.hasPrefix("REQUEST_MSG: "), id = messageID(m), before = uses[place(e)]
        guard see(e, id: begins || m.hasPrefix("AUTHREQ_") ? id ?? "(null)" : nil) else { return before?.owner }
        if begins {
            if before != nil { return spoil(e) }
            if uses[place(e)]?.isSpoiled == true { return nil }
            let r = add(e, id: id)
            r.startSeen = true
            uses[place(e)]?.owner = r
            guard let line = r.evidence.whole(m) else { return r }
            r.evidence.request(line, m)
            // Text inside this message can imitate the key, because macOS does not escape quotes. The form of the message
            // with a version number has no such key, so there it can only be an imitation. Two are one too many.
            if !line.contains("\tTCCD_MSG_SPI_VERSION="), let (_, value) = line.split("\n\tpreflight=") { r.preflight = value.after("true\n") != nil }
            return r
        }
        if m.hasPrefix("AUTHREQ_") { return readTied(e, id) }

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
            uses[place(e)]?.isClosed = true
            // One tab: the answer itself, not an entry in a list of stored answers.
            guard let line = WholeLine(m), let value = line.number("\n\tauth_value="), let reason = line.number("\n\tauth_reason=") else { return nil }
            // It repeats what the line with the id has said.
            if let result = uses[place(e)]?.owner?.result { return result == (value, reason) ? uses[place(e)]!.owner : spoil(e) }
            guard let r = owner(e) else { return nil }
            r.finish(e, reason: reason)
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
            if let known = r, !known.isDescribed || !known.storedAnswerUnknown || known.prompted { r = spoil(e) }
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
    private func readTied(_ e: LogEntry, _ id: String?) -> Request? {
        let m = e.message
        if m.hasPrefix("AUTHREQ_PROMPTING: ") {
            // On its own the line still says that there was a prompt, for what, and in which app.
            let r = request(e, .prompting) ?? add(e, id: nil)
            r.prompted = true
            if r.preflight == true { r.evidence.doubt(Evidence.contradiction, m) } // that one never shows anything
            // The name of the permission stands before any foreign text, so it can be shown even if the rest was cut.
            let start = "AUTHREQ_PROMPTING: msgID=\(id ?? "(null)"), service=", name = after(start, m).flatMap { serviceName($0) }
            r.evidence.service(name, tied: true, m)
            r.evidence.promptService = name
            guard let line = r.evidence.whole(m) else { return r }
            if let name, let text = line.after(start + name + ", subject="), let subject = text.before(", ") ?? text.before(",") { r.evidence.subject(subject, tied: true, m) }
            else { r.evidence.doubt(newFormat, m) }
            return r
        }
        if m.hasPrefix("AUTHREQ_RESULT: ") {
            // The result can come long after the other lines expired; alone it says nothing.
            guard let r = request(e, .result), let line = WholeLine(m), let value = line.number(", authValue="), let reason = line.number(", authReason=") else { return nil }
            r.finish(e, reason: reason)
            r.result = (value, reason)
            return r
        }
        guard m.hasPrefix("AUTHREQ_ATTRIBUTION: ") || m.hasPrefix("AUTHREQ_CTX: ") else { return request(e, .other) }
        guard let id, let r = request(e, .context) else { return nil }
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
        if extra > 0 {
            // Anyone can cause checks. So these go first, then possible prompts, and prompts last; of each the oldest first.
            func rank(_ r: Request) -> Int { r.prompted ? 2 : r.kind == .maybe ? 1 : 0 }
            let gone = Set((0...2).flatMap { n in requests.filter { rank($0) == n } }.prefix(extra).map(\.serial))
            requests.removeAll { gone.contains($0.serial) }
            dropped += extra
        }
        rebuild()
    }

    private func rebuild() {
        let alive = Set(requests.map(\.serial))
        // Nobody can check any more whether a line that comes now belongs there.
        for (place, use) in uses { if let r = use.owner, !alive.contains(r.serial) { uses[place]!.owner = nil; uses[place]!.isSpoiled = true } }
        blockByProcess = Dictionary(blocks.map { ("\($0.pid) \($0.uuid)", $0) }, uniquingKeysWith: { $1 })
        blockBySender = blockBySender.filter { blockByProcess["\($0.value.pid) \($0.value.uuid)"] === $0.value }
    }

    // MARK: Finding the request a line belongs to

    /// Two tccd processes (one per user, one for the system) forward requests to each other under the same id and activity.
    private func place(_ e: LogEntry) -> Place { Place(pid: e.pid, activity: e.activity) }

    /// Without an activity the id is not used: a tccd that starts again counts from 1 again.
    private func add(_ e: LogEntry, id: String?) -> Request {
        if requests.count >= limit { makeRoom(e.time) }
        serial += 1
        let r = Request(time: e.time, serial: serial, origin: "\(e.pid).\(e.activity)", messageID: e.activity == 0 ? nil : id)
        requests.append(r)
        return r
    }

    /// Notes that a line used this activity, and looks for signs of a second request. false: the line was there already, read or
    /// logged twice, and says nothing new.
    private func see(_ e: LogEntry, id: String?) -> Bool {
        guard e.activity != 0 else { return true }
        let k = place(e), line = Int32(truncatingIfNeeded: e.message.hashValue)
        guard let before = uses[k] else {
            makePlace(e.time)
            uses[k] = Use(thread: e.thread, last: e.time, id: id, isSpoiled: forgotten.contains(k), lines: [line])
            return true
        }
        // `log stream` and `log show` give the same line times that are a few microseconds apart.
        let gap = abs(e.time.timeIntervalSince(before.last))
        if gap >= 0.001 { uses[k]!.lines = [] } else if before.lines.contains(line), before.thread == e.thread { return false }
        uses[k]!.last = e.time
        uses[k]!.lines.append(line)
        if let id { uses[k]!.id = before.id ?? id }
        let isReply = e.message.hasPrefix("REPLY_MSG: "), isResult = e.message.hasPrefix("AUTHREQ_RESULT: ")
        // After the answer comes only its second line. Two lines of the same moment can change places.
        let isOver = before.isClosed ? !(isResult && !before.isAnswered && gap < 0.005) : before.isAnswered && !isReply
        // Only a prompt takes time. Everything else is over within milliseconds (the longest gap that was seen is 31).
        let isLate = gap >= 5 && before.owner?.prompted != true && !isReply && !isResult
        if e.thread != before.thread || id != nil && before.id != nil && id != before.id || isOver || isLate { spoil(e) }
        return true
    }

    private enum Tied { case context, prompting, result, other }

    /// The request of a line with an id. nil if it says nothing about one, or if nobody can tell about which.
    private func request(_ e: LogEntry, _ type: Tied) -> Request? {
        guard e.activity != 0 else { return nil }
        let k = place(e), id = messageID(e.message)
        if type == .result { uses[k]!.isAnswered = true }
        guard !uses[k]!.isSpoiled, let id else { return nil }
        guard let r = uses[k]!.owner else {
            // The log does not have the beginning. An answer alone says nothing.
            if type == .result || type == .other { return nil }
            let r = add(e, id: id)
            uses[k]!.owner = r
            return r
        }
        // The prompt and the answer can come hours later, if the log has the beginning. Everything else follows within moments.
        let isSoon = abs(e.time.timeIntervalSince(r.tiedAt)) < 5
        if !isSoon, !(r.prompted && r.startSeen && (type == .prompting || type == .result)) {
            // An answer that comes too late to be sure is left out, but it speaks against nothing.
            return type == .result ? nil : spoil(e)
        }
        if r.prompted, type == .context || type == .prompting && !r.evidence.isSameApp(e.message) { return spoil(e) }
        // Right before the prompt macOS logs that it has no stored answer. Without that line the prompt can be that of another one.
        if type == .prompting, !r.prompted, !r.storedAnswerUnknown { return spoil(e) }
        r.touched = e.time
        r.tiedAt = e.time
        return r
    }

    /// The request that a line without an id belongs to. `automation`: only such a request, or only another one, has this kind of line.
    private func owner(_ e: LogEntry, automation: Bool? = nil) -> Request? {
        guard let r = uses[place(e)]?.owner, r.startSeen else { return nil }
        guard automation == nil || r.evidence.isAutomation == automation || r.service == nil, e.time.timeIntervalSince(r.touched) > -0.001 else { return spoil(e) }
        r.touched = e.time
        return r
    }

    /// Something here is not from the only request. For good.
    @discardableResult
    private func spoil(_ e: LogEntry) -> Request? {
        guard let use = uses[place(e)], !use.isSpoiled else { return nil }
        uses[place(e)]!.isSpoiled = true
        uses[place(e)]!.owner = nil
        if let r = use.owner { r.spoil(); spoiled.append(r) }
        return nil
    }

    /// On a quiet Mac 10,000 activities (`activityLimit`) are 90 minutes. Goes down to the newest half, but keeps those that wait for an answer.
    private func makePlace(_ now: Date) {
        guard uses.count >= activityLimit else { return }
        for (k, use) in uses.sorted(by: { $0.value.last < $1.value.last }).prefix(activityLimit / 2) where !(use.owner.map { $0.prompted && !$0.isFinished } ?? false) {
            uses[k] = nil
            forgotten.insert(k, now)
        }
    }

    /// Activities that were in use and had to be forgotten. Can say "seen" by mistake, never "not seen": a mistake costs a name and
    /// nothing else. (The numbers do not only go up, so the highest one says nothing.) A megabyte is enough for a million.
    /// After a day or two they are left out, because nothing that old is joined with a new line anyway.
    private struct Forgotten {
        private var bits: [UInt64] = [], older: [UInt64] = [], since = Date.distantPast
        private static func bit(_ k: Place, _ n: Int) -> (Int, UInt64) {
            var h = Hasher(); h.combine(k); h.combine(n)
            let i = h.finalize() & (1 << 23 - 1)
            return (i >> 6, 1 << UInt64(i & 63))
        }
        mutating func insert(_ k: Place, _ now: Date) {
            if abs(now.timeIntervalSince(since)) > 86400 { older = bits; bits = Array(repeating: 0, count: 1 << 17); since = now }
            for n in 0..<4 { let (i, b) = Self.bit(k, n); bits[i] |= b }
        }
        func contains(_ k: Place) -> Bool {
            [bits, older].contains { set in !set.isEmpty && (0..<4).allSatisfy { let (i, b) = Self.bit(k, $0); return set[i] & b != 0 } }
        }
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
        count(e.time)
        let sender = Sender(pid: e.pid, thread: e.thread, activity: e.activity)
        if e.message.hasPrefix("Got local network blocked notification: ") {
            guard let pid = field("pid", in: e.message).flatMap({ Int32($0) }),
                  let uuid = field("uuid", in: e.message) else { return nil }
            let block: NetworkBlock
            // The same app can get the same pid again. Hours later it is not the same block.
            if let known = blockByProcess["\(pid) \(uuid)"], abs(e.time.timeIntervalSince(known.last)) < Self.blockGap { block = known; block.last = e.time; block.count += 1 } else {
                if blocks.count >= 500 {
                    // Blocks without a bundle id never lead to a prompt.
                    dropped += blocks.prefix(250).filter { $0.bundleID != nil || $0.isInFlood }.count
                    blocks.removeFirst(250)
                    rebuild()
                }
                block = NetworkBlock(pid: pid, uuid: uuid, time: e.time)
                blocks.append(block)
                blockByProcess["\(pid) \(uuid)"] = block
            }
            blockBySender[sender] = block
            return block
        }
        if let id = after("Found bundle ID: ", e.message) {
            // It follows at once: the longest of 659 was 0.8 ms. macOS 27.3.1 gives these lines no activity, so time is all there is.
            guard let block = blockBySender.removeValue(forKey: sender), abs(e.time.timeIntervalSince(block.last)) < 0.005 else { return nil }
            if isFlood { block.isInFlood = true } else if !block.isInFlood { block.bundleID = id }
            return block
        }
        if e.message.hasPrefix("Failed to find bundle ID") { blockBySender[sender] = nil }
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
