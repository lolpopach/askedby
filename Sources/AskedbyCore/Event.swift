import Foundation

/// What askedby reports. This is also the `--json` format: see docs/json.md before changing a name.
public struct Event: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case prompt, maybe, check, localNetwork = "local-network" }

    public struct Process: Codable, Equatable, Sendable {
        public var name: String
        public var pid: Int32
        public var path: String?
        public var identifier: String?
        /// The same process, still alive when askedby looked.
        public var running: Bool
        /// The kernel gave the same path for this pid. false: the process had exited, so only the log says so.
        public var confirmed: Bool
        public var signature: String?
        public init(name: String, pid: Int32, path: String?, identifier: String?, running: Bool, confirmed: Bool, signature: String?) {
            self.name = name; self.pid = pid; self.path = path; self.identifier = identifier
            self.running = running; self.confirmed = confirmed; self.signature = signature
        }
    }

    public struct Step: Codable, Equatable, Sendable {
        public var pid: Int32
        public var name: String
        public var path: String?
        /// Shortened to program, script and subcommand, or in full with likely secrets masked. nil when it was not or could not be read.
        public var command: [String]?
        public init(pid: Int32, name: String, path: String?, command: [String]?) {
            self.pid = pid; self.name = name; self.path = path; self.command = command
        }
    }

    public struct Answer: Codable, Equatable, Sendable {
        public var value: Int
        public var reason: Int
        public var text: String
        public var time: Date?
        public init(value: Int, reason: Int, time: Date?) {
            self.value = value; self.reason = reason; self.time = time
            // Checked against lines where tccd logs the words next to the numbers, and against public bug reports.
            let answer = [0: "denied", 1: "not decided", 2: "allowed", 3: "limited"][value] ?? "unknown answer \(value)"
            let why = [2: "by the user", 4: "set in System Settings or by the system", 5: "by system policy"][reason] ?? "macOS reason code \(reason)"
            text = "\(answer), \(why)"
        }
    }

    /// Whether the processes below are known.
    public enum Attribution: String, Codable, Sendable {
        /// The log lines of this request name them, and nothing speaks against it.
        case proven
        /// macOS did not log them, or the lines are gone.
        case missing
        /// The lines cannot be trusted. Final: no process is named, now or later.
        case refused
    }

    /// The same request has the same id wherever it was read. After a restart of the Mac or of tccd an id can come back.
    public let id: String
    /// The line with which the request begins was read, so `time` is exact.
    public private(set) var startSeen: Bool?
    public var kind: Kind
    /// When the process asked.
    public var time: Date
    public var service: String
    public var serviceName: String
    public private(set) var attribution: Attribution
    /// Set only if `attribution` is `proven`. `askedByNote` says why it is missing.
    public private(set) var askedBy: Process?
    public private(set) var askedByNote: String?
    /// The app named in the prompt, and the one that gets the permission.
    public private(set) var blamed: Process?
    /// The identity that tccd stores the answer under: a bundle id or a path.
    public private(set) var grantee: String?
    /// Automation only: the app that would be controlled.
    public private(set) var target: String?
    public private(set) var targetIdentifier: String?
    public private(set) var targetPath: String?
    /// Outermost first; the last one is the process that asked.
    public private(set) var ancestry: [Step]
    public private(set) var ancestryNote: String?
    /// Local network only: processes that macOS counted as part of the blamed app when askedby looked. Not evidence.
    public private(set) var candidates: [Step]?
    public private(set) var allow: String?
    public var settings: String?
    public var answer: Answer?
    public var delayed: Bool
    /// Local network only: how often traffic was blocked.
    public var count: Int?
    /// The log lines, when askedby could not trust them.
    public private(set) var unreadable: [String]

    private init(id: String, kind: Kind, time: Date, service: String) {
        self.id = id; self.kind = kind; self.time = time; self.service = service
        serviceName = Service.find(service)?.name ?? service
        attribution = .missing
        ancestry = []; delayed = false; unreadable = []
        settings = Service.find(service)?.settings
    }

    static let unknownService = "unknown permission"

    /// With the processes as the log names them. `name` adds what the machine knows about them.
    public init(_ r: Request) {
        self.init(id: r.id, kind: [.prompt: .prompt, .maybe: .maybe, .check: .check][r.kind]!, time: r.time, service: r.service ?? Self.unknownService)
        startSeen = r.startSeen ? true : nil
        delayed = r.delayed
        answer = r.result.map { Answer(value: $0.value, reason: $0.reason, time: r.time.addingTimeInterval(r.answerDelay)) }
        dropImpossibleAnswer()
        func look(_ p: Party) -> Process { Process(name: (p.path as NSString).lastPathComponent, pid: p.pid, path: p.path, identifier: p.identifier, running: false, confirmed: false, signature: nil) }
        switch r.verdict {
        case .refused(let why): refuse(why, r.unreadable)
        case .proven(let proof): grantee = r.grantee; name(proof, targetName: nil, look: look)
        case .missing(let app): if let app { name(blamed: app, look: look) }
        }
        setAllow()
    }

    /// `app` is the running app, if its executable still has the UUID that macOS logged.
    public init(_ b: NetworkBlock, app: Process?, candidates: [Step]?) {
        self.init(id: b.id, kind: .localNetwork, time: b.last, service: "LocalNetwork")
        count = b.count
        grantee = b.bundleID
        blamed = app
        self.candidates = candidates
        askedByNote = "macOS does not log this for Local Network. It logs only the app it holds responsible."
        if app == nil { askedByNote! += " That was pid \(b.pid)\(Self.withBundleID(b.bundleID)), which has exited, so askedby could not check it." }
        setAllow()
    }
    private static func withBundleID(_ id: String?) -> String { id.map { " with the bundle id \($0)" } ?? "" }

    /// Local network: the bundle id came from a line that may be about another app. The app itself was found by its pid and UUID.
    private mutating func dropBundleID(_ ids: [String?]) {
        grantee = nil; blamed?.identifier = nil
        for id in ids where id != nil { askedByNote = askedByNote?.replacingOccurrences(of: Self.withBundleID(id), with: "") }
    }

    /// What was shown and does not count any more must not come back in a quoted log line or in a reason.
    private mutating func forgetNames(of old: Event) {
        let people = [old.askedBy, old.blamed].compactMap { $0 }, paths = people.map(\.path) + [old.targetPath] + old.ancestry.map(\.path)
        let names = (paths + people.flatMap { [$0.name, $0.identifier] } + [old.grantee, old.target, old.targetIdentifier]).compactMap { $0 }.filter { !$0.isEmpty }
        unreadable.removeAll { line in names.contains { line.contains($0) } }
        if let note = askedByNote, paths.contains(where: { $0.map { !$0.isEmpty && note.contains($0) } ?? false }) { askedByNote = "cannot tell: " + Self.contradiction }
    }
    private static let contradiction = "two readings of the log contradict each other."

    /// The only way to give an event names. `look` adds what the machine knows about a process.
    public mutating func name(_ proof: Proof, targetName: String?, look: (Party) -> Process) {
        guard attribution != .refused else { return }
        attribution = .proven
        askedByNote = nil
        askedBy = look(proof.asker.party)
        blamed = proof.blamed == proof.asker ? askedBy : look(proof.blamed.party)
        if let t = proof.target?.party { target = targetName ?? (t.path as NSString).lastPathComponent; targetIdentifier = t.identifier; targetPath = t.path }
        setAllow()
    }

    /// The app alone, when the log does not say who asked.
    public mutating func name(blamed app: Proven, look: (Party) -> Process) {
        guard attribution == .missing else { return }
        blamed = look(app.party)
    }

    public mutating func trace(_ steps: [Step], note: String?) {
        guard attribution == .proven else { return }
        ancestry = steps; ancestryNote = note
    }

    /// Only a person answers a prompt. A policy or a stored answer came from another request, whose own lines were lost.
    private mutating func dropImpossibleAnswer() {
        if kind == .prompt, answer?.reason != 2 { answer = nil }
    }

    /// Removes every name for good.
    public mutating func refuse(_ why: String, _ lines: [String]) {
        askedByNote = attribution == .refused ? askedByNote : "cannot tell: " + why
        attribution = .refused
        askedBy = nil; blamed = nil; grantee = nil; target = nil; targetIdentifier = nil; targetPath = nil; ancestry = []; ancestryNote = nil; candidates = nil
        for l in lines where unreadable.count < 3 && !unreadable.contains(l) { unreadable.append(l) }
        setAllow()
    }

    /// Two requests used one activity, so nobody knows which line was about which.
    mutating func doubtActivity() {
        refuse("the log lines may be from more than one request.", [])
        answer = nil
    }

    private mutating func setService(_ name: String) {
        service = name
        serviceName = Service.find(name)?.name ?? name
        settings = Service.find(name)?.settings
        setAllow()
    }

    private mutating func setAllow() {
        let s = Service.find(service)
        allow = targetIdentifier.flatMap { s?.targets?[$0] } ?? s?.allow.replacingOccurrences(of: "{target}", with: target ?? "another app")
    }

    /// Can `new` be another reading of this request? The id has to be the same, and it has to be the same use of that id: until
    /// the answer, or until a request begins with it again.
    func isSameRequest(_ new: Event, bootedAt boot: Date) -> Bool {
        guard id == new.id else { return false }
        let (a, b) = time <= new.time ? (self, new) : (new, self), gap = b.time.timeIntervalSince(a.time)
        if kind == .localNetwork { return gap < Correlator.blockGap }
        // Times are kept in milliseconds.
        if gap < 0.01 { return true }
        if b.startSeen == true || (a.time < boot && b.time >= boot) { return false }
        // Everything is logged within moments, except that a prompt can wait for hours. Then it has to be the same app, too.
        if gap < 5 || a.answer?.time.map({ b.time <= $0 }) ?? false { return true }
        return gap < 86400 && a.kind == .prompt && b.kind == .prompt && a.answer == nil && a.blamed != nil && a.blamed?.pid == b.blamed?.pid && a.blamed?.path == b.blamed?.path
    }

    /// Puts two readings of the same request together. A refusal wins over everything. If anything differs, all of it is refused,
    /// because then these are two requests.
    public func adding(_ new: Event) -> Event {
        var e = self
        if new.kind == .prompt { e.kind = .prompt } else if kind == .check { e.kind = new.kind }
        if new.time < time || (new.startSeen == true && startSeen != true) { e.time = new.time }
        e.startSeen = startSeen ?? new.startSeen
        // A refused reading without a permission has seen two, or none that is certain.
        if new.attribution == .refused, new.service == Self.unknownService { e.setService(Self.unknownService) }
        else if service == Self.unknownService, new.service != service { if attribution != .refused { e.setService(new.service) } }
        else if service != new.service, new.service != Self.unknownService {
            e.setService(Self.unknownService)
            e.refuse(Self.contradiction, [])
        }
        if let a = answer, let b = new.answer, a.value != b.value || a.reason != b.reason { e.refuse(Self.contradiction, []) }
        if new.attribution == .refused { e.refuse(String((new.askedByNote ?? "").dropFirst("cannot tell: ".count)), attribution == .refused ? [] : new.unreadable) }
        if e.attribution != .refused, kind != .localNetwork {
            func same(_ a: Process?, _ b: Process?) -> Bool { a == nil || b == nil || (a!.pid == b!.pid && a!.path == b!.path) }
            if !same(askedBy, new.askedBy) || !same(blamed, new.blamed) || (targetPath != nil && new.targetPath != nil && targetPath != new.targetPath) { e.refuse(Self.contradiction, []) }
            else if attribution == .missing, new.attribution == .proven {
                e.attribution = .proven
                e.askedBy = new.askedBy; e.askedByNote = nil; e.blamed = new.blamed; e.grantee = new.grantee; e.target = new.target; e.targetIdentifier = new.targetIdentifier; e.targetPath = new.targetPath
                e.ancestry = new.ancestry; e.ancestryNote = new.ancestryNote; e.allow = new.allow
            } else if ancestry.isEmpty, !new.ancestry.isEmpty { e.ancestry = new.ancestry; e.ancestryNote = new.ancestryNote }
        }
        if kind == .localNetwork {
            e.blamed = blamed ?? new.blamed
            if e.blamed != nil, blamed == nil { e.askedByNote = new.askedByNote }
            if grantee != new.grantee { e.dropBundleID([grantee, new.grantee]) } // see `Correlator.flood`
        }
        // An answer of which nobody knows whose it is, is none. Once it is gone it does not come back.
        if e.attribution != .refused { e.answer = answer ?? new.answer }
        else if attribution != .refused || new.attribution != .refused || answer?.value != new.answer?.value || answer?.reason != new.answer?.reason { e.answer = nil }
        if e.attribution == .refused { e.forgetNames(of: self); e.forgetNames(of: new) }
        e.dropImpossibleAnswer()
        e.delayed = delayed || new.delayed
        e.count = [count, new.count].compactMap { $0 }.max()
        return e
    }

    /// For an event from the history: `running` as of now.
    public func refreshed(_ isRunning: (Process) -> Bool) -> Event {
        var e = self
        if let p = askedBy { e.askedBy!.running = p.running && isRunning(p) }
        if let p = blamed { e.blamed!.running = p.running && isRunning(p) }
        return e
    }

    /// The form that is written to disk: no single event may push out the others, and log lines can quote anything.
    func trimmed(to limit: Int) -> Event {
        var e = self
        e.unreadable = unreadable.prefix(3).flatMap { maskSecrets([$0]) }
        if json(e, pretty: false).utf8.count > limit {
            for i in e.ancestry.indices { e.ancestry[i].command = nil }
            e.candidates = nil
            e.ancestryNote = "The command lines were too long to keep."
        }
        return e
    }

    /// A file can say anything. This holds for the rule about names too.
    var obeysTheRule: Bool { kind == .localNetwork ? askedBy == nil : attribution == .proven ? askedBy != nil : askedBy == nil && ancestry.isEmpty && (attribution == .missing || blamed == nil) }
}

/// The top level of `askedby --json`.
public struct Report: Codable, Sendable {
    public var schema = 1
    public var askedby: String
    public var from: Date
    public var to: Date
    /// Where the events come from: `history`, `log` or both.
    public var sources: [String]
    /// The background recorder has been listening since then, as far as it knows. nil if it is not running.
    public var recordingSince: Date?
    /// The last time the recorder's test line came back from the log.
    public var checkedAt: Date?
    /// Lines or requests that were skipped because there were too many at once.
    public var dropped: Int
    /// Oldest line in the log that can prove a prompt. Anything before it is lost. nil if the log was not read.
    public var promptLinesSince: Date?
    public var events: [Event]
    public init(version: String, from: Date, to: Date, sources: [String], recorder: RecorderState?, dropped: Int, promptLinesSince: Date?, events: [Event]) {
        askedby = version; self.from = from; self.to = to; self.sources = sources; recordingSince = recorder?.recordingSince; checkedAt = recorder?.checkedAt; self.dropped = dropped
        self.promptLinesSince = promptLinesSince; self.events = events
    }
}

public func json<T: Encodable>(_ value: T, pretty: Bool) -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = pretty ? [.sortedKeys, .withoutEscapingSlashes, .prettyPrinted] : [.sortedKeys, .withoutEscapingSlashes]
    let format = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    encoder.dateEncodingStrategy = .custom { date, e in
        var c = e.singleValueContainer()
        try c.encode(date.formatted(format))
    }
    let text = String(decoding: try! encoder.encode(value), as: UTF8.self)
    // JSON only has to escape ASCII control characters. The others can still drive a terminal.
    return escapeUnsafe(text, except: "\n") { $0.utf16.map { String(format: "\\u%04x", $0) }.joined() }
}
