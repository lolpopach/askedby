import Foundation

// The one rule of this program: a process is named only when the log lines of this very request prove it.
//
// Paths and code signing identifiers are free text. A program can put a complete fake role into its own path, and
// macOS cuts long lines. So:
//  1. Only a line that macOS did not cut is read at all. `WholeLine` is that check, and nothing here takes a plain String.
//  2. Every structural word has to appear exactly as often as its reading needs. tccd's own words are always there, so a
//     fake one is always one too many (see `parseChain`).
//  3. A name needs a line with the id of this message: the line with the names itself, or the request that gives the pid of
//     the asker. That two lines come from the same thread at the same time proves nothing, because lines get lost.
//  4. The first doubt is final. `Evidence` keeps it, and nothing that comes later can lift it.
// `Proven` can only be made in this file, and `Event` takes names only as `Proven`.

/// A process as tccd describes it: `TCCDProcess: identifier=…, pid=…, auid=…, euid=…, binary_path=…`.
public struct Party: Equatable, Sendable {
    public let identifier: String
    public let pid: Int32
    public let path: String
}

/// A process that passed every check.
public struct Proven: Equatable, Sendable {
    public let party: Party
    fileprivate init(_ party: Party) { self.party = party }
}

public struct Proof: Equatable, Sendable {
    public let asker: Proven
    /// The app that macOS names in the prompt.
    public let blamed: Proven
    /// Automation only: the app that would be controlled.
    public let target: Proven?
}

public enum Verdict: Equatable, Sendable {
    case proven(Proof)
    /// The lines that would name the process are not there. More lines may still come.
    case missing(blamed: Proven?)
    /// There are lines, and they cannot be trusted. Final.
    case refused(String)
}

/// Who took part in a request. `responsible` is the app macOS blames, `accessing` the process that touched
/// the protected thing, `requesting` the process that asked tccd (often a system daemon on its behalf).
struct Chain: Equatable, Sendable {
    var responsible: Party?
    var accessing: Party?
    var requesting: Party
    var asker: Party { accessing ?? requesting }
    var blamed: Party { responsible ?? asker }
}

enum Parsed<T: Equatable & Sendable>: Equatable, Sendable {
    case ok(T)
    case refused(String)
    var value: T? { if case .ok(let v) = self { return v } else { return nil } }
}

let cutOff = "macOS cut the log line short.", twoReadings = "a log line can be read in more than one way.", newFormat = "askedby does not know this log format."

/// Text from a log line that macOS did not cut, or a part of it.
///
/// Measured on macOS 27.3.1 with tccd's own format strings: the arguments of one log call share about 1,020 bytes, and the rest
/// is dropped. Sometimes `<…>` or `<decode: missing data>` marks the place, often nothing does, and Apple's words after it are
/// still there. The shortest line that had lost something was 1,033 bytes long. So a long line counts as cut, marked or not.
struct WholeLine {
    static let limit = 1000
    let bytes: Bytes
    var text: String { string(bytes) }

    init?(_ line: String) {
        let all = Array(line.utf8)[...]
        guard all.count < Self.limit, find("<…>", in: all).isEmpty, find("<decode:", in: all).isEmpty else { return nil }
        bytes = all
    }
    private init(part: Bytes) { bytes = part }

    func after(_ prefix: String) -> WholeLine? { bytes.starts(with: prefix.utf8) ? WholeLine(part: bytes.dropFirst(prefix.utf8.count)) : nil }
    func before(_ suffix: String) -> WholeLine? { bytes.suffix(suffix.utf8.count).elementsEqual(suffix.utf8) ? WholeLine(part: bytes.dropLast(suffix.utf8.count)) : nil }
    /// The two sides of `word`, if it is there exactly once.
    func split(_ word: String) -> (WholeLine, WholeLine)? {
        let at = find(word, in: bytes)
        return at.count == 1 ? (WholeLine(part: bytes[..<at[0]]), WholeLine(part: bytes[(at[0] + word.utf8.count)...])) : nil
    }
    func contains(_ word: String) -> Bool { !find(word, in: bytes).isEmpty }
    /// The number after `key`, if the key is there exactly once.
    func number(_ key: String) -> Int? { split(key).flatMap { Int(string($0.1.bytes.prefix { (48...57).contains($0) })) } }
}

// MARK: Bytes. String search follows Unicode rules, where a combining character can hide the "=" before it.

typealias Bytes = ArraySlice<UInt8>

func find(_ word: String, in text: Bytes) -> [Int] {
    let w = Array(word.utf8)
    guard let first = w.first, text.count >= w.count else { return [] }
    var found: [Int] = [], i = text.startIndex
    while i <= text.endIndex - w.count {
        if text[i] == first, text[i..<i + w.count].elementsEqual(w) { found.append(i); i += w.count } else { i += 1 }
    }
    return found
}

private func string(_ b: Bytes) -> String { String(decoding: b, as: UTF8.self) }
private func number(_ b: Bytes) -> Int64? { b.count < 12 && !b.isEmpty && b.allSatisfy({ (48...57).contains($0) || $0 == 45 }) ? Int64(string(b)) : nil }

/// The inside of `{TCCDProcess: … }`. `twoPaths`: with `responsible_path`, which macOS writes for the blamed app only.
private func parseParty(_ body: Bytes, twoPaths: Bool) -> Party? {
    let keys = ["identifier=", ", pid=", ", auid=", ", euid="] + (twoPaths ? [", responsible_path="] : []) + [", binary_path="]
    var starts: [Int] = [], ends: [Int] = []
    for key in keys {
        let at = find(key, in: body)
        guard at.count == 1, at[0] >= ends.last ?? body.startIndex else { return nil }
        starts.append(at[0]); ends.append(at[0] + key.utf8.count)
    }
    guard starts[0] == body.startIndex, find(", responsible_path=", in: body).count == (twoPaths ? 1 : 0) else { return nil }
    let values = ends.indices.map { body[ends[$0]..<($0 + 1 < starts.count ? starts[$0 + 1] : body.endIndex)] }
    guard let pid = number(values[1]).flatMap({ Int32(exactly: $0) }), pid > 0, number(values[2]) != nil, number(values[3]) != nil, values.last!.first == 0x2F else { return nil }
    // Checked on every real line seen. A fake role in the app's path would therefore always appear twice.
    if twoPaths, !values[4].elementsEqual(values[5]) { return nil }
    return Party(identifier: string(values[0]), pid: pid, path: string(values.last!))
}

/// `responsible={TCCDProcess: …}, accessing={TCCDProcess: …}, requesting={TCCDProcess: …},`
///
/// Why this reading is the only one for a complete line: tccd's own words are all in it, so a program can only add words.
/// All three roles are already the most there can be. With two real roles a program would have to add `accessing`, in the
/// identifier or path of the app before it. The path is written twice. In the identifier, the app's `responsible_path`
/// would end up inside the fake role, where it is not allowed.
func parseChain(_ line: WholeLine) -> Parsed<Chain> {
    var body = line.bytes
    while body.last == 0x20 { body.removeLast() }
    guard body.suffix(2).elementsEqual("},".utf8) else { return .refused(newFormat) }
    body.removeLast(2)

    let roles = ["responsible", "accessing", "requesting"]
    let marks = roles.map { find($0 + "=", in: body) }
    guard marks.allSatisfy({ $0.count <= 1 }) else { return .refused(twoReadings) }
    let present = roles.indices.filter { !marks[$0].isEmpty }
    guard present.last == 2, marks[present[0]][0] == body.startIndex, find("TCCDProcess", in: body).count == present.count else {
        return .refused(present.last == 2 ? twoReadings : newFormat)
    }
    var parties: [Int: Party] = [:]
    for (n, role) in present.enumerated() {
        let start = marks[role][0]
        var end = body.endIndex
        if n + 1 < present.count {
            end = marks[present[n + 1]][0] - 3
            guard end > start, body[end..<end + 3].elementsEqual("}, ".utf8) else { return .refused(twoReadings) }
        }
        let opening = roles[role] + "={TCCDProcess: "
        guard start + opening.utf8.count < end, body[start..<start + opening.utf8.count].elementsEqual(opening.utf8),
              let party = parseParty(body[(start + opening.utf8.count)..<end], twoPaths: role == 0) else { return .refused(twoReadings) }
        parties[role] = party
    }
    return .ok(Chain(responsible: parties[0], accessing: parties[1], requesting: parties[2]!))
}

/// `Sub:{…}Resp:{TCCDProcess: …}`: the identity that would get the permission, and the process it stands for.
struct Subject: Equatable, Sendable { let grantee: String; let blamed: Party }

func parseSubject(_ line: WholeLine) -> Parsed<Subject> {
    let bytes = line.bytes, middle = "}Resp:{TCCDProcess: "
    let at = find(middle, in: bytes)
    guard bytes.starts(with: "Sub:{".utf8), bytes.last == 0x7D, !at.isEmpty else { return .refused(newFormat) }
    guard at.count == 1, find("TCCDProcess", in: bytes).count == 1 else { return .refused(twoReadings) }
    let body = bytes[(at[0] + middle.utf8.count)..<(bytes.endIndex - 1)]
    guard let p = parseParty(body, twoPaths: !find(", responsible_path=", in: body).isEmpty) else { return .refused(twoReadings) }
    return .ok(Subject(grantee: string(bytes[(bytes.startIndex + 5)..<at[0]]), blamed: p))
}

/// What macOS logged about one message. Grows line by line; a doubt never goes away.
///
/// `tied`: the line has the id of the message. Lines without one count only while the request `isAlone`, see `Correlator`.
struct Evidence {
    private(set) var doubt: String?
    /// Lines that raised a doubt, for the reader.
    private(set) var lines: [String] = []
    /// nil if lines contradict each other.
    private(set) var service: String?
    private(set) var grantee: String?
    /// No other request was ever in the same thread and activity, and the log has the beginning of this one.
    var isAlone = false
    /// Another app is the object, and tccd also logs that app's own chain.
    var isAutomation: Bool { hasTiedService && service == "kTCCServiceAppleEvents" }
    private var chains: [(chain: Chain, tied: Bool)] = []
    private var subject: Subject?, hasTiedSubject = false, hasTiedService = false, servicesDiffer = false
    /// The pid in front of the message id: the process that asked tccd.
    private var client: Int32?
    /// From `REQUEST_MSG`: the process that touched the protected thing, and the app that would be controlled.
    private var request: (accessor: Int32?, object: Int32?)?

    static let contradiction = "log lines contradict each other."

    mutating func doubt(_ why: String, _ line: String) {
        doubt = doubt ?? why
        if lines.count < 3, !lines.contains(line) { lines.append(line) }
    }

    /// The only way to a line that can be read. A line that macOS cut leaves a doubt instead.
    mutating func whole(_ line: String) -> WholeLine? {
        if let w = WholeLine(line) { return w }
        doubt(cutOff, line)
        return nil
    }

    mutating func message(id: String) { client = id.split(separator: ".").first.flatMap { Int32($0) } }

    // The next three return false for a line without an id that contradicts what is known: it is from another request.

    @discardableResult
    mutating func service(_ name: String?, tied: Bool, _ line: String) -> Bool {
        guard let name else { return true }
        if let service, service != name {
            if !tied { return false }
            servicesDiffer = true; doubt(Self.contradiction, line)
        }
        service = servicesDiffer ? nil : name
        if tied { hasTiedService = true }
        return true
    }

    /// Another request was in the same place. What came from lines without an id may be about that one.
    mutating func leave() {
        guard isAlone else { return }
        var before = false
        if case .proven = verdict { before = true }
        isAlone = false
        chains.removeAll { !$0.tied }
        if !hasTiedSubject { subject = nil; grantee = nil }
        if !hasTiedService { service = nil }
        // A name that was already shown has to be taken back.
        if before, case .missing = verdict { doubt = "the log lines of two requests cannot be told apart." }
    }

    /// `REQUEST_MSG`, a list of `key=value` lines. Text in it can hold line breaks and quotes, so a key that appears twice is no key.
    mutating func request(_ whole: WholeLine, _ line: String) {
        let text = whole.bytes
        func pid(_ key: String) -> Int32? {
            let at = find("\t" + key + "=", in: text)
            guard let start = at.first else { return nil }
            let value = string(text[(start + key.utf8.count + 2)...].prefix { $0 != 0x0A })
            if at.count == 1, value == "{NULL}" { return nil }
            guard at.count == 1, value.hasPrefix("{pid:"), value.hasSuffix("}"), let n = Int32(value.dropFirst(5).prefix { $0 != "," }) else {
                doubt(at.count == 1 ? newFormat : twoReadings, line)
                return nil
            }
            return n
        }
        let named = [pid("target_token"), pid("TCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY")].compactMap { $0 }
        if Set(named).count > 1 { doubt(Self.contradiction, line) }
        let new = (accessor: named.first, object: pid("indirect_object_token"))
        request = new
        let services = find("\n\tservice=\"", in: text)
        if services.count > 1 { doubt(twoReadings, line) }
        if let s = services.first { service(serviceName(string(text[(s + 11)...].prefix { $0 != 0x22 })), tied: true, line) }
    }

    @discardableResult
    mutating func chain(_ text: WholeLine, tied: Bool, _ line: String) -> Bool {
        switch parseChain(text) {
        case .refused(let why): doubt(why, line)
        case .ok(let new):
            if let i = chains.firstIndex(where: { $0.chain == new }) { chains[i].tied = chains[i].tied || tied; return true }
            if !tied {
                let isTarget = isAutomation && new.asker == new.requesting
                guard new.requesting.pid == client, isTarget || request?.accessor == nil || new.asker.pid == request?.accessor else { return false }
                if !isAutomation, !chains.isEmpty { return false }
            }
            if chains.count == 8 { doubt("too many log lines.", line); return true }
            chains.append((new, tied))
        }
        return true
    }

    @discardableResult
    mutating func subject(_ text: WholeLine, tied: Bool, _ line: String) -> Bool {
        switch parseSubject(text) {
        case .refused(let why): doubt(why, line)
        case .ok(let new):
            if !tied, let known = subject?.blamed ?? chains.first?.chain.blamed, known != new.blamed { return false }
            if let subject, subject != new { doubt(Self.contradiction, line) }
            subject = new; grantee = new.grantee
            if tied { hasTiedSubject = true }
        }
        return true
    }

    /// For a prompt that appears long after it was asked for. A line that says nothing about the app does not contradict either.
    func isSameApp(_ prompting: String) -> Bool {
        guard let app = subject?.blamed ?? chains.last?.chain.blamed, let (_, text) = WholeLine(prompting)?.split(", subject="),
              let new = (text.before(", ") ?? text.before(",")).flatMap({ parseSubject($0).value }) else { return true }
        return new.blamed == app
    }

    var verdict: Verdict {
        if let doubt { return .refused(doubt) }
        var chains = chains
        // Text in a request can imitate an object. Only Automation has one.
        let isIndirect = isAutomation, accessor = request?.accessor, object = isIndirect ? request?.object : nil
        // The app that would be controlled describes itself first. It is not the one that asks, unless the ids say so.
        if isIndirect, let object, accessor != object { chains.removeAll { $0.chain.asker.pid == object && $0.chain.requesting.pid == object } }
        // One line is all there is, so its two mentions of the app have to agree. An app whose bundle id is not its signing identifier stays unnamed.
        let app = subject.flatMap { hasTiedSubject && ($0.grantee == $0.blamed.identifier || $0.grantee == $0.blamed.path) ? Proven($0.blamed) : nil }
        guard let (c, isTied) = chains.last else { return .missing(blamed: app) }
        guard chains.count == 1 else { return .refused(Self.contradiction) }
        if let subject, subject.blamed != c.blamed { return .refused(Self.contradiction) }
        guard let client, hasTiedService else { return .missing(blamed: app) }
        if isIndirect, accessor == nil || object == nil { return .missing(blamed: app) }
        guard c.requesting.pid == client, accessor == nil || c.asker.pid == accessor, object == nil || c.requesting.pid == object else { return .refused(Self.contradiction) }
        // Without its own id the chain needs the pid from the request. `client` is that pid if a process asked for itself.
        guard isTied || accessor != nil || (request != nil && c.accessing == nil) else { return .missing(blamed: app) }
        return .proven(Proof(asker: Proven(c.asker), blamed: Proven(c.blamed), target: isIndirect ? Proven(c.requesting) : nil))
    }
}

func serviceName<S: StringProtocol>(_ text: S) -> String? {
    let name = text.prefix { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }
    return name.hasPrefix("kTCCService") && name.count < 100 ? String(name) : nil
}
