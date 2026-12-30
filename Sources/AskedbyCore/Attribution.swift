import Foundation

// The one rule of this program: a process is named only when the log lines of this very request prove it.
//
// Paths and code signing identifiers are free text. A program can put a complete fake role into its own path, and
// macOS cuts long lines. So:
//  1. A line counts only if it is complete and every structural word appears exactly as often as its reading needs.
//     tccd's own words are always there, so a fake one is always one too many (see `parseChain`).
//  2. The pids have to agree with the ids that macOS logs separately for the same message.
//  3. The first doubt is final. `Evidence` keeps it, and nothing that comes later can lift it.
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

/// macOS writes `<…>` where it cuts one argument of a log call, after 1,015 bytes. The length is a second net for one
/// argument, in case other versions leave out the mark.
func isCut(argument text: String) -> Bool { text.utf8.count > 1015 || hasCutMark(text) }
func hasCutMark(_ line: String) -> Bool { line.contains("<…>") }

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
    guard let pid = number(values[1]).flatMap({ Int32(exactly: $0) }), pid > 0, number(values[2]) != nil, number(values[3]) != nil else { return nil }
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
func parseChain(_ text: String) -> Parsed<Chain> {
    if isCut(argument: text) { return .refused(cutOff) }
    var body = Array(text.utf8)[...]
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

func parseSubject(_ text: String) -> Parsed<Subject> {
    if isCut(argument: text) { return .refused(cutOff) }
    let bytes = Array(text.utf8)[...], middle = "}Resp:{TCCDProcess: "
    let at = find(middle, in: bytes)
    guard bytes.starts(with: "Sub:{".utf8), bytes.last == 0x7D, !at.isEmpty else { return .refused(newFormat) }
    guard at.count == 1, find("TCCDProcess", in: bytes).count == 1 else { return .refused(twoReadings) }
    let body = bytes[(at[0] + middle.utf8.count)..<(bytes.endIndex - 1)]
    guard let p = parseParty(body, twoPaths: !find(", responsible_path=", in: body).isEmpty) else { return .refused(twoReadings) }
    return .ok(Subject(grantee: string(bytes[5..<at[0]]), blamed: p))
}

/// What macOS logged about one message. Grows line by line; a doubt never goes away.
struct Evidence {
    private(set) var doubt: String?
    /// Lines that raised a doubt, for the reader.
    private(set) var lines: [String] = []
    private(set) var service: String?
    private(set) var grantee: String?
    /// Automation: another app is the object, and tccd also logs that app's own chain.
    private(set) var isIndirect = false
    private var chains: [Chain] = []
    private var blamed: Party?
    /// The pid in front of the message id: the process that asked tccd.
    private var client: Int32?
    private var accessor: Int32?, object: Int32?

    mutating func doubt(_ why: String, _ line: String) {
        doubt = doubt ?? why
        if lines.count < 3, !lines.contains(line) { lines.append(line) }
    }

    mutating func message(id: String, _ line: String) {
        guard let pid = id.split(separator: ".").first.flatMap({ Int32($0) }) else { return }
        if let client, client != pid { doubt("log lines contradict each other.", line) }
        client = pid
    }

    mutating func service(_ name: String?, _ line: String) {
        guard let name else { return }
        if let service, service != name { doubt("log lines contradict each other.", line) }
        service = service ?? name
        if name == "kTCCServiceAppleEvents" { isIndirect = true }
    }

    mutating func indirect() { isIndirect = true }

    /// `REQUEST_MSG`, a list of `key=value` lines. Text in it can hold line breaks, so a key that appears twice is no key.
    mutating func request(_ line: String) {
        if hasCutMark(line) { return doubt(cutOff, line) }
        let text = Array(line.utf8)[...]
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
        if Set(named).count > 1 { doubt("log lines contradict each other.", line) }
        accessor = named.first
        object = pid("indirect_object_token")
        if object != nil { isIndirect = true }
        let services = find("\n\tservice=\"", in: text)
        if services.count > 1 { doubt(twoReadings, line) }
        if let s = services.first { service(serviceName(string(text[(s + 11)...].prefix { $0 != 0x22 })), line) }
    }

    mutating func chain(_ text: String, _ line: String) {
        switch parseChain(text) {
        case .refused(let why): doubt(why, line)
        case .ok(let new):
            if chains.contains(new) { return }
            if chains.count == 8 { return doubt("too many log lines.", line) }
            chains.append(new)
        }
    }

    mutating func subject(_ text: String, _ line: String) {
        switch parseSubject(text) {
        case .refused(let why): doubt(why, line)
        case .ok(let s):
            if let blamed, blamed != s.blamed { doubt("log lines contradict each other.", line) }
            if let grantee, grantee != s.grantee { doubt("log lines contradict each other.", line) }
            blamed = s.blamed; grantee = s.grantee
        }
    }

    var verdict: Verdict {
        if let doubt { return .refused(doubt) }
        var chains = chains
        // The app that would be controlled describes itself first. It is not the one that asks, unless the ids say so.
        if isIndirect, let object, accessor != object { chains.removeAll { $0.asker.pid == object && $0.requesting.pid == object } }
        let missing = Verdict.missing(blamed: blamed.map(Proven.init))
        guard let c = chains.last else { return missing }
        guard chains.count == 1 else { return .refused("log lines contradict each other.") }
        // Without the message id nothing ties the names to this message, and without the permission it could be the app that would be controlled.
        guard let client, service != nil else { return missing }
        if isIndirect, accessor == nil || object == nil { return missing }
        guard c.requesting.pid == client, accessor == nil || c.asker.pid == accessor, object == nil || c.requesting.pid == object,
              blamed == nil || blamed == c.blamed else { return .refused("log lines contradict each other.") }
        return .proven(Proof(asker: Proven(c.asker), blamed: Proven(c.blamed), target: isIndirect ? Proven(c.requesting) : nil))
    }
}

func serviceName<S: StringProtocol>(_ text: S) -> String? {
    let name = text.prefix { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }
    return name.hasPrefix("kTCCService") && name.count < 100 ? String(name) : nil
}
