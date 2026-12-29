import Foundation

/// A process as tccd describes it: `TCCDProcess: identifier=…, pid=…, auid=…, euid=…, binary_path=…`.
public struct Party: Equatable, Sendable {
    public let identifier: String
    public let pid: Int32
    public let path: String
}

/// Who took part in a request. `responsible` is the app macOS blames, `accessing` the process that touched
/// the protected thing, `requesting` the process that asked tccd (often a system daemon on its behalf).
public struct Chain: Equatable, Sendable {
    public var responsible: Party?
    public var accessing: Party?
    public var requesting: Party?

    /// The daemon's own name is only the answer when nobody else is named.
    public var asker: Party? { accessing ?? requesting }
    public var blamed: Party? { responsible ?? asker }
}

public enum Parsed<T: Equatable & Sendable>: Equatable, Sendable {
    case ok(T)
    /// The line can be read in more than one way. File names may contain anything except "/" and NUL, so a
    /// program can put a fake `}, accessing={…` in its own path. Naming a process would be a guess.
    case ambiguous
    /// Not the format this version knows.
    case unknown

    public var value: T? { if case .ok(let v) = self { return v } else { return nil } }
}

private func count(_ needle: String, in text: String) -> Int { text.components(separatedBy: needle).count - 1 }

/// The inside of `{TCCDProcess: … }`.
func parseParty(_ body: String) -> Parsed<Party> {
    let keys = [", pid=", ", auid=", ", euid=", "binary_path="]
    let counts = keys.map { count($0, in: body) }
    if counts.contains(where: { $0 > 1 }) || count("responsible_path=", in: body) > 1 { return .ambiguous }
    guard counts.allSatisfy({ $0 == 1 }), body.hasPrefix("identifier=") else { return .unknown }
    let pid = body.range(of: ", pid=")!, auid = body.range(of: ", auid=")!, euid = body.range(of: ", euid=")!
    let path = body.range(of: "binary_path=")!
    guard pid.upperBound <= auid.lowerBound, auid.upperBound <= euid.lowerBound, euid.upperBound <= path.lowerBound,
          let number = Int32(body[pid.upperBound..<auid.lowerBound]) else { return .unknown }
    return .ok(Party(identifier: String(body[body.index(body.startIndex, offsetBy: 11)..<pid.lowerBound]),
                     pid: number, path: String(body[path.upperBound...])))
}

/// `responsible={TCCDProcess: …}, accessing={TCCDProcess: …}, requesting={TCCDProcess: …},`
func parseChain(_ text: String) -> Parsed<Chain> {
    var body = text
    while body.last == " " { body.removeLast() }
    guard body.hasSuffix("},") else { return .unknown } // also catches lines the log cut short
    body.removeLast(2)

    var marks: [(role: Int, range: Range<String.Index>)] = []
    for (role, name) in ["responsible", "accessing", "requesting"].enumerated() {
        var from = body.startIndex
        while let r = body.range(of: name + "={TCCDProcess: ", range: from..<body.endIndex) { marks.append((role, r)); from = r.upperBound }
    }
    marks.sort { $0.range.lowerBound < $1.range.lowerBound }
    guard let first = marks.first, first.range.lowerBound == body.startIndex else { return .unknown }
    // Real lines name each role once and in this order.
    guard zip(marks, marks.dropFirst()).allSatisfy({ $0.role < $1.role }) else { return .ambiguous }

    var chain = Chain()
    for (i, mark) in marks.enumerated() {
        var segment = String(body[mark.range.upperBound..<(i + 1 < marks.count ? marks[i + 1].range.lowerBound : body.endIndex)])
        if i + 1 < marks.count {
            guard segment.hasSuffix("}, ") else { return .unknown }
            segment.removeLast(3)
        }
        switch parseParty(segment) {
        case .ok(let party): if mark.role == 0 { chain.responsible = party } else if mark.role == 1 { chain.accessing = party } else { chain.requesting = party }
        case .ambiguous: return .ambiguous
        case .unknown: return .unknown
        }
    }
    return .ok(chain)
}

/// `Sub:{…}Resp:{TCCDProcess: …}`: the identity that would get the permission, and the process it stands for.
struct Subject: Equatable, Sendable { let grantee: String; let blamed: Party }

func parseSubject(_ text: String) -> Parsed<Subject> {
    let middle = "}Resp:{TCCDProcess: "
    guard text.hasPrefix("Sub:{"), text.hasSuffix("}"), let r = text.range(of: middle) else { return .unknown }
    guard count(middle, in: text) == 1 else { return .ambiguous }
    switch parseParty(String(text[r.upperBound...].dropLast())) {
    case .ok(let p): return .ok(Subject(grantee: String(text[..<r.lowerBound].dropFirst(5)), blamed: p))
    case .ambiguous: return .ambiguous
    case .unknown: return .unknown
    }
}
