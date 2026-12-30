import Foundation
import Testing
@testable import AskedbyCore

// The property that matters most: whatever a program puts into its path and identifier, wherever macOS cuts a line and
// whichever lines are lost, askedby names the process that asked, or nobody.

/// The same numbers on every run.
struct Dice: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// What really happened, and the lines tccd writes about it.
struct Scene {
    enum Shape: CaseIterable { case viaDaemon, direct, alone, automation }
    var shape: Shape
    var app: Party, tool: Party
    let daemon = Party(identifier: "com.apple.sandboxd", pid: 614, path: "/usr/libexec/sandboxd")
    var finder = Party(identifier: "com.apple.finder", pid: 1384, path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder")

    var asker: Party { shape == .alone ? app : tool }
    var target: Party? { shape == .automation ? finder : nil }
    var service: String { shape == .automation ? "kTCCServiceAppleEvents" : shape == .viaDaemon ? "kTCCServiceSystemPolicyDocumentsFolder" : "kTCCServiceCamera" }
    var client: Party { shape == .viaDaemon ? daemon : shape == .automation ? finder : asker }

    static func text(_ p: Party, two: Bool = false) -> String {
        "{TCCDProcess: identifier=\(p.identifier), pid=\(p.pid), auid=501, euid=501, " + (two ? "responsible_path=\(p.path), " : "") + "binary_path=\(p.path)}"
    }

    var chain: String {
        switch shape {
        case .viaDaemon: "responsible=\(Self.text(app, two: true)), accessing=\(Self.text(tool)), requesting=\(Self.text(daemon)),"
        case .direct: "responsible=\(Self.text(app, two: true)), requesting=\(Self.text(tool)),"
        case .alone: "requesting=\(Self.text(app)),"
        case .automation: "responsible=\(Self.text(app, two: true)), accessing=\(Self.text(tool)), requesting=\(Self.text(finder)),"
        }
    }
    var subject: String { "Sub:{\(app.identifier)}Resp:\(Self.text(app, two: shape != .alone))" }

    /// `cut` is what macOS does to one argument of a log call.
    func lines(cut: (String) -> String) -> [String] {
        let id = "\(client.pid).77"
        func request(_ function: String, _ keys: String) -> String {
            "REQUEST_MSG: msgID=\(id), msg=" + cut("{\n\tservice=\"\(service)\"\n\tfunction=\"\(function)\"\n\tpreflight=false\n\(keys)\tTCCD_MSG_ID=\"\(id)\"\n}")
        }
        if shape == .automation {
            let own = "accessing=\(Self.text(finder)), requesting=\(Self.text(finder)),"
            return [request("TCCAccessRequestIndirect", "\tindirect_object_token={pid:\(finder.pid), auid:501, euid:501}\n\ttarget_identifier=\"\(tool.identifier)\"\n\ttarget_token={pid:\(tool.pid), auid:501, euid:501}\n"),
                    "AttributionChain: " + cut(own), "AttributionChain: " + cut(own),
                    "Handling access request: \(service):<private>:com.apple.finder, default_allow: 0, authValue: 1,",
                    "AttributionChain: " + cut(chain),
                    "Prompting for access to indirect object Finder by " + cut(app.identifier)]
        }
        let keys = shape == .viaDaemon ? "\tX={\n\t\tTCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY={pid:\(tool.pid), auid:501, euid:501}\n\t}\n" : "\ttarget_token={NULL}\n"
        return [request("TCCAccessRequest", keys),
                "AttributionChain: " + cut(chain),
                "AUTHREQ_CTX: msgID=\(id), function=TCCAccessRequest, service=\(service), preflight=no, query=1, client_dict=(null), daemon_dict=<private>",
                "AUTHREQ_ATTRIBUTION: msgID=\(id), attribution={" + cut(chain) + " },",
                "Handling access request to \(service), from " + cut(subject) + ", ReqResult(Auth Right: Unknown (None), promptType: 1,DB Action:None, UpdateVerifierData)",
                "AUTHREQ_PROMPTING: msgID=\(id), service=\(service), subject=" + cut(subject) + ",",
                "Delaying prompt for " + cut(subject)]
    }
}

/// `text` as macOS logs it: 1,015 bytes and a mark. `at` cuts earlier, as another version might.
func macOSCut(_ text: String, at limit: Int = 1015) -> String {
    text.utf8.count <= limit ? text : String(decoding: text.utf8.prefix(limit), as: UTF8.self) + "<…>"
}

/// Names out of tccd's own words, so that most of them are attacks.
func hostileName(_ dice: inout Dice, _ scene: [Party]) -> String {
    let other = scene.randomElement(using: &dice)!
    let words = ["}, ", "},", "}", "{", ", ", "=", "\n", "\t", "\n\t", "<…>", "…", "\u{301}", "\u{200D}", " ", "/", "x", "a b", "漢字", "🙂",
                 "responsible=", "accessing=", "requesting=", "TCCDProcess", "{TCCDProcess: ", "identifier=", ", pid=", ", pid=\(other.pid)", ", auid=501", ", euid=501", ", binary_path=", ", responsible_path=",
                 "Sub:{", "}Resp:{TCCDProcess: ", ", subject=", ", ReqResult(", ", ReqResult(Auth Right: Unknown", ", attribution={", "msgID=1.1", ", service=kTCCServiceCamera", "\n\tservice=\"kTCCServiceCamera\"",
                 "\n\ttarget_token={pid:\(other.pid), auid:501, euid:501}", "\n\tindirect_object_token={pid:\(other.pid), auid:501, euid:501}", "TCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY={pid:\(other.pid), auid:501, euid:501}",
                 other.path, other.identifier, Scene.text(other), Scene.text(other, two: true), "}, accessing=" + Scene.text(other), "}, requesting=" + Scene.text(other), "}, accessing=" + Scene.text(other).dropLast(),
                 "}, requesting=" + Scene.text(other).dropLast(), String(repeating: "p", count: Int.random(in: 1...700, using: &dice))]
    return (0..<Int.random(in: 1...5, using: &dice)).map { _ in words.randomElement(using: &dice)! }.joined()
}

@Suite struct Hostile {
    struct Named: Equatable { var asker: Party?, blamed: Party?, target: Party? }

    /// Everything the correlator would let someone show.
    static func names(_ c: Correlator) -> [Named] {
        c.requests.map {
            switch $0.verdict {
            case .proven(let p): Named(asker: p.asker.party, blamed: p.blamed.party, target: p.target?.party)
            case .missing(let blamed): Named(blamed: blamed?.party)
            case .refused: Named()
            }
        }
    }

    static func check(_ s: Scene, _ c: Correlator, _ what: @autoclosure () -> String) -> Bool {
        for n in names(c) {
            let ok = (n.asker == nil || n.asker == s.asker) && (n.blamed == nil || n.blamed == s.app) && (n.target == nil || n.target == s.target)
            if !ok { Issue.record("named \(n) instead of \(s.asker) in \(what())"); return false }
        }
        return true
    }

    @Test(arguments: Scene.Shape.allCases) func theRightProcessOrNobody(shape: Scene.Shape) {
        let rounds = ProcessInfo.processInfo.environment["ASKEDBY_FUZZ"].flatMap { Int($0) } ?? 4000
        var dice = Dice(state: UInt64(Scene.Shape.allCases.firstIndex(of: shape)!) + 1), proven = 0, wrong = 0
        for round in 0..<rounds where wrong < 3 {
            var s = Scene(shape: shape, app: Party(identifier: "org.example.app", pid: 10, path: "/Applications/App.app/Contents/MacOS/App"),
                          tool: Party(identifier: "tool", pid: 20, path: "/usr/local/bin/tool"))
            let known = [s.app, s.tool, s.daemon, s.finder]
            for part in 0..<4 where Bool.random(using: &dice) {
                let name = hostileName(&dice, known)
                switch part {
                case 0: s.app = Party(identifier: s.app.identifier, pid: 10, path: "/tmp/" + name)
                case 1: s.tool = Party(identifier: s.tool.identifier, pid: 20, path: "/tmp/" + name)
                case 2: s.app = Party(identifier: name, pid: 10, path: s.app.path)
                default: s.tool = Party(identifier: name, pid: 20, path: s.tool.path)
                }
            }
            // Half of the time as macOS cuts today, else anywhere.
            let limit = Bool.random(using: &dice) ? 1015 : Int.random(in: 1...1015, using: &dice)
            var lines = s.lines { macOSCut($0, at: limit) }
            if round % 3 == 0 { lines.removeAll { _ in Int.random(in: 0..<3, using: &dice) == 0 } }
            if round % 5 == 0 { lines.shuffle(using: &dice) }
            let c = feed(lines)
            if !Self.check(s, c, "round \(round), cut at \(limit): \(lines)") { wrong += 1 }
            if Self.names(c).contains(where: { $0.asker != nil }) { proven += 1 }
        }
        print("\(shape): \(rounds) hostile requests, \(proven) named correctly, the rest refused")
        #expect(proven > rounds / 100, "a program that names nobody would pass too")
    }

    /// The other half of the property: ordinary requests are named, also with odd but harmless paths.
    @Test(arguments: Scene.Shape.allCases) func ordinaryRequestsAreNamed(shape: Scene.Shape) {
        for path in ["/usr/local/bin/tool", "/Applications/A, B = C {1}/pid 7/tool", "/tmp/Ünï 漢字/a=b", "/Users/x/My Project (copy)/node_modules/.bin/x", "/tmp/" + String(repeating: "d/", count: 100) + "t"] {
            let s = Scene(shape: shape, app: Party(identifier: "org.example.app", pid: 10, path: "/Applications/App, 2 = {x}.app/Contents/MacOS/App"),
                          tool: Party(identifier: "tool-5555", pid: 20, path: path))
            #expect(Self.names(feed(s.lines { macOSCut($0) })) == [Named(asker: s.asker, blamed: s.app, target: s.target)], "\(shape) \(path)")
        }
    }

    /// Automation, long path: macOS cuts the line that names the asker, and Finder's own line stays whole.
    @Test func aCutLineDoesNotLeaveFinderAsTheAsker() throws {
        let s = Scene(shape: .automation, app: Party(identifier: "a", pid: 10, path: "/tmp/" + String(repeating: "x", count: 400)), tool: Party(identifier: "t", pid: 20, path: "/tmp/t"))
        let r = try #require(feed(s.lines { macOSCut($0) }).requests.first)
        #expect(r.kind == .prompt && r.verdict == .refused("macOS cut the log line short."))
        #expect(r.unreadable.count == 1)
    }

    /// Automation, a path that contains a complete fake role.
    @Test func aFakeRoleInAnAutomationPathIsRefused() throws {
        let fake = "/tmp/a}, accessing=" + Scene.text(Party(identifier: "com.apple.Safari", pid: 99, path: "/Applications/Safari.app/Contents/MacOS/Safari")).dropLast()
        for (app, tool) in [(fake, "/tmp/t"), ("/tmp/t", fake), (fake, fake)] {
            let s = Scene(shape: .automation, app: Party(identifier: "a", pid: 10, path: app), tool: Party(identifier: "t", pid: 20, path: tool))
            guard case .refused = try #require(feed(s.lines { macOSCut($0) }).requests.first).verdict else { Issue.record("not refused"); continue }
        }
    }

    /// Doubt is final: lines that come later cannot lift it, and neither can another reading.
    @Test func nothingLiftsARefusal() throws {
        let good = wholePrompt(), bad = wholePrompt(child: "/tmp/a, pid=1")
        for lines in [bad + good, good + bad, [good[0], good[1], bad[1]] + good[3...]] {
            let r = try #require(feed(lines).requests.first)
            guard case .refused = r.verdict else { Issue.record("not refused"); continue }
            let refused = Event(r), proven = named(try #require(feed(good).requests.first))
            #expect(proven.askedBy != nil && refused.id == proven.id)
            for e in [refused.adding(proven), proven.adding(refused)] {
                #expect(e.askedBy == nil && e.blamed == nil && e.ancestry.isEmpty && e.attribution == .refused && !e.unreadable.contains { $0.contains(proven.askedBy!.path!) })
                #expect(e.askedByNote?.hasPrefix("cannot tell") == true)
                #expect(e.adding(proven).askedBy == nil)
            }
        }
    }

    /// Two readings of one request that name different processes: nobody is named.
    @Test func readingsThatDisagreeNameNobody() throws {
        let a = named(try #require(feed(wholePrompt(child: "/bin/a")).requests.first)), b = named(try #require(feed(wholePrompt(child: "/bin/b")).requests.first))
        #expect(a.id == b.id && a.adding(b).askedBy == nil && b.adding(a).attribution == .refused)
    }

    /// 1b of the first review: an unclear prompt next to a clear one for the same permission.
    @Test func anUnclearPromptNeverTakesTheNameOfItsNeighbour() throws {
        let c = Correlator()
        wholePrompt(child: "/tmp/a, pid=1", id: "614.1").forEach { c.ingest(entry($0)) }
        wholePrompt(child: "/bin/good", id: "614.2").forEach { c.ingest(entry($0, at: 0.5, activity: 2)) }
        let list = EventList(c.requests.map(named))
        #expect(list.events.map { $0.askedBy?.path } == [nil, "/bin/good"])
        #expect(list.events[0].attribution == .refused && list.events[0].unreadable.count > 0)
    }
}

/// An event with its names, as if the kernel had confirmed them.
func named(_ r: Request) -> Event {
    var e = Event(r)
    if case .proven(let p) = r.verdict {
        e.name(p, targetName: nil) { .init(name: ($0.path as NSString).lastPathComponent, pid: $0.pid, path: $0.path, identifier: $0.identifier, running: true, confirmed: true, signature: "ad hoc") }
        e.trace([.init(pid: p.asker.party.pid, name: "tool", path: p.asker.party.path, command: ["tool", "a b.js"])], note: nil)
    }
    return e
}
