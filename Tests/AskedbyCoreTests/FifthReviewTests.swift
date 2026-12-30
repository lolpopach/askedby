import Foundation
import Testing
@testable import AskedbyCore

/// The findings of the recheck.
@Suite struct FifthReview {
    /// Follows `lines`, and gives what was shown first and everything from its retraction on, in all the forms in which it leaves askedby.
    static func updates(_ lines: [LogEntry], floodLimit: Int = Correlator.floodLimit, blamed: Bool = false) throws -> (first: String, later: [String]) {
        var template = Array((String(cString: realpath(NSTemporaryDirectory(), nil)) + "/askedby.XXXXXX").utf8CString)
        let folder = String(cString: mkdtemp(&template)), h = try #require(try History(parent: folder, create: true)), r = Renderer(color: false, home: "/Users/me")
        defer { try? FileManager.default.removeItem(atPath: folder) }
        _ = try h.lock()
        func forms(_ e: Event) -> String { [r.text(e), r.text(e, now: e.time, waiting: false), r.updateLine(e), json(e, pretty: true)].joined() }
        var known = EventList(), first: Event?, later: [String] = []
        let f = Follower<Int>(all: false, correlator: Correlator(floodLimit: floodLimit), capture: { _ in nil }, look: { r, _ in named(r) }, lookAtBlock: { b in
            Event(b, app: blamed ? .init(name: "Lan", pid: b.pid, path: "/Applications/Lan", identifier: b.bundleID, running: true, confirmed: true, signature: "ad hoc") : nil, candidates: [.init(pid: 9, name: "part", path: "/x/part", command: nil)])
        }) { e, _ in
            let news = known.merge(e)
            if let news { try? h.append(news) }
            // An answer is news too, and takes nothing back.
            if first == nil { first = e } else if e.id == first!.id, e.kind == .localNetwork || e.attribution == .refused { later += [e, news].compactMap { $0 }.map(forms) }
        }
        lines.forEach { f.take($0) }
        try h.tidy(dropOld: false, now: lines[0].time)
        // What the history file holds after its next clean-up, and what is read from it.
        let events = try h.events(now: lines[0].time).filter { $0.id == first?.id }
        return (forms(try #require(first)), later + events.map(forms))
    }

    // 1
    @Test func aNameThatWasTakenBackIsGoneEverywhere() throws {
        let app = "/Applications/VictimApp", child = "/opt/victimtool"
        let shown = wholePrompt(app: app, child: child).map { entry($0.replacingOccurrences(of: "org.example.term", with: "com.victim.id")) }
        // The last one stays in the same request and quotes the name itself, in a line that was cut.
        let cut = entry("Handling access request to \(Self.service), from Sub:{com.victim.id}Resp:\(party("com.victim.id", 10, app, responsible: true)), <…>", at: 0.01)
        for more in FourthReview.signs.map(\.1) + [[cut]] {
            let (first, later) = try Self.updates(shown + more)
            #expect(first.contains("victimtool") && first.contains("VictimApp") && first.contains("com.victim.id"))
            #expect(!later.isEmpty && later.allSatisfy { !$0.lowercased().contains("victim") }, "\(more.map(\.message)) \(later.first { $0.lowercased().contains("victim") } ?? "")")
        }
        // Automation has a target too.
        let automation = [ThirdReview.automation("30.1", tool: 20), ThirdReview.own, ThirdReview.handling(1), ThirdReview.chain("VictimApp", 10, "victimtool", 20, ThirdReview.finder), "Prompting for access to indirect object Finder by VictimApp"].map { entry($0) }
        let (first, later) = try Self.updates(automation + [entry(ThirdReview.automation("30.2", tool: 21), at: 1)])
        #expect(first.contains("victimtool") && first.contains("/System/Finder"))
        #expect(!later.isEmpty && later.allSatisfy { !$0.lowercased().contains("victim") && !$0.contains("Finder") && !$0.contains("finder") }, "\(later)")
    }

    @Test(arguments: [true, false]) func aBundleIDThatWasTakenBackIsGoneEverywhere(isRunning: Bool) throws {
        let block = [entry("Got local network blocked notification: pid: 7, uuid: AAAA, bundle_id: (null)", process: agent, activity: 0), entry("Found bundle ID: com.victim.app", at: 0.0002, process: agent, activity: 0)]
        let flood = (0..<200).map { entry("AttributionChain: x", at: 0.1 + Double($0) / 1000, activity: UInt64($0 + 5)) }
        let (first, later) = try Self.updates(block + flood, floodLimit: 100, blamed: isRunning)
        #expect(first.contains("com.victim.app"))
        #expect(!later.isEmpty && later.allSatisfy { !$0.contains("victim") && !$0.contains("held back") }, "\(later)")
        #expect(later.allSatisfy { $0.contains(isRunning ? "/Applications/Lan" : "That was pid 7, which has exited") }, "the app was found by its pid and UUID")
    }

    // 2
    @Test func checksPushOutNoPrompt() {
        func ingest(_ lines: [String], _ at: Double, _ n: Int, _ c: Correlator) { lines.forEach { c.ingest(entry($0, at: at, activity: UInt64(n))) } }
        let c = Correlator()
        ingest(wholePrompt(), 0, 1, c)
        ingest(Array(wholePrompt(id: "614.2").prefix(4).filter { !$0.hasPrefix("AUTHREQ") }), 0.1, 2, c)
        #expect(c.requests.map(\.kind) == [.prompt, .maybe])
        for n in 0..<2100 { ingest([ThirdReview.request("5.\(n)", Self.service, tool: 20)], 1 + Double(n) * 0.001, n + 10, c) }
        #expect(c.requests.prefix(2).map(\.kind) == [.prompt, .maybe] && c.requests[0].asker != nil && c.requests.count <= 2000)
        ingest([ThirdReview.result("614.1", 2, 2)], 4, 1, c)
        #expect(c.requests[0].result?.value == 2, "it still gets its answer")
        // Prompts go last, and then it is said, also if they were answered.
        for isAnswered in [false, true] {
            let c = Correlator(limit: 100)
            for n in 0..<101 { ingest(wholePrompt(id: "614.\(n)") + (isAnswered ? [ThirdReview.result("614.\(n)", 2, 2)] : []), Double(n) * 0.01, n + 1, c) }
            #expect(c.requests.count + c.dropped == 101 && c.dropped > 0)
        }
    }

    static let service = "kTCCServiceSystemPolicyDocumentsFolder"

    enum Kind: CaseIterable { case prompt, allowed, preflight }
    /// All lines of one request in the order of the recorded ones.
    static func lines(_ kind: Kind, tool: Int, answer: Int) -> [String] {
        let app = "org.example.term", blamed = party(app, 10, "/Applications/Term", responsible: true)
        let chain = "responsible=\(blamed), accessing=\(party("tool\(tool)", tool, "/bin/tool\(tool)")), requesting=\(sandboxd),"
        let isUnknown = kind != .allowed
        return [ThirdReview.request("614.1", service, tool: tool, kind == .preflight ? "\tpreflight=true\n" : ""), "AttributionChain: " + chain,
                "AUTHREQ_CTX: msgID=614.1, function=TCCAccessRequest, service=\(service), preflight=\(kind == .preflight ? "yes" : "no"), query=1,",
                "AUTHREQ_ATTRIBUTION: msgID=614.1, attribution={\(chain) },", "AUTHREQ_SUBJECT: msgID=614.1, subject=\(app),",
                "Handling access request to \(service), from Sub:{\(app)}Resp:\(blamed), ReqResult(Auth Right: \(isUnknown ? "Unknown (None)" : "Allowed (User Set)"), promptType: 1,DB Action:None, UpdateVerifierData)"]
            + (kind == .prompt ? ["AUTHREQ_PROMPTING: msgID=614.1, service=\(service), subject=Sub:{\(app)}Resp:\(blamed), "] : [])
            + [ThirdReview.result("614.1", kind == .preflight ? 1 : answer, kind == .preflight ? 0 : kind == .prompt ? 2 : 4), ThirdReview.reply(kind == .preflight ? 1 : answer, kind == .preflight ? 0 : kind == .prompt ? 2 : 4)]
    }

    // 3
    /// The same activity, thread, id, permission and app a moment later, and three of four lines are gone. Only the process differs.
    @Test func theSameEverythingFromAnotherProcess() {
        var dice = Dice(state: 5), wrong: [String: Int] = [:], named = 0
        for _ in 0..<Fuzz.rounds * 5 {
            let kinds = [Kind.allCases.randomElement(using: &dice)!, .prompt], gap = [0.01, 0.3, 2, 4].randomElement(using: &dice)!, answers = [2, 0].shuffled(using: &dice)
            var log: [(Double, String)] = [], at = 0.0
            for (n, kind) in kinds.enumerated() {
                let all = Self.lines(kind, tool: 20 + n, answer: answers[n])
                for (i, l) in all.enumerated() { if kind == .prompt, i == all.count - 2 { at += 1 }; log.append((at, l)); at += 0.001 }
                at += gap
            }
            let c = Correlator()
            for (t, l) in log where Int.random(in: 0..<4, using: &dice) == 0 { c.ingest(entry(l, at: t)) }
            for e in c.requests.map({ Event($0) }) {
                guard let tool = e.askedBy?.pid else { continue }
                named += 1
                let n = Int(tool) - 20
                if e.kind == .prompt, kinds[n] != .prompt { wrong["prompt", default: 0] += 1 } else if let a = e.answer, a.value != (kinds[n] == .preflight ? 1 : answers[n]) { wrong["answer", default: 0] += 1 }
            }
        }
        #expect(wrong["prompt", default: 0] * 20 < named, "the line before the prompt was asked for")
        print("same everything, 75% lost: \(Fuzz.rounds * 5) rounds, \(named) with a name, wrong: \(wrong)")
    }
}
