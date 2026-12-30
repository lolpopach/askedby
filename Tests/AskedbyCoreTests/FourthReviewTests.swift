import Foundation
import Testing
@testable import AskedbyCore

/// The findings of the fourth review: requests that share an activity, forgotten places, floods, and names that nobody took back.
@Suite struct FourthReview {
    static let documents = "kTCCServiceSystemPolicyDocumentsFolder"
    static func start(_ id: String = "614.1", tool: Int = 20) -> String { ThirdReview.request(id, documents, tool: tool) }

    // 1
    @Test(arguments: ["kTCCServiceCamera", "kTCCServiceSystemPolicyDocumentsFolder"]) func twoServicesInOneMessageAreNone(fake: String) throws {
        let text = "\ttarget_identifier=\"x\n\tservice=\"\(fake)\"\n\"\n"
        for lines in [["REQUEST_MSG: msgID=614.1, msg={\n\(text)\tservice=\"\(Self.documents)\"\n\ttarget_token={pid:20, auid:501, euid:501}\n}"], [ThirdReview.request("614.1", Self.documents, tool: 20, text)]] {
            for more in [[], promptLines()] {
                let e = Event(try #require(feed(lines + more).requests.first))
                #expect(e.service == Event.unknownService && e.askedBy == nil && e.attribution == .refused)
            }
        }
    }

    // 2
    @Test func aForgottenPlaceIsNotNew() {
        for step in [0.001, 0] {
            let c = Correlator()
            func line(_ m: String, _ activity: UInt64, _ at: Double) { c.ingest(entry(m, at: at, activity: activity)) }
            line(ThirdReview.automation("30.1", tool: 21), 1, 0)
            for n in 0..<25_000 { line(Self.start("5.\(n)"), UInt64(n + 10), 1 + Double(n) * step) }
            for m in [ThirdReview.automation("30.2", tool: 20), ThirdReview.own, ThirdReview.handling(1), ThirdReview.chain("App", 10, "helper", 20, ThirdReview.finder), "Prompting for access to indirect object Finder by App", ThirdReview.reply(2, 2)] { line(m, 1, 60) }
            #expect(!c.requests.contains { $0.asker != nil || $0.result != nil })
            // One that was never there is not affected.
            for m in [Self.start()] + promptLines() { line(m, 99_999, 61) }
            #expect(c.requests.last?.asker?.pid == 20)
        }
    }

    /// Every sign that two requests used one activity.
    static let signs: [(String, [LogEntry])] = [
        ("a second request", [entry(start("614.2"), at: 1)]),
        ("the same id begins again", [entry(start(), at: 1)]),
        ("a line with another id", [entry("AUTHREQ_SUBJECT: msgID=614.2, subject=x,", at: 1)]),
        ("another thread", [entry("AUTHREQ_SUBJECT: msgID=614.1, subject=x,", at: 1, thread: 2)]),
        ("another thread, no id", [entry("AttributionChain: x", at: 1, thread: 2)]),
        ("the id comes back after its answer", [entry(ThirdReview.result("614.1", 2, 2), at: 1), entry(ThirdReview.reply(2, 2), at: 1), entry(promptLines()[2], at: 2)]),
        ("the id comes back much later", [entry(promptLines()[0], at: 100)]),
        ("another chain after the prompt", [entry(promptLines(child: "/bin/other")[0], at: 1)]),
        ("another answer", [entry(ThirdReview.result("614.1", 2, 2), at: 1), entry(ThirdReview.reply(0, 2), at: 1)]),
    ]

    @Test(arguments: signs.indices) func anySignOfASecondRequestTakesEverythingBack(n: Int) throws {
        let c = feed([Self.start()] + promptLines()), first = try #require(c.requests.first)
        #expect(first.asker?.pid == 20)
        Self.signs[n].1.forEach { c.ingest($0) }
        let e = Event(first)
        #expect(e.attribution == .refused && e.askedBy == nil && e.blamed == nil && e.answer == nil, "\(Self.signs[n].0)")
        #expect(!c.requests.contains { $0.asker != nil || $0.result != nil }, "\(Self.signs[n].0)")
        #expect(c.requests.contains { $0.kind == .prompt }, "that there was a prompt stays true")
        #expect(c.takeSpoiled().contains { $0 === first }, "whoever showed it has to hear of it")
    }

    /// The tccd of the system passes some microphone requests to the tccd of the user. There the asker is tccd itself, not the
    /// process in the message id (seen on macOS 27.3.1 for coreaudiod: 2 of 306 requests). No name, but the prompt stays.
    @Test func aRequestThatTccdPassedOnHasNoName() throws {
        let tccd = "{TCCDProcess: identifier=com.apple.tccd, pid=5, auid=0, euid=0, binary_path=/System/Library/PrivateFrameworks/TCC.framework/Support/tccd}"
        let chain = "responsible={TCCDProcess: identifier=App, pid=10, auid=501, euid=501, responsible_path=/App, binary_path=/App}, accessing={TCCDProcess: identifier=helper, pid=20, auid=501, euid=501, binary_path=/bin/helper}, requesting=\(tccd),"
        let c = feed([ThirdReview.request("614.1", "kTCCServiceMicrophone", tool: 20), "AttributionChain: " + chain,
                      "AUTHREQ_PROMPTING: msgID=614.1, service=kTCCServiceMicrophone, subject=Sub:{App}Resp:{TCCDProcess: identifier=App, pid=10, auid=501, euid=501, responsible_path=/App, binary_path=/App},"])
        #expect(!c.requests.contains { $0.asker != nil })
        let prompt = Event(try #require(c.requests.first { $0.kind == .prompt }))
        #expect(prompt.service == "kTCCServiceMicrophone" && prompt.askedBy == nil)
    }

    @Test func aLateAnswerThatDoesNotCountDoesNotCountTwiceEither() {
        let c = feed([promptLines()[0]])
        for _ in 0..<2 { c.ingest(entry(ThirdReview.result("614.1", 2, 4), at: 100)) }
        #expect(c.requests.count == 1 && c.requests[0].result == nil)
    }

    // 3
    @Test(arguments: signs.indices) func theRecorderTakesANameBack(n: Int) throws {
        var template = Array((String(cString: realpath(NSTemporaryDirectory(), nil)) + "/askedby.XXXXXX").utf8CString)
        let folder = String(cString: mkdtemp(&template)), h = try #require(try History(parent: folder, create: true))
        defer { try? FileManager.default.removeItem(atPath: folder) }
        _ = try h.lock()
        var known = EventList(), updates = 0
        let f = Follower<Int>(all: false, capture: { _ in nil }, look: { r, _ in named(r) }, lookAtBlock: { Event($0, app: nil, candidates: nil) }) { e, isUpdate in
            if isUpdate { updates += 1 }
            if let news = known.merge(e) { try? h.append(news) }
        }
        for m in [Self.start()] + promptLines() { f.take(entry(m)) }
        let now = entry("").time
        #expect(try h.events(now: now).map { $0.askedBy?.pid } == [20])
        Self.signs[n].1.forEach { f.take($0) }
        #expect(updates > 0)
        for _ in 0..<2 {
            let events = try h.events(now: now)
            #expect(events.first?.attribution == .refused && events.allSatisfy { $0.askedBy == nil && $0.answer == nil }, "\(Self.signs[n].0)")
            try h.tidy(dropOld: false, now: now)
        }
    }

    /// The example from the review: the same id and activity, two threads.
    @Test func aPromptAndAChainFromTwoThreadsAreNotOne() {
        let c = Correlator()
        c.ingest(entry(promptLines()[2], thread: 101))
        c.ingest(entry(promptLines(child: "/bin/other")[0], at: 1, thread: 105))
        #expect(!c.requests.contains { $0.asker != nil })
        #expect(c.requests.filter { $0.kind == .prompt }.count == 1)
    }

    // 4
    @Test func aContradictionClearsThePermission() throws {
        let named = named(try #require(feed([Self.start()] + promptLines()).requests.first))
        let two = Event(try #require(feed([ThirdReview.request("614.1", Self.documents, tool: 20, "\tx=\"\n\tservice=\"kTCCServiceCamera\"\n\"\n")]).requests.first))
        for e in [named.adding(two), two.adding(named), named.adding(two).adding(named)] {
            #expect(e.service == Event.unknownService && e.attribution == .refused && e.allow == nil && e.settings == nil)
        }
    }

    /// The same rule for readings that come from different runs.
    @Test func anActivityWithTwoRequestsInTheHistory() throws {
        let a = named(try #require(feed([Self.start()] + promptLines()).requests.first)), c = Correlator()
        for m in [Self.start("614.2")] + promptLines(child: "/bin/other", id: "614.2") { c.ingest(entry(m, at: 50)) }
        let b = named(try #require(c.requests.first))
        #expect(a.askedBy != nil && b.askedBy != nil)
        #expect(EventList([a, b]).events.map(\.attribution) == [.refused, .refused])
        #expect(EventList([a, b], bootedAt: a.time.addingTimeInterval(10)).events.map(\.attribution) == [.proven, .proven], "the Mac was restarted in between")
    }

    // 5
    @Test func aBundleIDIsOnlyTakenFromTheNextLineOfTheSameThread() {
        func ids(_ lines: [(String, Double, Int32, UInt64)]) -> [String?] {
            let c = Correlator()
            for (m, at, pid, thread) in lines { c.ingest(entry(m, at: at, process: agent, pid: pid, thread: thread, activity: 0)) }
            return c.blocks.map(\.bundleID)
        }
        let got = "Got local network blocked notification: pid: 7, uuid: AAAA, bundle_id: (null)", found = "Found bundle ID: org.example.lan"
        #expect(ids([(got, 0, 548, 1), (found, 0.0001, 548, 1)]) == ["org.example.lan"], "these lines have no activity on macOS 27.3.1")
        #expect(ids([(got, 0, 548, 1), (found, 0.0001, 549, 1)]) == [nil])
        #expect(ids([(got, 0, 548, 1), (found, 0.0001, 548, 2)]) == [nil])
        #expect(ids([(got, 0, 548, 1), (found, 1, 548, 1)]) == [nil])
    }

    @Test func inAFloodNothingIsCertain() {
        func run(_ perSecond: Int) -> Correlator {
            let c = Correlator()
            for (n, m) in ([Self.start()] + promptLines()).enumerated() { c.ingest(entry(m, at: Double(n) * 0.0001)) } // before
            for n in 0..<20_000 { c.ingest(entry("AttributionChain: x", at: 10 + Double(n) / Double(perSecond), activity: UInt64(n + 100))) }
            let now = 10 + 20_000 / Double(perSecond)
            for m in [Self.start("614.9", tool: 20)] + promptLines(id: "614.9") + [ThirdReview.result("614.9", 2, 2)] { c.ingest(entry(m, at: now, activity: 2)) }
            c.ingest(entry("Got local network blocked notification: pid: 7, uuid: AAAA, bundle_id: (null)", at: now, process: agent, activity: 0))
            c.ingest(entry("Found bundle ID: org.example.lan", at: now, process: agent, activity: 0))
            return c
        }
        let quiet = run(3000), flood = run(8000)
        #expect(quiet.requests.filter { $0.kind == .prompt }.map { $0.asker?.pid } == [20, 20] && quiet.blocks[0].bundleID != nil)
        #expect(flood.requests.map { $0.asker?.pid } == [20, nil], "what was certain before stays")
        #expect(flood.requests.map { Event($0).kind } == [.prompt, .maybe] && flood.requests.allSatisfy { $0.result == nil })
        #expect(flood.blocks[0].bundleID == nil)
    }

    /// A line in the flood that puts an older prompt in doubt does not take over that this one was certain.
    @Test func aNewPromptInTheFloodIsNotAsCertainAsTheOldOne() {
        let c = feed([Self.start()] + promptLines())
        for n in 0..<8000 { c.ingest(entry("AttributionChain: x", at: 10 + Double(n) / 8000, activity: UInt64(n + 100))) }
        c.ingest(entry("AUTHREQ_PROMPTING: msgID=614.2, service=kTCCServiceCamera, subject=x,", at: 11))
        #expect(c.requests.map { Event($0).kind } == [.prompt, .maybe] && c.requests.allSatisfy { $0.asker == nil })
    }

    /// The person clicks after the flood. The request began in it, so its lines can be those of two.
    @Test func anAnswerAfterTheFloodDoesNotCountEither() {
        let c = Correlator()
        for n in 0..<8000 { c.ingest(entry("AttributionChain: x", at: Double(n) / 8000, activity: UInt64(n + 100))) }
        for m in [Self.start()] + promptLines() { c.ingest(entry(m, at: 1)) }
        for m in [ThirdReview.result("614.1", 2, 2), ThirdReview.reply(2, 2)] { c.ingest(entry(m, at: 21)) }
        #expect(c.requests.map { Event($0).kind } == [.maybe] && c.requests.allSatisfy { Event($0).answer == nil && $0.asker == nil })
    }
}
