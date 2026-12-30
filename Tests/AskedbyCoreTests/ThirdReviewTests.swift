import Foundation
import Testing
@testable import AskedbyCore

/// The findings of the third review: facts of one request that ended up in another one.
@Suite struct ThirdReview {
    static let finder = "{TCCDProcess: identifier=com.apple.finder, pid=30, auid=501, euid=501, binary_path=/System/Finder}"
    static func automation(_ id: String, tool: Int) -> String {
        "REQUEST_MSG: msgID=\(id), msg={\n\tservice=\"kTCCServiceAppleEvents\"\n\tindirect_object_token={pid:30, auid:501, euid:501}\n\ttarget_token={pid:\(tool), auid:501, euid:501}\n}"
    }
    static let own = "AttributionChain: accessing=\(finder), requesting=\(finder),"
    static func chain(_ app: String, _ pid: Int, _ tool: String, _ toolPid: Int, _ requesting: String) -> String {
        "AttributionChain: responsible=\(party(app, pid, "/Applications/\(app)", responsible: true)), accessing=\(party(tool, toolPid, "/Applications/\(tool)")), requesting=\(requesting),"
    }
    static func handling(_ value: Int) -> String { "Handling access request: kTCCServiceAppleEvents:<private>:com.apple.finder, default_allow: 0, authValue: \(value)," }
    static func reply(_ value: Int, _ reason: Int) -> String { "REPLY_MSG: msg={\n\tauth_value=\(value) (0x0)\n\tauth_reason=\(reason) (0x0)\n}" }
    static func result(_ id: String, _ value: Int, _ reason: Int) -> String { "AUTHREQ_RESULT: msgID=\(id), authValue=\(value), authReason=\(reason), authVersion=1, desired_auth=0, error=(null)," }
    static func request(_ id: String, _ service: String, tool: Int, _ more: String = "") -> String {
        "REQUEST_MSG: msgID=\(id), msg={\n\tservice=\"\(service)\"\n\(more)\ttarget_token={pid:\(tool), auid:501, euid:501}\n}"
    }
    static func prompts(_ c: Correlator) -> [Event] { c.requests.map { Event($0) }.filter { $0.kind == .prompt } }

    @Test(arguments: [true, false]) func anAutomationPromptIsNotGivenToTheCheckBefore(secondHandling: Bool) {
        let c = feed([Self.automation("30.1", tool: 20), Self.own, Self.handling(2), Self.chain("GoodApp", 10, "goodhelper", 20, Self.finder)]
            + (secondHandling ? [Self.handling(1)] : []) + ["Prompting for access to indirect object Finder by org.evil.app"])
        #expect(Self.prompts(c).map(\.attribution) == [.missing], "the prompt is there, and nobody knows whose it is")
    }

    @Test func anUntiedPromptIsNotGivenToTheCheckBefore() {
        let subject = "Sub:{GoodApp}Resp:" + party("GoodApp", 10, "/Applications/GoodApp", responsible: true)
        for more in ["\tpreflight=true\n", "\tpreflight=false\n"] {
            let c = feed([Self.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20, more), Self.chain("GoodApp", 10, "good_tool", 20, sandboxd),
                          "Handling access request to kTCCServiceSystemPolicyDocumentsFolder, from \(subject), ReqResult(Auth Right: Unknown (None), promptType: 1)", "Delaying prompt for \(subject)"])
            #expect(!Self.prompts(c).contains { $0.askedBy != nil }, "\(more)")
        }
    }

    @Test func withoutAnActivityAnIDTiesNothing() {
        let c = Correlator()
        c.ingest(entry("AUTHREQ_ATTRIBUTION: msgID=200.1, attribution={requesting=\(party("tool1", 200, "/bin/tool1")), },", activity: 0))
        c.ingest(entry(Self.request("200.1", "kTCCServiceMicrophone", tool: 200), at: 200, activity: 0))
        c.ingest(entry("AUTHREQ_PROMPTING: msgID=200.1, service=kTCCServiceMicrophone, subject=Sub:{tool2}Resp:\(party("tool2", 200, "/bin/tool2")), ", at: 200, activity: 0))
        c.ingest(entry(Self.result("200.1", 2, 2), at: 201, activity: 0))
        #expect(!c.requests.contains { $0.asker != nil || $0.result != nil })
        #expect(Self.prompts(c).map(\.service) == ["kTCCServiceMicrophone"], "the prompt is still reported")
    }

    @Test func aLifetimeOfAnIDEnds() {
        for isOneActivity in [false, true] {
            let c = Correlator(), a = promptLines(child: "/bin/a"), b = promptLines(child: "/bin/b")
            func add(_ lines: [String], _ at: Double) { lines.forEach { c.ingest(entry($0, at: at, activity: isOneActivity ? 1 : UInt64(at / 100) + 1)) } }
            func start(_ at: Double) { add([Self.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20)], at) }
            start(0); add(a, 0.1); add([Self.result("614.1", 0, 2)], 9)
            add(b, 100); add([Self.result("614.1", 2, 2)], 104)
            start(200); add(a, 200.1)
            let shown = c.requests.filter { $0.kind == .prompt }
            #expect(shown.map { $0.asker?.path } == (isOneActivity ? [nil, nil, nil] : ["/bin/a", "/bin/b", "/bin/a"]))
            #expect(shown.map { $0.result?.value } == (isOneActivity ? [nil, nil, nil] : [0, 2, nil]))
            #expect(EventList(shown.map { named($0) }).events.map { $0.answer?.value } == (isOneActivity ? [nil, nil, nil] : [0, 2, nil]))
        }
    }

    /// Hours can lie between a prompt and its answer. If the log has the beginning and nothing else happened there, it counts.
    @Test func aLateAnswerNeedsAPlaceOfItsOwn() {
        let start = Self.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20)
        func answer(_ first: [String], _ between: [String] = []) -> Int? {
            let c = feed(first + between)
            c.ingest(entry(Self.result("614.1", 2, 2), at: 3000))
            return c.requests.first { $0.messageID == "614.1" }?.result?.value
        }
        #expect(answer([start] + promptLines()) == 2)
        #expect(answer(promptLines()) == nil, "the beginning is missing")
        #expect(answer([start] + promptLines(), [Self.request("614.2", "kTCCServiceCamera", tool: 21)]) == nil, "another request in the same place")
    }

    @Test(arguments: [3, 4, 5, 6, 12]) func onlyAPersonAnswersAPrompt(reason: Int) throws {
        let lines = [Self.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20)] + promptLines()
        let c = feed(lines + [Self.result("614.1", 2, reason)])
        c.ingest(entry(Self.result("614.1", 2, 2), at: 100)) // the id is used up
        let e = Event(try #require(c.requests.first))
        #expect(e.kind == .prompt && e.answer == nil)
        #expect(EventList([Event(feed(lines).requests[0]), e]).events.map(\.answer) == [nil])
    }

    @Test func twoAnswersAreNoAnswer() throws {
        func reading(_ value: Int) throws -> Event { named(try #require(feed(promptLines() + [Self.result("614.1", value, 2)]).requests.first)) }
        let denied = try reading(0), allowed = try reading(2)
        for order in [[denied, allowed], [allowed, denied], [denied, allowed, denied], [denied, allowed, allowed]] {
            let e = try #require(EventList(order).events.first)
            #expect(e.answer == nil && e.askedBy == nil && e.attribution == .refused)
        }
        // A reading that is not to be trusted says nothing about the answer either.
        let cut = Event(try #require(feed([String(promptLines()[0].prefix(230)), promptLines()[2], Self.result("614.1", 2, 2)]).requests.first))
        let open = named(try #require(feed(promptLines()).requests.first))
        #expect(cut.attribution == .refused && open.adding(cut).answer == nil && cut.adding(open).answer == nil)
    }

    /// `askedby` does not look at a process again if the history knows the request. That has to be this request, not an old one.
    @Test func anOldEntryWithTheSameIDIsAnotherRequest() throws {
        let start = Self.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20)
        func event(_ at: Double, _ lines: [String]) throws -> Event {
            let c = Correlator()
            lines.forEach { c.ingest(entry($0, at: at)) }
            return named(try #require(c.requests.first))
        }
        let old = try event(0, [start] + promptLines()), list = EventList([old], bootedAt: old.time.addingTimeInterval(4000))
        #expect(try list.known(event(0, promptLines())) == old)
        #expect(try list.known(event(3000, promptLines())) == old, "held back")
        #expect(try list.known(event(3000, [start] + promptLines())) == nil, "it begins again")
        #expect(try list.known(event(5000, promptLines())) == nil, "the Mac was restarted in between")
        #expect(try EventList([old]).known(event(90_000, promptLines())) == nil)
    }

    @Test func onlyALineWithTheIDAnswers() throws {
        let c = feed(promptLines() + [Self.reply(2, 2)])
        #expect(c.requests.first?.result == nil)
        let text = Renderer(color: false, home: "").text(Event(try #require(c.requests.first)))
        #expect(text.contains("not recorded"))
        #expect(feed(promptLines() + [Self.result("614.1", 2, 2), Self.reply(2, 2)]).requests.first?.result?.value == 2)
    }

    @Test func manyActivitiesDoNotMakeAPlaceCleanAgain() {
        let c = Correlator()
        func line(_ m: String, _ activity: UInt64, _ at: Double) { c.ingest(entry(m, at: at, activity: activity)) }
        line(Self.automation("30.1", tool: 21), 1, 0) // another request, all other lines lost
        for n in 0..<10_050 { line(Self.own, UInt64(n + 10), 0.001); if n % 500 == 0 { line(Self.own, 1, 0.001) } }
        for m in [Self.automation("30.2", tool: 20), Self.handling(1), Self.chain("App", 10, "helper", 20, Self.finder), "Prompting for access to indirect object Finder by App", Self.reply(2, 2)] { line(m, 1, 0.002) }
        #expect(!c.requests.contains { $0.asker != nil || $0.result != nil })
    }

    @Test func onlyAutomationHasATarget() throws {
        let fake = "\tx=\"\n\tindirect_object_token={pid:614, auid:0, euid:0}\n\ty=\"\n"
        let c = feed([Self.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20, fake)] + promptLines())
        #expect(c.requests.first?.proof?.target == nil)
        #expect(c.requests.first?.asker?.path == "/usr/local/bin/tool")
    }

    @Test func trafficHoursApartIsNotOneBlock() {
        let c = Correlator()
        for at in [0.0, 60, 9000] { c.ingest(entry("Got local network blocked notification: pid: 7, uuid: AAAA, bundle_id: (null)", at: at, process: agent)) }
        c.ingest(entry("Found bundle ID: org.example.lan", at: 9100, process: agent))
        #expect(c.blocks.map(\.count) == [2, 1] && c.blocks.allSatisfy { $0.bundleID == nil })
    }

    @Test func aCompleteAutomationPromptIsStillNamed() throws {
        let c = feed([Self.automation("30.1", tool: 20), Self.own, Self.own, Self.handling(1), Self.chain("App", 10, "helper", 20, Self.finder), "Prompting for access to indirect object Finder by App", Self.reply(0, 2)])
        let e = named(try #require(c.requests.first))
        #expect(c.requests.count == 1 && e.kind == .prompt && e.askedBy?.pid == 20 && e.target == "Finder")
        #expect(e.answer == nil, "that line has no id")
    }
}
