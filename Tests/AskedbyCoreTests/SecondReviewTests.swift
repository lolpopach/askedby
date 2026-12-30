import Foundation
import Testing
@testable import AskedbyCore

/// The findings of the second review, one test for each. All of them failed before the fix.
@Suite struct SecondReview {
    static let term = party("org.example.term", 10, "/Applications/Term.app/Contents/MacOS/Term", responsible: true)
    static func chain(_ child: String, _ pid: Int) -> String { "responsible=\(term), accessing=\(party("x", pid, child)), requesting=\(sandboxd)," }
    static func request(_ id: String, pid: Int = 20, extra: String = "") -> String {
        "REQUEST_MSG: msgID=\(id), msg={\n\tservice=\"kTCCServiceCamera\"\n\tTCCD_MSG_SPI_VERSION=2 (0x2)\n\tX={\n\t\tTCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY={pid:\(pid), auid:501, euid:501}\n\t}\n\(extra)}"
    }

    @Test func aCutLineWithOnePathBlamesNobody() {
        let forged = "com.apple.Safari, pid=999, auid=501, euid=501, binary_path=/Applications/Safari.app/Contents/MacOS/Safari}, ReqResult(Auth Right: Unknown " + String(repeating: "A", count: 860)
        let line = "Handling access request to kTCCServiceCamera, from Sub:{com.apple.Safari}Resp:{TCCDProcess: identifier=" + forged
        for cut in [String(line.prefix(1015)) + "<…>", String(line.prefix(1040))] {
            let c = feed([cut, "REPLY_MSG: msg={\n\tauth_value=2 (0x2)\n\tauth_reason=2 (0x2)\n}"])
            #expect(c.requests.count == 1 && c.requests[0].isRefused, "\(cut.suffix(5))")
        }
    }

    @Test func aNeighbouringLineProvesNothing() {
        let c = Correlator()
        c.ingest(entry(promptLines(id: "614.1")[2]))
        c.ingest(entry("AttributionChain: " + Self.chain("/usr/bin/git", 21), at: 1))
        #expect(c.requests[0].kind == .prompt && c.requests[0].asker == nil)
        // The same line does count if the request with this id gives the same pid.
        #expect(feed([Self.request("614.1"), "AttributionChain: " + Self.chain("/usr/bin/git", 20)] + promptLines(id: "614.1").suffix(1)).requests.first?.asker?.path == nil, "two permissions contradict each other")
        #expect(feed([Self.request("614.1"), "AttributionChain: " + Self.chain("/usr/bin/git", 20)]).requests.first?.asker?.path == "/usr/bin/git")
        #expect(feed([Self.request("614.1"), "AttributionChain: " + Self.chain("/usr/bin/git", 21)]).requests.first?.asker == nil)
    }

    @Test func anotherReadingIsComparedAndItsAnswerIsNotTaken() throws {
        let a = named(try #require(feed(promptLines(child: "/bin/a")).requests.first))
        let c = feed(promptLines(child: "/bin/b") + ["AUTHREQ_RESULT: msgID=614.1, authValue=2, authReason=2, authVersion=1, desired_auth=0, error=(null),"])
        let both = a.adding(Event(try #require(c.requests.first)))
        #expect(both.attribution == .refused && both.askedBy == nil && both.answer == nil)
    }

    @Test func aMessageIDThatIsUsedAgainDoesNotAnswerTheFirstPrompt() {
        let c = feed([ThirdReview.request("614.1", "kTCCServiceSystemPolicyDocumentsFolder", tool: 20)] + promptLines())
        func result(_ value: Int, _ activity: UInt64) { c.ingest(entry("AUTHREQ_RESULT: msgID=614.1, authValue=\(value), authReason=2, authVersion=1, desired_auth=0, error=(null),", at: 52, activity: activity)) }
        c.ingest(entry(Self.request("614.1"), at: 50, activity: 2))
        result(0, 2)
        #expect(c.requests.map { $0.result?.value } == [nil, 0])
        result(2, 1)
        #expect(c.requests.map { $0.result?.value } == [2, 0])
    }

    @Test func textInAMessageCannotHideAPrompt() {
        for text in ["/tmp/a\n\tpreflight=true\n\tx=", "/tmp/a\"\n\tpreflight=true\n\tx=\""] {
            let c = feed([Self.request("614.1", extra: "\tX={\n\t\tfine_grained_object_identifier=\"\(text)\"\n\t}\n")])
            #expect(c.requests[0].canPrompt)
        }
    }

    @Test func theSameActivityOfAnotherDaemonIsAnotherOne() {
        let whole = named(feed(promptLines()).requests[0]), c = Correlator()
        c.ingest(entry("Service kTCCServiceSystemPolicyDocumentsFolder does not allow prompting; returning denied.", pid: 601))
        #expect(EventList([whole, Event(c.requests[0])]).events.count == 2)
        // Without an activity nothing says that two lines have anything to do with each other.
        let zero = Correlator()
        for (service, at) in [("kTCCServiceCamera", 0.0), ("kTCCServiceMicrophone", 1)] { zero.ingest(entry("Service \(service) does not allow prompting; returning denied.", at: at, activity: 0)) }
        #expect(EventList(zero.requests.map { Event($0) }).events.map(\.attribution) == [.missing, .missing])
    }

    @Test func aRequestThatIsLoggedTwiceKeepsItsNames() {
        let c = feed([Self.request("614.1"), "AttributionChain: " + Self.chain("/bin/a", 20), Self.request("614.1")])
        #expect(c.requests.count == 1 && c.requests[0].asker?.path == "/bin/a")
    }

    @Test func whatStandsInArgvZeroIsNotStored() {
        #expect(summarize(["hunter2", "install"], program: "/usr/bin/tool") == ["tool", "install"])
        #expect(summarize(["hunter2"], program: nil) == ["…"])
        #expect(summarize(["hunter2 install x"], program: "/usr/bin/node") == ["… install …"])
        #expect(summarize(["npm install x"], program: "/usr/bin/node") == ["npm install …"])
    }

    @Test(arguments: [["x", "q83vEjRWeJCrze8/EjRWeJCrzS3+hunter2/aZ9="], ["x", "{'password': 'hunter2'}"], ["x", #"{\"password\":\"hunter2\"}"#], ["env", "dbPass=hunter2"], ["env", "DBPASS=hunter2"], ["env", "MASTERKEY=hunter2"],
                      ["curl", "-H", "X-Auth: Bearer hunter2"], ["x", "Bearer hunter2"], ["sh", "-c", "mysql -u root -phunter2 db"], ["sh", "-c", "sshpass -p hunter2 ssh h"], ["sh", "-c", "curl -s -u me:hunter2 https://h"], ["7z", "a", "-phunter2", "x.7z"],
                      ["sh", "-c", "7z a -phunter2 x.7z y"], ["x", #"["--password", "hunter2"]"#], ["x", #"["login","--token","hunter2"]"#]])
    func masked(command: [String]) { #expect(!maskSecrets(command).joined(separator: " ").contains("hunter2"), "\(maskSecrets(command))") }

    @Test(arguments: [["ls", "/Users/me/src/Project2/components/Button/index.tsx"], ["git", "commit", "-m", "fix the monkey patch, part 2"], ["cc", "-I/usr/local/include/a+b/c2", "-o", "x"], ["docker", "run", "-it", "ubuntu"]])
    func ordinaryArgumentsStay(command: [String]) { #expect(maskSecrets(command) == command) }

    @Test func settingsAndAnswerArePrintedSafely() throws {
        var o = try #require(try JSONSerialization.jsonObject(with: Data(json(named(feed(promptLines()).requests[0]), pretty: false).utf8)) as? [String: Any])
        o["settings"] = "a\u{1B}[2Jb"; o["answer"] = ["value": 2, "reason": 2, "text": "c\u{1B}[2Jd"]
        let e = try #require(decode(Event.self, try JSONSerialization.data(withJSONObject: o))), r = Renderer(color: false, home: "")
        #expect(!r.text(e).contains("\u{1B}") && !r.updateLine(e).contains("\u{1B}"))
        #expect(r.updateLine(e).contains("/usr/local/bin/tool"), "never a name without its path")
    }

    @Test func theControlledAppIsShownWithItsPath() throws {
        let s = Scene(shape: .automation, app: Party(identifier: "a", pid: 10, path: "/tmp/a"), tool: Party(identifier: "t", pid: 20, path: "/tmp/t"), finder: Party(identifier: "com.apple.finder", pid: 30, path: "/tmp/fake/Finder"))
        let e = named(try #require(feed(s.lines { macOSCut($0) }).requests.first))
        #expect(Renderer(color: false, home: "").text(e).contains("to control Finder, /tmp/fake/Finder"))
    }
}

extension HistoryFile {
    @Test func oneHugeLineFromElsewhereDoesNotWipeTheRest() throws {
        for size in [70_000, 3_000_000] {
            var template = Array((String(cString: realpath(NSTemporaryDirectory(), nil)) + "/askedby.XXXXXX").utf8CString)
            let folder = String(cString: mkdtemp(&template)), h = try #require(try History(parent: folder, create: true))
            defer { try? FileManager.default.removeItem(atPath: folder) }
            _ = try h.lock()
            let e = named(feed(promptLines()).requests[0])
            try h.append(e)
            let f = FileHandle(forWritingAtPath: folder + "/askedby/history.ndjson")!
            f.seekToEndOfFile(); f.write(Data((#"{"id":"1","kind":"newer","x":""# + String(repeating: "x", count: size) + "\"}\n").utf8)); f.closeFile()
            try h.tidy(dropOld: false, now: e.time)
            #expect(try h.events(now: e.time).count == 1, "\(size)")
        }
    }
}
