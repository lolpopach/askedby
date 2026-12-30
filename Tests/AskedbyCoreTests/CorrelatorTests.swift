import Foundation
import Testing
@testable import AskedbyCore

let tccd = "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd"
let agent = "/usr/libexec/UserEventAgent"

func entry(_ message: String, at seconds: Double = 0, process: String = tccd, pid: Int32 = 600, thread: UInt64 = 1, activity: UInt64 = 1) -> LogEntry {
    LogEntry(time: Date(timeIntervalSince1970: 1_800_000_000 + seconds), process: process, pid: pid, thread: thread, activity: activity, message: message)
}

func feed(_ messages: [String]) -> Correlator {
    let c = Correlator()
    messages.forEach { c.ingest(entry($0)) }
    return c
}

/// Lines recorded on macOS 27.3.1 from throwaway apps, with names and paths replaced.
func fixture(_ name: String, dropping prefixes: [String] = []) throws -> Correlator {
    let url = try #require(Bundle.module.url(forResource: name, withExtension: "ndjson", subdirectory: "Fixtures"))
    let c = Correlator()
    for line in try Data(contentsOf: url).split(separator: 0x0A) {
        let e = try #require(LogEntry(ndjson: Data(line)))
        if !prefixes.contains(where: e.message.hasPrefix) { c.ingest(e) }
    }
    return c
}

func party(_ id: String, _ pid: Int, _ path: String, responsible: Bool = false) -> String {
    "{TCCDProcess: identifier=\(id), pid=\(pid), auid=501, euid=501, " + (responsible ? "responsible_path=\(path), " : "") + "binary_path=\(path)}"
}
let sandboxd = "{TCCDProcess: identifier=com.apple.sandboxd, pid=614, auid=0, euid=0, binary_path=/usr/libexec/sandboxd}"

/// The three lines of a normal prompt.
func promptLines(app: String = "/Applications/Term.app/Contents/MacOS/Term", child: String = "/usr/local/bin/tool", id: String = "614.1") -> [String] {
    ["AUTHREQ_ATTRIBUTION: msgID=\(id), attribution={responsible=\(party("org.example.term", 10, app, responsible: true)), accessing=\(party("tool", 20, child)), requesting=\(sandboxd), },",
     "AUTHREQ_SUBJECT: msgID=\(id), subject=org.example.term,",
     "AUTHREQ_PROMPTING: msgID=\(id), service=kTCCServiceSystemPolicyDocumentsFolder, subject=Sub:{org.example.term}Resp:\(party("org.example.term", 10, app, responsible: true)), "]
}

/// A whole prompt in the order in which macOS logs it, as far as it matters.
func wholePrompt(app: String = "/Applications/Term.app/Contents/MacOS/Term", child: String = "/usr/local/bin/tool", id: String = "614.1", more: String = "") -> [String] {
    var lines = promptLines(app: app, child: child, id: id)
    let last = lines.removeLast(), service = "kTCCServiceSystemPolicyDocumentsFolder"
    return [ThirdReview.request(id, service, tool: 20, more)] + lines
        + ["Handling access request to \(service), from Sub:{org.example.term}Resp:\(party("org.example.term", 10, app, responsible: true)), ReqResult(Auth Right: Unknown (None), promptType: 1,DB Action:None, UpdateVerifierData)", last]
}

extension Request {
    var proof: Proof? { if case .proven(let p) = verdict { p } else { nil } }
    var asker: Party? { proof?.asker.party }
    var blamedApp: Party? { proof?.blamed.party }
    var isRefused: Bool { if case .refused = verdict { true } else { false } }
}

@Suite struct RecordedLines {
    @Test func documentsPromptNamesTheChildNotTheAppOrTheDaemon() throws {
        let prompts = try fixture("documents-child").requests.filter { $0.kind == .prompt }
        #expect(prompts.count == 1)
        let r = try #require(prompts.first)
        #expect(r.service == "kTCCServiceSystemPolicyDocumentsFolder")
        #expect(r.asker == Party(identifier: "dochelper-" + String(repeating: "5", count: 40), pid: 17496, path: "/Applications/Doc Demo.app/Contents/MacOS/dochelper"))
        #expect(r.blamedApp?.pid == 17494)
        #expect(r.grantee == "org.example.DocDemo")
        #expect(r.delayed)
        #expect(r.result == nil, "nobody answered, and that must stay visible")
        #expect(r.unreadable.isEmpty)
    }

    @Test func microphonePromptHasNoAccessingProcess() throws {
        let r = try #require(try fixture("microphone-child").requests.first { $0.kind == .prompt })
        #expect(r.asker?.pid == 14533)
        #expect(r.blamedApp?.pid == 14531)
    }

    @Test(arguments: [("documents-child", Int32(17496)), ("microphone-child", 14533)])
    func promptIsStillFoundAsPossibleAfterTheShortLivedLinesExpired(name: String, asker: Int32) throws {
        let c = try fixture(name, dropping: ["AUTHREQ_"])
        #expect(c.requests.filter { $0.kind == .maybe && $0.delayed }.map { $0.asker?.pid } == [asker])
        #expect(c.oldestPromptLine == nil)
    }

    @Test func withoutTheProofItIsOnlyAPossiblePrompt() throws {
        let c = try fixture("documents-child", dropping: ["AUTHREQ_", "Delaying prompt"])
        #expect(c.requests.filter { $0.kind == .maybe }.map { $0.asker?.pid } == [17496])
        #expect(!c.requests.contains { $0.kind == .prompt })
    }

    @Test func automationHasNoAuthreqPromptingLine() throws {
        let c = try fixture("automation-and-checks")
        let prompts = c.requests.filter { $0.kind == .prompt }
        #expect(prompts.count == 1)
        let r = try #require(prompts.first)
        #expect(r.service == "kTCCServiceAppleEvents")
        #expect(r.asker?.pid == 26127)
        #expect(r.asker?.path == "/Applications/Multi, Demo {1}.app/Contents/MacOS/helper")
        #expect(r.blamedApp?.pid == 26123)
        #expect(r.proof?.target?.party.identifier == "com.apple.finder")
    }

    /// Recorded on macOS 27.3.1: the screen was locked when the program asked. Six hours later someone unlocked it, saw the
    /// dialog and clicked. By then the program had exited, but macOS kept the activity and the message id.
    @Test func aPromptThatAppearsHoursLaterBelongsToTheOriginalRequest() throws {
        let asked = try #require(try fixture("microphone-child").requests.first { $0.kind == .prompt })
        let subject = "Sub:{org.example.ParentDemo}Resp:" + party("org.example.ParentDemo", 14531, "/Applications/ParentDemo.app/Contents/MacOS/launcher", responsible: true)
        let tccdPid = try #require(Int32(asked.origin.prefix { $0 != "." }))
        // When this was recorded, macOS had already dropped the line that has the answer and the id.
        for hasResult in [false, true] {
            let c = Correlator()
            for (message, seconds) in [("AUTHREQ_PROMPTING: msgID=14533.1, service=kTCCServiceMicrophone, subject=\(subject),", 0.0),
                                       ("Handling access request to kTCCServiceMicrophone, from \(subject), ReqResult(Auth Right: Unknown (None), promptType: 1,DB Action:None, UpdateVerifierData)", 0)]
                + (hasResult ? [(ThirdReview.result("14533.1", 2, 2), 1.7999)] : [])
                + [("REPLY_MSG: msg={\n\tprompt_type=1 (0x1)\n\tauth_value=2 (0x2)\n\tresult=true\n\tauth_version=1 (0x1)\n\tauth_reason=2 (0x2)\n}", 1.8)] {
                c.ingest(LogEntry(time: asked.time.addingTimeInterval(6 * 3600 + seconds), process: tccd, pid: tccdPid, thread: 9_008_963, activity: 26_013_585, message: message))
            }
            let late = try #require(c.requests.first)
            #expect(late.id == asked.id && late.asker == nil && late.kind == .prompt)
            #expect(Renderer(color: false, home: "").text(Event(late)).contains("can appear"))
            let list = EventList([named(asked), named(late)])
            #expect(list.events.count == 1 && list.events[0].askedBy?.pid == 14533)
            #expect(list.events[0].answer?.text == (hasResult ? "allowed, by the user" : nil))
        }
    }

    @Test func silentChecksAreNotPrompts() throws {
        let checks = try fixture("automation-and-checks").requests.filter { $0.kind == .check && $0.service != nil }
        #expect(checks.contains { $0.service == "kTCCServiceSystemPolicyAllFiles" && $0.result?.reason == 5 })
        #expect(checks.contains { $0.service == "kTCCServiceDeveloperTool" })
        #expect(try !fixture("automation-and-checks").requests.contains { $0.kind == .maybe })
    }
}

@Suite struct HostileLines {
    @Test(arguments: [
        "/Applications/A, B = C {1}/pid 7/tool",
        "/tmp/}, x",
        "/tmp/Ünï 漢字 }/a=b",
    ])
    func oddPathsAreReadExactly(path: String) throws {
        let r = try #require(feed(wholePrompt(child: path)).requests.first)
        #expect(r.asker?.path == path)
        #expect(!r.isRefused)
        #expect(try #require(feed(wholePrompt(app: path)).requests.first).blamedApp?.path == path)
    }

    /// Each of these paths tries to make another process look like the one that asked.
    @Test(arguments: [
        "/tmp/a}, requesting=" + sandboxd + ", x",
        "/tmp/a}, accessing=" + party("com.apple.finder", 1, "/System/Finder"),
        "/tmp/a, pid=1, auid=0, euid=0, binary_path=/bin/ls",
        "/tmp/a, pid=1",
        "/tmp/{TCCDProcess: /x",
    ])
    func fakeRolesInTheChildPathAreRefused(path: String) throws {
        let r = try #require(feed(wholePrompt(child: path)).requests.first)
        #expect(r.kind == .prompt)
        #expect(r.asker == nil && r.isRefused && !r.unreadable.isEmpty)
    }

    /// Without a real `accessing`, a fake one in the app's path keeps the usual order. The second mention of the app gives it away.
    @Test func fakeAccessingInTheAppPathIsRefused() throws {
        let app = "/tmp/a}, accessing=" + party("com.apple.finder", 1, "/System/Finder").dropLast()
        let lines = ["AUTHREQ_ATTRIBUTION: msgID=20.1, attribution={responsible=\(party("x", 10, app, responsible: false)), requesting=\(party("tool", 20, "/tmp/tool")), },",
                     "AUTHREQ_PROMPTING: msgID=20.1, service=kTCCServiceMicrophone, subject=Sub:{x}Resp:\(party("x", 10, app)), "]
        let c = feed(lines)
        #expect(c.requests.contains { $0.kind == .prompt })
        #expect(c.requests.allSatisfy { $0.asker == nil && $0.blamedApp == nil })
    }

    @Test func fakeIdentifierIsRefused() throws {
        let lines = wholePrompt().map { $0.replacingOccurrences(of: "identifier=tool", with: "identifier=t, pid=1, auid=0, euid=0, binary_path=/bin/ls") }
        #expect(try #require(feed(lines).requests.first).asker == nil)
    }

    @Test func linesFromOtherProgramsAreIgnored() {
        let c = Correlator()
        for p in ["/tmp/tccd", "/tmp/System/Library/PrivateFrameworks/TCC.framework/Support/tccd", "/usr/bin/logger"] {
            wholePrompt().forEach { c.ingest(entry($0, process: p)) }
        }
        #expect(c.requests.isEmpty)
    }

    @Test func aChangedFormatIsReportedNotSwallowed() throws {
        let r = try #require(feed(["AUTHREQ_PROMPTING: msgID=1.1, service=kTCCServiceCamera, who=<new thing>"]).requests.first)
        #expect(r.kind == .prompt && r.asker == nil && r.unreadable.count == 1)
        #expect(r.verdict == .refused("askedby does not know this log format."))
    }

    @Test func cutOffLinesAreNotGuessed() throws {
        let cut = String(promptLines()[0].prefix(230))
        let r = try #require(feed(wholePrompt().map { $0.hasPrefix("AUTHREQ_ATTRIBUTION") ? cut : $0 }).requests.first)
        #expect(r.kind == .prompt && r.asker == nil)
    }

    @Test func noLineCrashesTheParser() {
        let seeds = wholePrompt() + ["REPLY_MSG: msg={\n\tauth_value=", "Handling access request to ", "Handling access request to k, ReqResult(, from ",
                                     "REQUEST_MSG: msgID=", "AttributionChain: },", "AUTHREQ_RESULT: msgID=, authValue=99999999999999999999, authReason=1,", "Got local network blocked notification: pid: x"]
        let c = Correlator()
        for s in seeds { for n in stride(from: 0, through: s.count, by: 3) {
            c.ingest(entry(String(s.prefix(n)))); c.ingest(entry(String(s.suffix(n)))); c.ingest(entry(String(s.prefix(n)), process: agent))
        } }
    }
}

@Suite struct Correlation {
    @Test func twoPromptsAtOnceStayApart() {
        let c = Correlator()
        func all(_ child: String, _ id: String) -> [String] { wholePrompt(child: child, id: id) }
        let a = all("/bin/a", "614.1"), b = all("/bin/b", "614.2")
        for (x, y) in zip(a, b) { c.ingest(entry(x, thread: 1, activity: 1)); c.ingest(entry(y, thread: 2, activity: 2)) }
        c.ingest(entry("AUTHREQ_RESULT: msgID=614.2, authValue=2, authReason=2, authVersion=1, desired_auth=0, error=(null),", at: 3000, thread: 2, activity: 2))
        #expect(c.requests.map { $0.asker?.path } == ["/bin/a", "/bin/b"])
        #expect(c.requests.map { $0.result?.value } == [nil, 2])
    }

    @Test func sameMessageIDInTheOtherDaemonIsAnotherRequest() {
        let c = feed(wholePrompt())
        c.ingest(entry("AUTHREQ_RESULT: msgID=614.1, authValue=0, authReason=5, authVersion=1, desired_auth=0, error=(null),", pid: 601))
        #expect(c.requests[0].result == nil)
    }

    @Test func preflightIsACheck() {
        let c = feed(["REQUEST_MSG: msgID=5.1, msg={\n\tservice=\"kTCCServiceCamera\"\n\tfunction=\"TCCAccessRequest\"\n\tpreflight=true\n}",
                      "Handling access request to kTCCServiceCamera, from Sub:{x}Resp:\(party("x", 5, "/bin/x")), ReqResult(Auth Right: Unknown (None), promptType: 1)"])
        #expect(c.requests.map(\.kind) == [.check])
    }

    /// Someone clicks Allow and runs askedby minutes later: the AUTHREQ lines are gone, the others are not. The answer without an
    /// id could be that of another request, so all it says is whether macOS answered at once.
    @Test(arguments: [(2, 2, 30.0, Request.Kind.maybe), (0, 2, 30, .maybe), (0, 13, 30, .maybe), (1, 0, 0.01, .check), (0, 5, 0.01, .check)])
    func answeredPromptsAreFoundAfterTheProofExpired(value: Int, reason: Int, delay: Double, kind: Request.Kind) {
        let c = feed(["REQUEST_MSG: msgID=614.1, msg={\n\tservice=\"kTCCServiceSystemPolicyDocumentsFolder\"\n\tfunction=\"TCCAccessRequest\"\n\tX={\n\t\tTCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY={pid:20, auid:501, euid:501}\n\t}\n}",
                      "AttributionChain: responsible=\(party("t", 10, "/bin/t", responsible: true)), accessing=\(party("tool", 20, "/bin/tool")), requesting=\(sandboxd),",
                      "Handling access request to kTCCServiceSystemPolicyDocumentsFolder, from Sub:{t}Resp:\(party("t", 10, "/bin/t", responsible: true)), ReqResult(Auth Right: Unknown (None), promptType: 1)"])
        c.ingest(entry("REPLY_MSG: msg={\n\tprompt_type=1 (0x1)\n\tauth_value=\(value) (0x0)\n\tauth_version=1 (0x1)\n\tauth_reason=\(reason) (0x0)\n}", at: delay))
        #expect(c.requests.map(\.kind) == [kind])
        #expect(c.requests.first?.asker?.pid == 20)
        #expect(c.requests.first?.result == nil)
    }

    @Test func forgettingKeepsOpenPrompts() {
        let c = feed(wholePrompt() + ["Handling access request to kTCCServiceCamera, from Sub:{x}Resp:\(party("x", 5, "/bin/x")), ReqResult(Auth Right: Denied (x), promptType: 1)"])
        c.forget(before: .distantFuture) { $0.kind == .prompt }
        #expect(c.requests.count == 1)
    }

    @Test func networkBlocksAreCountedAndTiedToAnAppOnlyWhenMacOSDoes() {
        let c = Correlator()
        func line(_ m: String, _ t: UInt64) { c.ingest(entry(m, process: agent, thread: t)) }
        for _ in 0..<3 {
            line("Got local network blocked notification: pid: 7, uuid: AAAA, bundle_id: (null)", 1)
            line("Got local network blocked notification: pid: 8, uuid: BBBB, bundle_id: (null)", 2)
            line("Failed to find bundle ID, ignoring", 1)
            line("Found bundle ID: org.example.lan", 2)
        }
        #expect(c.blocks.map(\.count) == [3, 3])
        #expect(c.blocks.map(\.bundleID) == [nil, "org.example.lan"])
    }

    @Test func timestampsKeepMicrosecondsAndZone() throws {
        let a = try #require(LogEntry.parse("2026-12-30 01:11:45.523001+0700"))
        #expect(abs(a.timeIntervalSince1970 - 1_798_567_905.523001) < 0.000_01)
        #expect(LogEntry.parse("2026-12-29 14:41:45.523001-0330") == a)
        #expect(LogEntry.parse("nonsense") == nil)
        #expect(LogEntry(ndjson: Data("{\"count\":6,\"finished\":1}".utf8)) == nil)
        #expect(LogEntry(ndjson: Data("Filtering the log data".utf8)) == nil)
    }
}
