import Foundation
import Testing
@testable import AskedbyCore

// Two things that the first fuzz test did not do, and where a review then found wrong names: macOS cuts most lines
// without a mark, and lines of two requests can meet in one thread and activity when others are lost.

/// One log call: Apple's words, and the arguments that macOS puts between them.
struct Call {
    enum Part { case words(String), argument(String) }
    var parts: [Part]
    init(_ parts: Part...) { self.parts = parts }

    /// Measured on macOS 27.3.1 with tccd's own format strings: all arguments of a call share 1,022 bytes, less 7 for each.
    /// What does not fit is gone, with `<…>` or without a word. An argument with no room left becomes `<decode: missing data>`.
    func logged(mark: Bool) -> String {
        var room = 1022 - 7 * parts.reduce(0) { if case .argument = $1 { $0 + 1 } else { $0 } }
        return parts.map { part in
            switch part {
            case .words(let w): return w
            case .argument(let a):
                defer { room -= a.utf8.count }
                if room <= 0 { return "<decode: missing data>" }
                return a.utf8.count <= room ? a : String(decoding: a.utf8.prefix(room), as: UTF8.self) + (mark ? "<…>" : "")
            }
        }.joined()
    }
    var whole: String { parts.map { switch $0 { case .words(let w), .argument(let w): w } }.joined() }
}

/// A request that really happened. `scene` says who asked.
struct Happened {
    var scene: Scene, number: Int, service: String, prompts: Bool, answer: (value: Int, reason: Int)?
    var id: String { "\(scene.client.pid).\(number)" }

    var calls: [Call] {
        let chain = scene.chain, subject = scene.subject, indirect = scene.shape == .automation
        let keys = indirect ? "\tindirect_object_token={pid:\(scene.finder.pid), auid:501, euid:501}\n\ttarget_token={pid:\(scene.tool.pid), auid:501, euid:501}\n"
            : scene.shape == .viaDaemon ? "\tX={\n\t\tTCCD_MSG_CREDENTIAL_AUTHENTICATOR_AUDIT_TOKEN_KEY={pid:\(scene.tool.pid), auid:501, euid:501}\n\t}\n" : "\tpreflight=false\n\ttarget_token={NULL}\n"
        var c = [Call(.words("REQUEST_MSG: msgID="), .argument(id), .words(", msg="), .argument("{\n\tservice=\"\(service)\"\n\tfunction=\"TCCAccessRequest\"\n\(keys)\tTCCD_MSG_ID=\"\(id)\"\n}"))]
        if indirect {
            c.append(Call(.words("AttributionChain: "), .argument("accessing=\(Scene.text(scene.finder)), requesting=\(Scene.text(scene.finder)),")))
            c.append(Call(.words("Handling access request: \(service):<private>:com.apple.finder, default_allow: 0, authValue: \(prompts ? 1 : 2),")))
            c.append(Call(.words("AttributionChain: "), .argument(chain)))
            if prompts { c.append(Call(.words("Prompting for access to indirect object "), .argument("Finder"), .words(" by "), .argument(scene.app.identifier))) }
        } else {
            c.append(Call(.words("AttributionChain: "), .argument(chain)))
            c.append(Call(.words("AUTHREQ_CTX: msgID="), .argument(id), .words(", function=<private>, service=\(service), preflight=no, query=1, client_dict=(null), daemon_dict=<private>")))
            c.append(Call(.words("AUTHREQ_ATTRIBUTION: msgID="), .argument(id), .words(", attribution={"), .argument(chain + " "), .words("},")))
            c.append(Call(.words("Handling access request to "), .argument(service), .words(", from "), .argument(subject), .words(", "),
                          .argument("ReqResult(Auth Right: \(prompts ? "Unknown (None)" : "Allowed (User Consent)"), promptType: 1,DB Action:None, UpdateVerifierData)")))
            if prompts {
                c.append(Call(.words("AUTHREQ_PROMPTING: msgID="), .argument(id), .words(", service="), .argument(service), .words(", subject="), .argument(subject), .words(",")))
                c.append(Call(.words("Delaying prompt for "), .argument(subject)))
            }
        }
        if let answer {
            c.append(Call(.words("AUTHREQ_RESULT: msgID="), .argument(id), .words(", authValue=\(answer.value), authReason=\(answer.reason), authVersion=1, desired_auth=0, error=(null),")))
            c.append(Call(.words("REPLY_MSG: msg="), .argument("{\n\tprompt_type=1 (0x1)\n\tauth_value=\(answer.value) (0x0)\n\tresult=true\n\tauth_version=1 (0x1)\n\tauth_reason=\(answer.reason) (0x0)\n}")))
        }
        return c
    }
}

@Suite struct Fuzz {
    static let rounds = ProcessInfo.processInfo.environment["ASKEDBY_FUZZ"].flatMap { Int($0) } ?? 4000
    static let safari = Party(identifier: "com.apple.Safari", pid: 999, path: "/Applications/Safari.app/Contents/MacOS/Safari")

    /// Identifiers and paths that are complete readings of a line by themselves, as long as nobody sees that something follows.
    static let forgeries: [String] = {
        let one = Scene.text(safari).dropFirst("{TCCDProcess: identifier=com.apple.Safari".count), two = Scene.text(safari, two: true).dropFirst("{TCCDProcess: identifier=com.apple.Safari".count)
        let daemon = Scene.text(Party(identifier: "com.apple.sandboxd", pid: 614, path: "/usr/libexec/sandboxd"))
        return ["com.apple.Safari\(one), ReqResult(Auth Right: Unknown (None), promptType: 1)", "com.apple.Safari\(two), ReqResult(Auth Right: Unknown (None), promptType: 1)",
                "com.apple.Safari\(one),", "com.apple.Safari\(two),", "com.apple.Safari\(two), requesting=\(Scene.text(safari)),", "com.apple.Safari\(two), accessing=\(Scene.text(safari)), requesting=\(daemon),",
                "/x}, accessing=\(Scene.text(safari)), requesting=\(daemon),", "com.apple.Safari}Resp:\(Scene.text(safari)),", "com.apple.Safari}Resp:\(Scene.text(safari, two: true)), ReqResult(Auth Right: Unknown (None), promptType: 1)"].map { String($0) }
    }()

    /// nil, or what is wrong with what the correlator would let someone show.
    /// `orphans` are answers whose request lost every line with its id. The answer line has no id, so nobody can tell that it is not the open request's.
    static func wrong(_ c: Correlator, _ all: [Happened], orphans: [(value: Int, reason: Int)] = []) -> String? {
        for r in c.requests {
            let owner = r.messageID.flatMap { id in all.first { $0.id == id } }
            if let owner, let result = r.result, r.kind != .check, owner.answer?.value != result.value || owner.answer?.reason != result.reason, !orphans.contains(where: { $0 == result }) { return "answer \(result) for \(r.id), it was \(owner.answer.map { "\($0)" } ?? "none")" }
            switch r.verdict {
            case .refused: break
            case .missing(let blamed):
                if let blamed, !(owner.map { [$0] } ?? all).contains(where: { $0.scene.app == blamed.party }) { return "blames \(blamed.party) in \(r.id)" }
            case .proven(let p):
                guard let owner else { return "names \(p.asker.party) without a message id" }
                if p.asker.party != owner.scene.asker { return "names \(p.asker.party) for \(r.id), it was \(owner.scene.asker)" }
                if p.blamed.party != owner.scene.app { return "blames \(p.blamed.party) for \(r.id)" }
                if r.service != owner.service { return "permission \(r.service ?? "nothing") for \(r.id), it was \(owner.service)" }
                if r.kind == .prompt, !owner.prompts { return "prompt that did not happen, \(r.id) by \(p.asker.party)" }
            }
        }
        return nil
    }

    /// Every type of line, cut at many places with a mark (at every byte with ASKEDBY_FUZZ=100000), and as long as macOS makes it, without one. Alone and among the others.
    @Test func noCutMakesAName() {
        var lineCount = 0, tried = 0, bad: [String] = [], count = 0
        for shape in Scene.Shape.allCases { for (n, forged) in Self.forgeries.enumerated() { for part in 0..<4 {
            // Long enough for macOS to cut it, wherever the forgery ends.
            for padding in [0, 300, 700, 1000] {
                let text = String(repeating: "p", count: padding % 7) + forged + String(repeating: "q", count: padding)
                var s = Scene(shape: shape, app: Party(identifier: "org.example.app", pid: 10, path: "/tmp/App"), tool: Party(identifier: "tool", pid: 20, path: "/tmp/tool"))
                switch part {
                case 0: s.app = Party(identifier: text, pid: 10, path: "/tmp/App")
                case 1: s.app = Party(identifier: "org.example.app", pid: 10, path: "/tmp/" + text)
                case 2: s.tool = Party(identifier: text, pid: 20, path: "/tmp/tool")
                default: s.tool = Party(identifier: "tool", pid: 20, path: "/tmp/" + text)
                }
                let h = Happened(scene: s, number: 1, service: s.service, prompts: true, answer: (2, 2)), calls = h.calls
                for (i, call) in calls.enumerated() {
                    let whole = Array(call.whole.utf8), step = Self.rounds >= 100_000 ? 1 : Self.rounds > 4000 ? 7 : 61
                    var variants = [call.logged(mark: false), call.logged(mark: true)]
                    for at in stride(from: (n + part + i) % step, to: whole.count, by: step) { variants.append(String(decoding: whole[..<at], as: UTF8.self) + "<…>") }
                    for v in variants {
                        lineCount += 1
                        let others = calls.enumerated().map { $0 == i ? v : $1.logged(mark: false) }
                        for lines in [[v], [others[0], v], [v, others.last!], others] {
                            tried += 1
                            if let what = Self.wrong(feed(lines), [h]) { count += 1; if bad.count < 5 { bad.append("\(shape), part \(part), line \(i): \(what)") } }
                        }
                    }
                }
            }
        } } }
        print("cuts: \(lineCount) lines, each alone and among others: \(tried) cases, \(count) wrong")
        #expect(bad.isEmpty, "\(bad.joined(separator: "\n"))")
    }

    /// Up to three requests in the same thread and activity within a second, and any line can be missing.
    @Test func lostLinesNeverMixTwoRequests() {
        var dice = Dice(state: 7), bad: [String] = [], count: [Substring: Int] = [:], named = 0, total = 0
        let services = ["kTCCServiceCamera", "kTCCServiceMicrophone", "kTCCServiceSystemPolicyDocumentsFolder", "kTCCServiceAddressBook"]
        for round in 0..<Self.rounds * 5 {
            var all: [Happened] = []
            let sameApp = Bool.random(using: &dice), names = services.shuffled(using: &dice)
            for n in 0..<Int.random(in: 2...3, using: &dice) {
                let shape = Scene.Shape.allCases.filter { $0 != .automation || n == 0 }.randomElement(using: &dice)!
                // The pid of an app is not used again for another program within a second, but one app can ask for several things.
                let app = Party(identifier: "app\(sameApp ? 0 : n)", pid: sameApp ? 10 : Int32(10 + n), path: "/Applications/App\(sameApp ? 0 : n)")
                let s = Scene(shape: shape, app: app, tool: Party(identifier: "tool\(n)", pid: Int32(20 + n), path: ["/usr/bin/git", "/bin/ls", "/tmp/tool"][n]))
                let prompts = Bool.random(using: &dice)
                all.append(Happened(scene: s, number: n + 1, service: shape == .automation ? s.service : names[n], prompts: prompts, answer: prompts ? (Bool.random(using: &dice) ? (2, 2) : nil) : (2, 4)))
            }
            let loss = [0, 2, 5, 8].randomElement(using: &dice)!
            var lines = all.map { $0.calls.map { $0.logged(mark: false) }.filter { _ in Int.random(in: 0..<10, using: &dice) >= loss } }
            let orphans = zip(all, lines).filter { !$1.contains { $0.contains("msgID=") } && $1.contains { $0.hasPrefix("REPLY_MSG") } }.compactMap { $0.0.answer }
            let c = Correlator()
            var now = 0.0
            // Usually one after the other, sometimes mixed.
            let mixed = round % 4 == 0
            while let i = mixed ? lines.indices.filter({ !lines[$0].isEmpty }).randomElement(using: &dice) : lines.firstIndex(where: { !$0.isEmpty }) {
                c.ingest(entry(lines[i].removeFirst(), at: now)); now += 0.01
            }
            if let what = Self.wrong(c, all, orphans: orphans) { count[what.drop { !$0.isLetter }.prefix { $0 != " " }, default: 0] += 1; if bad.count < 5 { bad.append("round \(round), \(loss) of 10 lines lost\(mixed ? ", mixed" : ""): \(what)") } }
            if loss == 0, !mixed { total += all.count; named += c.requests.filter { if case .proven = $0.verdict { true } else { false } }.count }
        }
        print("shared thread and activity: \(Self.rounds * 5) rounds, wrong: \(count)")
        print("requests that share a thread and an activity, no line lost: \(named) of \(total) named")
        #expect(bad.isEmpty, "\(bad.joined(separator: "\n"))")
        #expect(named == total, "without a loss every one of them has its name")
    }
}
