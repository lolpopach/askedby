import Foundation
import Testing
@testable import AskedbyCore

@Suite struct Secrets {
    @Test(arguments: [
        (["tool", "--token", "abc123"], ["tool", "--token", "***"]),
        (["tool", "--api-key=abc123", "--port=80"], ["tool", "--api-key=***", "--port=80"]),
        (["env", "AWS_SECRET_ACCESS_KEY=abc", "HOME=/x"], ["env", "AWS_SECRET_ACCESS_KEY=***", "HOME=/x"]),
        (["curl", "-H", "Authorization: Bearer abc.def"], ["curl", "-H", "Authorization: ***"]),
        (["curl", "-u", "me:pw", "https://a:b@host/x?token=q&n=1"], ["curl", "-u", "***", "https://***@host/x?token=***&n=1"]),
        (["mysql", "-uroot", "-phunter2"], ["mysql", "-uroot", "-p***"]),
        (["sshpass", "-p", "hunter2", "ssh", "host"], ["sshpass", "-p", "***", "ssh", "host"]),
        (["sh", "-c", "deploy --password hunter2 --to prod"], ["sh", "-c", "deploy --password *** --to prod"]),
        (["x", "ghp_abcdefghijklmnop"], ["x", "***"]),
        (["x", "sk-ant-REDACTED"], ["x", "***"]),
        (["x", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"], ["x", "***"]),
        (["x", "--token", "--verbose"], ["x", "--token", "--verbose"]),
        (["git", "commit", "--author=Bob", "-m", "fix"], ["git", "commit", "--author=Bob", "-m", "fix"]),
        (["node", "/a/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b/index.js"], ["node", "/a/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b/index.js"]),
        (["npm install --token abc", "", ""], ["npm install --token ***", "", ""]),
        ([], []),
    ])
    func masked(input: [String], expected: [String]) { #expect(maskSecrets(input) == expected) }
}

@Suite struct LongArguments {
    @Test func aSecretAtTheCutDoesNotSurvive() {
        let secret = "ghp_" + String(repeating: "a1", count: 40)
        for pad in 900...1005 {
            #expect(!maskSecrets(["sh", "-c", String(repeating: "x", count: pad) + " " + secret])[2].contains("ghp_a"))
        }
    }
}

@Suite struct Output {
    static let evil = "a\u{1B}[2Jb\u{9B}31mc\u{202E}d\u{200B}e\u{07}\r\nf"

    @Test func controlAndInvisibleCharactersBecomeVisible() {
        #expect(printable(Self.evil) == "a\\u{1b}[2Jb\\u{9b}31mc\\u{202e}d\\u{200b}e\\u{7}\\u{d}\\u{a}f")
        #expect(printable("Ünï 漢字 🙂") == "Ünï 漢字 🙂")
    }

    func hostileEvent() -> Event {
        var e = Event(kind: .prompt, time: Date(timeIntervalSince1970: 0), service: Self.evil)
        e.askedBy = .init(name: Self.evil, pid: 2, path: "/tmp/" + Self.evil, identifier: Self.evil, running: true, signature: Self.evil)
        e.blamed = .init(name: Self.evil, pid: 1, path: "/tmp/" + Self.evil, identifier: Self.evil, running: true, signature: Self.evil)
        e.target = Self.evil; e.grantee = Self.evil; e.ancestryNote = Self.evil; e.allow = Self.evil
        e.ancestry = [.init(pid: 1, name: Self.evil, path: nil, command: [Self.evil, Self.evil])]
        e.candidates = e.ancestry
        e.unreadable = [Self.evil]
        return e
    }

    @Test func nothingHostileReachesTheTerminal() {
        let bad = CharacterSet(charactersIn: "\u{1B}\u{9B}\u{202E}\u{200B}\u{07}\r")
        let r = Renderer(color: false, home: "/Users/me")
        for text in [r.text(hostileEvent()), r.updateLine(hostileEvent()), json(hostileEvent(), pretty: true), json(hostileEvent(), pretty: false)] {
            #expect(text.unicodeScalars.allSatisfy { !bad.contains($0) })
        }
        #expect(!json(hostileEvent(), pretty: false).contains("\n"))
    }

    @Test func jsonKeepsTheExactValue() throws {
        let back = try #require(JSONSerialization.jsonObject(with: Data(json(hostileEvent(), pretty: true).utf8)) as? [String: Any])
        #expect(back["target"] as? String == Self.evil)
    }

    @Test func textNamesTheAskerAndWhoGetsThePermission() {
        var e = Event(kind: .prompt, time: Date(timeIntervalSince1970: 0), service: "kTCCServiceSystemPolicyDocumentsFolder")
        e.askedBy = .init(name: "node", pid: 40, path: "/Users/me/bin/node", identifier: nil, running: true, signature: nil)
        e.blamed = .init(name: "Terminal", pid: 10, path: "/System/Terminal", identifier: nil, running: true, signature: nil)
        e.ancestry = [.init(pid: 10, name: "Terminal", path: nil, command: nil), .init(pid: 30, name: "node", path: nil, command: ["npm install", "", ""]),
                      .init(pid: 40, name: "node", path: nil, command: ["node", "post install.js"])]
        e.allow = Service.find(e.service)?.allow
        e.answer = .init(value: 2, reason: 2, time: nil)
        #expect(Renderer(color: false, home: "/Users/me", timeZone: TimeZone(identifier: "UTC")!).text(e) == """
            00:00:00  Documents folder

              asked by        node, pid 40
                              ~/bin/node
              macOS blames    Terminal, pid 10
                              /System/Terminal
              started by      Terminal  10
                              └ node (npm install)  30
                                └ node 'post install.js'  40
              if allowed      Terminal can read, change and delete files in your Documents folder.
                              So can every program that runs as part of Terminal, not only node.
              undo            System Settings > Privacy & Security > Files & Folders
              answer          allowed, by the user

            """)
    }

    @Test func reportSnippetKeepsTheShapeAndDropsTheNames() {
        let line = promptLines(app: "/Users/jane/My App.app/x", child: "/opt/acme-corp/tool")[0]
        let out = redact(line + " new_key=secretvalue host.example.com\u{1B}")
        #expect(out.hasPrefix("AUTHREQ_ATTRIBUTION: msgID=0.1, attribution={responsible={TCCDProcess: identifier=x.x.x, pid=10, "))
        #expect(out.contains("new_key=x"))
        for word in ["jane", "My", "acme", "corp", "tool", "term", "secretvalue", "example", "\u{1B}"] { #expect(!out.contains(word), "\(word)") }
    }
}

@Suite struct ServiceTable {
    @Test func everyEntryIsUsable() {
        #expect(Set(Service.all.map(\.id)).count == Service.all.count)
        for s in Service.all {
            #expect(s.id.hasPrefix("kTCCService") || s.id == "LocalNetwork", "\(s.id)")
            #expect(!s.name.isEmpty && !s.allow.isEmpty && !s.allow.hasSuffix("."), "\(s.id)")
            #expect(s.allow.first?.isLowercase == true, "\(s.id): completes the sentence 'The app can …'")
        }
        #expect(Service.all.map(\.id) == Service.all.map(\.id).sorted { ($0 == "LocalNetwork" ? "~" : $0) < ($1 == "LocalNetwork" ? "~" : $1) }, "keep the list sorted by id")
    }

    @Test func durations() {
        #expect(parseDuration("90s") == 90 && parseDuration("5m") == 300 && parseDuration("1h") == 3600 && parseDuration("2d") == 172_800)
        for bad in ["", "m", "5", "-5m", "0m", "5x", "5 m", "99999999999999999999h"] { #expect(parseDuration(bad) == nil, "\(bad)") }
    }
}
