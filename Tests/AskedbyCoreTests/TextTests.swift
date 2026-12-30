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
        (["x", "--token", "--verbose"], ["x", "--token", "***"]),
        (["git", "commit", "--author=Bob", "-m", "fix"], ["git", "commit", "--author=Bob", "-m", "fix"]),
        (["node", "/a/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b/index.js"], ["node", "/a/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b/index.js"]),
        (["npm install --token abc", "", ""], ["npm install --token ***", "", ""]),
        ([], []),
    ])
    func masked(input: [String], expected: [String]) { #expect(maskSecrets(input) == expected) }
}

/// From the first security review. `hunter2` and everything that starts with `S3` is secret.
@Suite struct ReviewedSecrets {
    static let commands: [[String]] = [
        ["curl", "-d", #"{"password": "hunter2", "n": 1}"#, "https://host"], ["curl", "-d", #"{"apiKey":"hunter2"}"#],
        ["aws", "configure", "set", "x", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYS3hunter21"], ["x", "ASIAS3S3S3S3S3S3S3S3"],
        ["x", "-----BEGIN RSA PRIVATE KEY-----\nS3abc\nhunter2\n-----END RSA PRIVATE KEY-----"],
        ["docker", "login", "-u", "me", "-p", "hunter2"], ["redis-cli", "-a", "hunter2", "ping"], ["curl", "--user=a:hunter2"], ["curl", "-ua:hunter2"], ["curl", "-u", "a:hunter2"],
        ["env", "DB_PASS=hunter2", "node"], ["tool", "--token", "-hunter2"], ["curl", "-H", #"Authorization: Digest username="me", realm="x", response="hunter2""#],
        ["git", "clone", "https://me:p@hunter2@host/x"], ["curl", "https://hooks.slack.com/services/S3AAAA/S3BBBB/S3hunter2"],
        ["x", "SG.S3aaaaaaaa.hunter2"], ["x", "whsec_S3hunter2"], ["x", "ya29.S3hunter2"], ["x", "sk-", "S3hunter2"], ["x", "ghp_", "S3hunter2"],
        ["mysql", "-uroot", "-phunter2"], ["sh", "-c", "PGPASSWORD=hunter2 psql"], ["sh", "-c", "deploy --token 'S3 hunter2' run.sh"],
    ]

    @Test func maskedOnTheScreen() {
        for c in Self.commands {
            let out = maskSecrets(c).joined(separator: " ")
            #expect(!out.contains("hunter2") && !out.contains("S3"), "\(c) became \(out)")
        }
    }

    @Test func neverStored() {
        for c in Self.commands {
            for path in ["/bin/" + c[0], nil] {
                let out = summarize(c, program: path).joined(separator: " ")
                #expect(!out.contains("hunter2") && !out.contains("S3"), "\(c) became \(out)")
            }
        }
    }

    static let stored: [[String]: String] = [
        ["npm", "install", "hunter2"]: "npm install …",
        ["npm install hunter2", "", ""]: "npm install …",
        ["node", "/a/My App/postinstall.js", "hunter2"]: "node /a/My App/postinstall.js …",
        ["node", "/opt/homebrew/bin/npm", "run", "build", "--x"]: "node /opt/homebrew/bin/npm run build …",
        ["sh", "-c", "deploy hunter2 run.sh"]: "sh …",
        ["sh", "-c", "run.sh"]: "sh …",
        ["bash", "-lc", "/x/bin/deploy", "hunter2"]: "bash …",
        ["python3", "-m", "http.server"]: "python3 …",
        ["python3", "-u", "/x/run.py", "hunter2"]: "python3 … /x/run.py …",
        ["git", "push", "origin", "main"]: "git push …",
        ["/usr/bin/tool"]: "tool",
        ["osascript", "-e", "tell app hunter2.scpt"]: "osascript …",
        ["perl", "-ne", "x.pl"]: "perl …",
        ["node", "hunter2 x.js"]: "node …",
        ["zsh", "-l"]: "zsh …",
        ["TOKEN=hunter2 x"]: "…",
        []: "",
    ]

    /// No list of shapes knows these. The stored form does not need one.
    @Test func theStoredFormKeepsProgramScriptAndSubcommandOnly() {
        for (input, expected) in Self.stored {
            let path: String? = input.first.map { $0.contains(" ") ? "/x/npm" : "/x/" + $0 }
            let out = summarize(input, program: path).joined(separator: " ")
            #expect(out == expected, "\(input)")
        }
    }
}

@Suite struct LookAlikes {
    @Test func mixedScriptsAreNamed() {
        for bad in ["S\u{430}fari", "\u{0430}\u{0440}\u{0440}\u{04CF}\u{0435}", "T\u{435}rminal", "\u{FF34}erminal", "\u{1D5E7}erminal", "Fin\u{3B1}der"] { #expect(lookAlikes(in: bad) != nil, "\(bad)") }
        for fine in ["Safari", "Café Über", "Яндекс Браузер", "漢字 App", "한글 앱", "Ελληνικά", "node-22", "Kakao톡", "🙂 app"] { #expect(lookAlikes(in: fine) == nil, "\(fine)") }
    }

    @Test func fillersBecomeVisible() {
        for filler in ["\u{3164}", "\u{115F}", "\u{FFA0}", "\u{2800}", "\u{200B}", "\u{A0}", "\u{2003}", "\u{E0041}", "\u{FE0F}x"] { #expect(printable("a" + filler + "b").contains("\\u{"), "\(filler.unicodeScalars)") }
    }
}

@Suite struct Width {
    @Test func linesFitInEightyColumns() {
        let r = Renderer(color: true, home: "/Users/me")
        let long = r.table("asked by", [String(repeating: "word ", count: 60) + "end"])
        #expect(long.split(separator: "\n").allSatisfy { $0.replacingOccurrences(of: "\u{1B}[2m", with: "").replacingOccurrences(of: "\u{1B}[0m", with: "").count <= 80 })
        let word = String(repeating: "x", count: 30)
        #expect(wrap("    └ node " + word + " tail", to: 42) == ["    └ node " + word, "        tail"])
        #expect(commandLine(["…", "a b"]) == "… 'a b'")
        #expect(wrap("short", to: 40) == ["short"] && wrap("", to: 40) == [""])
    }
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

    /// Built from JSON, because no other way can put such names into an event.
    func event(_ fields: [String: Any]) throws -> Event {
        var o: [String: Any] = ["id": "1.1/1", "kind": "prompt", "time": "1970-01-01T00:00:00.000Z", "attribution": "proven", "delayed": false]
        o["ancestry"] = [Any](); o["unreadable"] = [Any]()
        o.merge(fields) { $1 }
        return try #require(decode(Event.self, JSONSerialization.data(withJSONObject: o)))
    }

    func hostileEvent() throws -> Event {
        let evil = Self.evil, step: [String: Any] = ["pid": 1, "name": evil, "command": [evil, evil]]
        func process(_ pid: Int) -> [String: Any] { ["name": evil, "pid": pid, "path": "/tmp/" + evil, "identifier": evil, "running": true, "confirmed": false, "signature": evil] }
        var fields: [String: Any] = ["askedBy": process(2), "blamed": process(1), "ancestry": [step], "candidates": [step], "unreadable": [evil]]
        for key in ["service", "serviceName", "target", "grantee", "ancestryNote", "allow"] { fields[key] = evil }
        return try event(fields)
    }

    @Test func nothingHostileReachesTheTerminal() throws {
        let bad = CharacterSet(charactersIn: "\u{1B}\u{9B}\u{202E}\u{200B}\u{07}\r")
        let r = Renderer(color: false, home: "/Users/me")
        for text in try [r.text(hostileEvent()), r.updateLine(hostileEvent()), json(hostileEvent(), pretty: true), json(hostileEvent(), pretty: false)] {
            #expect(text.unicodeScalars.allSatisfy { !bad.contains($0) })
        }
        #expect(try !json(hostileEvent(), pretty: false).contains("\n"))
    }

    @Test func jsonKeepsTheExactValue() throws {
        let back = try #require(JSONSerialization.jsonObject(with: Data(try json(hostileEvent(), pretty: true).utf8)) as? [String: Any])
        #expect(back["target"] as? String == Self.evil)
    }

    static let sample: [String: Any] = [
        "service": "kTCCServiceSystemPolicyDocumentsFolder", "serviceName": "Documents folder", "settings": "Files & Folders",
        "askedBy": ["name": "node", "pid": 40, "path": "/Users/me/bin/node", "running": true, "confirmed": true, "signature": "not signed"],
        "blamed": ["name": "Terminal", "pid": 10, "path": "/System/Terminal", "running": true, "confirmed": true],
        "ancestry": [["pid": 10, "name": "Terminal"], ["pid": 30, "name": "node", "command": ["npm install", "", ""]], ["pid": 40, "name": "node", "command": ["node", "post install.js"]]],
        "allow": Service.find("kTCCServiceSystemPolicyDocumentsFolder")!.allow, "answer": ["value": 2, "reason": 2, "text": "allowed, by the user"],
    ]

    @Test func textNamesTheAskerAndWhoGetsThePermission() throws {
        let utc = TimeZone(identifier: "UTC")!, e = try event(Self.sample)
        #expect(Renderer(color: false, home: "/Users/me", timeZone: utc).text(e) == """
            00:00:00  Documents folder

              asked by        node, pid 40
                              ~/bin/node
                              not signed
                              The signature is that of node. It says nothing about the
                              script that it runs.
              macOS blames    Terminal, pid 10
                              /System/Terminal
              started by      Terminal  10
                              └ node (npm install)  30
                                └ node 'post install.js'  40
              if allowed      Terminal can read, change and delete files in your Documents
                              folder.
                              So can every program that runs as part of Terminal, not only
                              node.
              undo            System Settings > Privacy & Security > Files & Folders
              answer          allowed, by the user

            """)
        #expect(Renderer(color: false, home: "", timeZone: utc, macOS: 15).text(e).contains("It may be named"))
    }

    @Test func doubtsAreSaid() throws {
        var fields = Self.sample
        fields["askedBy"] = ["name": "S\u{430}fari", "pid": 40, "path": "/tmp/x", "running": false, "confirmed": false]
        let text = Renderer(color: false, home: "").text(try event(fields))
        for words in ["(already exited)", "Latin and Cyrillic letters", "Path from the log only"] { #expect(text.contains(words), "\(words)") }
    }

    /// Controlling these apps means much more than "control".
    @Test func automationSaysWhatTheTargetCanDo() throws {
        for (path, id, words) in [("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "com.apple.Terminal", "run any command"), ("/x/Finder", "com.apple.finder", "delete files"), ("/x/Mail", "com.apple.mail", "control Mail")] {
            var s = Scene(shape: .automation, app: Party(identifier: "a", pid: 10, path: "/a"), tool: Party(identifier: "b", pid: 20, path: "/b"))
            s.finder = Party(identifier: id, pid: 1384, path: path)
            let e = named(try #require(feed(s.lines { macOSCut($0) }).requests.first))
            #expect(e.allow?.contains(words) == true, "\(e.allow ?? "")")
        }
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
