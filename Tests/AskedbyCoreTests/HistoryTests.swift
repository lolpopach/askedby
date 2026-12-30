import Darwin
import Foundation
import Testing
@testable import AskedbyCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

/// A prompt that `child` caused, as the correlator finds it.
private func prompt(_ after: TimeInterval = 0, child: String = "/opt/node", id: Int? = nil) -> Event {
    let c = Correlator(), activity = UInt64(id ?? Int(after * 10) + 1)
    wholePrompt(child: child, id: "614.\(activity)").forEach { c.ingest(entry($0, at: after, activity: activity)) }
    return named(c.requests[0])
}

private func edited(_ e: Event, _ change: (inout [String: Any]) -> Void) -> Event {
    var o = try! JSONSerialization.jsonObject(with: Data(json(e, pretty: false).utf8)) as! [String: Any]
    change(&o)
    return decode(Event.self, try! JSONSerialization.data(withJSONObject: o))!
}

/// A fresh folder without links in its path. macOS cleans up its temporary folder by itself.
private final class Folder {
    let path: String
    init() {
        var template = Array((String(cString: realpath(NSTemporaryDirectory(), nil)) + "/askedby.XXXXXX").utf8CString)
        path = String(cString: mkdtemp(&template))
    }
    deinit { try? FileManager.default.removeItem(atPath: path) }
    var history: String { path + "/askedby/history.ndjson" }
    /// With the lock, as the recorder has it.
    func open(_ maxBytes: Int = History.maxBytes, locked: Bool = true) throws -> History {
        let h = try #require(try History(parent: path, create: true, maxBytes: maxBytes))
        if locked { _ = try h.lock() }
        return h
    }
    func mode(_ p: String) -> UInt16 { var s = stat(); stat(p, &s); return s.st_mode & 0o777 }
    func write(_ text: String, to p: String) { try! Data(text.utf8).write(to: URL(fileURLWithPath: p)) }
    func add(_ text: String) { let f = FileHandle(forWritingAtPath: history)!; f.seekToEndOfFile(); f.write(Data(text.utf8)); f.closeFile() }
}

@Suite struct Merging {
    @Test func oneAnsweredPromptStaysOneEvent() {
        var list = EventList([prompt()])
        let news = edited(prompt()) { $0["ancestry"] = [Any](); $0["answer"] = ["value": 2, "reason": 2, "text": "allowed, by the user"] }
        #expect(list.merge(news) != nil)
        #expect(list.events.count == 1 && list.events[0].answer?.text == "allowed, by the user" && list.events[0].time == start && list.events[0].ancestry.count == 1)
        #expect(list.merge(news) == nil, "the same news twice is no news")
    }

    @Test func onlyTheIdJoinsEvents() {
        // The same program, permission and moment, but two messages.
        let list = EventList([prompt(id: 1), prompt(id: 2), prompt(30, id: 3)])
        #expect(list.events.count == 3)
        // After a restart of the Mac the same id is another request.
        #expect(EventList([prompt(id: 1), prompt(3 * 86400, id: 1)]).events.count == 2)
    }

    @Test func aProvenPromptReplacesAPossibleOne() {
        let maybe = edited(prompt()) { $0["kind"] = "maybe" }
        #expect(maybe.adding(prompt()).kind == .prompt && prompt().adding(maybe).kind == .prompt)
    }

    /// The message id is lost with the first lines. What is left must not look like a second prompt, and must not take a name.
    @Test func leftoversOfAKnownRequestAreLeftOut() {
        let whole = prompt(id: 1), c = Correlator()
        c.ingest(entry(Scene(shape: .viaDaemon, app: Party(identifier: "a", pid: 1, path: "/a"), tool: Party(identifier: "b", pid: 2, path: "/b")).lines { $0 }[4], activity: 1))
        let rest = Event(c.requests[0])
        #expect(rest.id.hasSuffix("/-") && rest.attribution == .missing)
        #expect(EventList([whole, rest]).events == [whole])
        #expect(EventList([rest, whole]).events == [whole])
        var refused = rest
        refused.refuse("test", [])
        #expect(EventList([refused, whole]).events.count == 2, "a refusal does not disappear")

        // One activity can hold several requests: another permission, another time, or a prompt next to a check is another request.
        let other = edited(rest) { $0["service"] = "kTCCServiceAppleEvents" }, late = edited(rest) { $0["time"] = "2027-01-15T08:00:09.000Z" }
        let check = edited(whole) { $0["kind"] = "check" }, asked = edited(rest) { $0["kind"] = "prompt"; $0["service"] = whole.service }
        for (a, b) in [(whole, other), (whole, late), (check, asked)] {
            #expect(EventList([a, b]).events.count == 2)
            #expect(EventList([b, a]).events.count == 2)
        }
    }

    /// The clock was set back, and tccd's ids start again: 40 ids, each used twice, never the wrong name.
    @Test func aClockThatJumpsBackNamesNobodyWrongly() {
        let c = Correlator()
        for (jump, child) in [(0.0, "/bin/a"), (-7200.0, "/bin/b")] {
            for i in 0..<40 { wholePrompt(child: child, id: "614.\(i)").forEach { c.ingest(entry($0, at: jump + Double(i) * 0.01, activity: UInt64(i + 1))) } }
        }
        let list = EventList(c.requests.map(named))
        #expect(c.requests.filter { $0.kind == .prompt }.count == 80 && list.events.filter { $0.kind == .prompt }.count == 80)
        #expect(list.events.allSatisfy { $0.askedBy == nil }, "two programs under one id: nobody is named")
    }
}

@Suite struct OldEvents {
    let r = Renderer(color: false, home: "", timeZone: TimeZone(identifier: "UTC")!)

    @Test func sayTheirAge() {
        let ages: [Double: String] = [14: "08:00:00, 14 s ago", 125: "08:00:00, 2 min ago", 10800: "08:00:00, 3 h ago",
                                      72000: "Jan 15 08:00:00, 20 h ago", 259_200: "Jan 15 08:00:00, 3 days ago", -5: "08:00:00, 0 s ago"]
        for (seconds, expected) in ages { #expect(r.ago(start, start.addingTimeInterval(seconds)) == expected) }
    }

    @Test func aMissedAnswerIsNotCalledPending() {
        #expect(r.text(prompt()).contains("not recorded so far"))
        #expect(r.text(prompt(), now: start, waiting: false).contains("not recorded"))
    }
}

@Suite struct HistoryFile {
    @Test func survivesAReopenAndIsPrivate() throws {
        let f = Folder()
        try f.open().append(prompt())
        #expect(f.mode(f.path + "/askedby") == 0o700 && f.mode(f.history) == 0o600)
        let read = try f.open(locked: false).events(now: start)
        #expect(read.count == 1 && read[0].askedBy == prompt().askedBy && read[0].ancestry == prompt().ancestry)
        #expect(try History(parent: f.path, name: "nothing-here", create: false) == nil)
    }

    @Test func looseRightsAreTightened() throws {
        let f = Folder()
        try f.open().append(prompt())
        chmod(f.path + "/askedby", 0o755); chmod(f.history, 0o644)
        _ = try f.open().events()
        #expect(f.mode(f.path + "/askedby") == 0o700 && f.mode(f.history) == 0o600)
    }

    @Test func aCutOffLineLosesOnlyItself() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt())
        f.add(#"{"kind":"prompt","time":"20"#)
        try h.append(prompt(60))
        f.add("\n\u{0}\u{1}garbage\n[]\n{}\n")
        #expect(try h.events(now: start).count == 2)
        try h.tidy(dropOld: true, now: start)
        #expect(try String(contentsOfFile: f.history, encoding: .utf8).split(separator: "\n").count == 2)
    }

    @Test func linksAreRefused() throws {
        let f = Folder(), h = try f.open(), victim = f.path + "/victim"
        f.write("keep me", to: victim)
        let lock = f.path + "/askedby/recorder.lock", aside = f.path + "/lock"
        for (name, use) in [("history.ndjson", { try h.append(prompt()) }), ("recorder.lock", { _ = try f.open(locked: false).lock() })] as [(String, () throws -> Void)] {
            if name == "recorder.lock" { rename(lock, aside) }
            symlink(victim, f.path + "/askedby/" + name)
            #expect(throws: HistoryError.self) { try use() }
            unlink(f.path + "/askedby/" + name)
            link(victim, f.path + "/askedby/" + name)
            #expect(throws: HistoryError.self, "a hard link is refused too") { try use() }
            unlink(f.path + "/askedby/" + name)
            if name == "recorder.lock" { rename(aside, lock) }
        }
        // Files that are replaced as a whole: the link goes, its target stays.
        for name in ["recorder.json", "history.tmp"] { symlink(victim, f.path + "/askedby/" + name) }
        var state = RecorderState(version: "1")
        state.recordingSince = start
        try h.save(state)
        #expect(try String(contentsOfFile: victim, encoding: .utf8) == "keep me")
        #expect(h.state?.recordingSince == start)

        symlink(f.path + "/askedby", f.path + "/other")
        #expect(throws: HistoryError.self) { try History(parent: f.path, name: "other", create: true) }
        #expect(throws: HistoryError.self) { try History(parent: f.path + "/other", create: true) }
    }

    @Test func aPipeDoesNotBlock() throws {
        let f = Folder(), h = try f.open()
        mkfifo(f.history, 0o600)
        #expect(throws: HistoryError.self) { try h.append(prompt()) }
        #expect(throws: HistoryError.self) { _ = try h.events() }
    }

    @Test func neverGrowsPastItsLimitAndKeepsTheNewest() throws {
        let f = Folder(), h = try f.open(20_000)
        for i in 0..<200 {
            try h.append(prompt(Double(i) * 10))
            #expect(h.bytes <= 20_000)
        }
        let left = try h.events(now: start)
        #expect(left.count > 10 && left.last!.time == start.addingTimeInterval(1990))
        #expect(zip(left, left.dropFirst()).allSatisfy { $1.time.timeIntervalSince($0.time) == 10 }, "only old ones are dropped")
    }

    @Test func oneHugeEventDoesNotPushOutTheOthers() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt())
        let big = edited(prompt(60)) {
            $0["ancestry"] = (0..<64).map { ["pid": $0, "name": "sh", "path": "/bin/sh", "command": Array(repeating: String(repeating: "x", count: 1000), count: 100)] as [String: Any] }
            $0["unreadable"] = Array(repeating: String(repeating: "y", count: 1_000_000), count: 50)
        }
        try h.append(big)
        #expect(h.bytes < 40_000)
        #expect(try h.events(now: start).count == 2)
    }

    @Test func noSecretFromALogLineReachesTheDisk() throws {
        let f = Folder(), h = try f.open()
        let line = "AUTHREQ_ODD: path=/opt/tool --token hunter2 https://me:hunter2@host/ ghp_abcdefghijklmnop"
        let e = edited(prompt()) { $0["unreadable"] = [line] }
        try h.append(e)
        let text = try String(contentsOfFile: f.history, encoding: .utf8)
        #expect(text.contains("AUTHREQ_ODD") && !text.contains("hunter2") && !text.contains("ghp_"))
    }

    @Test func oldEventsAreHiddenAtOnceAndThenDeleted() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt())
        try h.append(prompt(20 * 86400))
        let later = start.addingTimeInterval(31 * 86400)
        #expect(try h.events(now: later).count == 1)
        try h.tidy(dropOld: false, now: later)
        #expect(try h.events(now: start).count == 2, "the clock may be wrong")
        try h.tidy(dropOld: true, now: later)
        #expect(try h.events(now: start).count == 1)
    }

    @Test func removesOnlyItsOwnFiles() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt())
        #expect(h.holdsLock)
        f.write("mine", to: f.path + "/askedby/notes.txt")
        #expect(Set(h.remove(events: false)) == ["recorder.lock"])
        #expect(!h.holdsLock)
        #expect(try h.events(now: start).count == 1)
        #expect(h.remove(events: true) == ["history.ndjson"])
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.path + "/askedby") == ["notes.txt"])
    }

    /// An older version must not delete what a newer one wrote.
    @Test func linesOfANewerVersionStay() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt())
        let newer = #"{"id":"9.9/9","kind":"passkey","time":"2027-01-15T08:00:00.000Z","something":[1]}"#
        let extra = json(prompt(60), pretty: false).dropLast() + #","newField":true}"#
        f.add(newer + "\n" + extra + "\nbroken\n")
        try h.tidy(dropOld: true, now: start.addingTimeInterval(400 * 86400))
        #expect(try String(contentsOfFile: f.history, encoding: .utf8) == newer + "\n")
        f.add(extra + "\nbroken\n")
        try h.tidy(dropOld: true, now: start)
        #expect(try String(contentsOfFile: f.history, encoding: .utf8) == newer + "\n" + extra + "\n")
        #expect(try h.events(now: start).count == 1)
    }

    /// Lines that break the rule about names: from someone's editor, or from a version with a bug.
    @Test func aNameWithoutProofIsNotReadBack() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt())
        f.add(json(prompt(60), pretty: false).replacingOccurrences(of: #""attribution":"proven""#, with: #""attribution":"refused""#) + "\n")
        #expect(try h.events(now: start).count == 1)
    }

    @Test func aLostLockIsNoticedBeforeEveryWrite() throws {
        for loss in 0..<4 {
            let f = Folder(), h = try f.open(), folder = f.path + "/askedby"
            try h.append(prompt())
            switch loss {
            case 0: unlink(folder + "/recorder.lock")
            case 1: rename(folder + "/recorder.lock", folder + "/old"); f.write("", to: folder + "/recorder.lock")
            case 2: rename(folder, f.path + "/moved")
            default: rename(folder, f.path + "/moved"); mkdir(folder, 0o700)
            }
            #expect(!h.holdsLock)
            #expect(throws: HistoryError.self) { try h.append(prompt(60)) }
            #expect(throws: HistoryError.self) { try h.save(RecorderState(version: "1")) }
            #expect(throws: HistoryError.self) { try h.tidy(dropOld: true) }
        }
        #expect(throws: HistoryError.self) { try Folder().open(locked: false).append(prompt()) }
    }

    @Test func blockedTrafficDoesNotPushOutPrompts() throws {
        let f = Folder(), h = try f.open(60_000), c = Correlator()
        try h.append(prompt())
        for i in 0..<400 {
            let b = try #require(c.ingestBlock(entry("Got local network blocked notification: pid: \(i + 2), uuid: U, bundle_id: (null)", at: 60, process: agent)))
            try h.append(Event(b, app: nil, candidates: nil))
        }
        try h.tidy(dropOld: false, now: start)
        #expect(h.bytes <= 60_000)
        #expect(try h.events(now: start).filter { $0.kind == .localNetwork }.count <= 200)
    }
}
