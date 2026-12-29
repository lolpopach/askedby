import Darwin
import Foundation
import Testing
@testable import AskedbyCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func prompt(_ after: TimeInterval = 0, pid: Int32 = 10, service: String = "kTCCServiceSystemPolicyDocumentsFolder") -> Event {
    var e = Event(kind: .prompt, time: start.addingTimeInterval(after), service: service)
    e.askedBy = Event.Process(name: "node", pid: pid, path: "/opt/node", identifier: "node", running: true, signature: "ad hoc")
    e.ancestry = [Event.Step(pid: pid, name: "node", path: "/opt/node", command: ["node", "a b.js"])]
    return e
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
    func open(_ maxBytes: Int = History.maxBytes) throws -> History { try #require(try History(parent: path, create: true, maxBytes: maxBytes)) }
    func mode(_ p: String) -> UInt16 { var s = stat(); stat(p, &s); return s.st_mode & 0o777 }
    func write(_ text: String, to p: String) { try! Data(text.utf8).write(to: URL(fileURLWithPath: p)) }
    func add(_ text: String) { let f = FileHandle(forWritingAtPath: history)!; f.seekToEndOfFile(); f.write(Data(text.utf8)); f.closeFile() }
}

@Suite struct Merging {
    @Test func oneAnsweredPromptStaysOneEvent() {
        var list = [prompt()], news = prompt(0.4)
        news.ancestry = []
        news.answer = Event.Answer(value: 2, reason: 2, time: start.addingTimeInterval(60))
        #expect(list.merge(news) != nil)
        #expect(list.count == 1 && list[0].answer?.text == "allowed, by the user" && list[0].time == start && list[0].ancestry.count == 1)
        #expect(list.merge(news) == nil, "the same news twice is no news")
    }

    @Test func differentPromptsStayApart() {
        var list = [prompt()]
        list.merge(prompt(0.1, pid: 11))
        list.merge(prompt(0.1, service: "kTCCServiceMicrophone"))
        list.merge(prompt(30))
        #expect(list.count == 4)
        var a = prompt(service: "kTCCServiceAppleEvents"), b = a
        a.target = "Finder"; b.target = "Mail"
        #expect(!a.isSamePrompt(as: b))
    }

    @Test func aProvenPromptReplacesAPossibleOne() {
        var maybe = prompt(); maybe.kind = .maybe
        #expect(maybe.adding(prompt()).kind == .prompt)
        #expect(prompt().adding(maybe).kind == .prompt)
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
        #expect(r.text(prompt()).contains("none logged so far"))
        #expect(r.text(prompt(), now: start, waiting: false).contains("not recorded"))
    }
}

@Suite struct HistoryFile {
    @Test func survivesAReopenAndIsPrivate() throws {
        let f = Folder()
        try f.open().append(prompt(), now: start)
        #expect(f.mode(f.path + "/askedby") == 0o700 && f.mode(f.history) == 0o600)
        let read = try f.open().events(now: start)
        #expect(read.count == 1 && read[0].askedBy == prompt().askedBy && read[0].ancestry == prompt().ancestry)
        #expect(try History(parent: f.path, name: "nothing-here", create: false) == nil)
    }

    @Test func looseRightsAreTightened() throws {
        let f = Folder()
        try f.open().append(prompt(), now: start)
        chmod(f.path + "/askedby", 0o755); chmod(f.history, 0o644)
        _ = try f.open().events()
        #expect(f.mode(f.path + "/askedby") == 0o700 && f.mode(f.history) == 0o600)
    }

    @Test func aCutOffLineLosesOnlyItself() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt(), now: start)
        f.add(#"{"kind":"prompt","time":"20"#)
        try h.append(prompt(60), now: start)
        f.add("\n\u{0}\u{1}garbage\n[]\n{}\n")
        #expect(try h.events(now: start).count == 2)
        try h.tidy(now: start)
        #expect(try String(contentsOfFile: f.history, encoding: .utf8).split(separator: "\n").count == 2)
    }

    @Test func linksAreRefused() throws {
        let f = Folder(), h = try f.open(), victim = f.path + "/victim"
        f.write("keep me", to: victim)
        for (name, use) in [("history.ndjson", { try h.append(prompt()) }), ("recorder.lock", { _ = try h.lock() })] as [(String, () throws -> Void)] {
            symlink(victim, f.path + "/askedby/" + name)
            #expect(throws: HistoryError.self) { try use() }
            unlink(f.path + "/askedby/" + name)
            link(victim, f.path + "/askedby/" + name)
            #expect(throws: HistoryError.self, "a hard link is refused too") { try use() }
            unlink(f.path + "/askedby/" + name)
        }
        // Files that are replaced as a whole: the link goes, its target stays.
        for name in ["recorder.json", "history.tmp"] { symlink(victim, f.path + "/askedby/" + name) }
        try h.save(RecorderState(version: "1", recordingSince: start, error: nil))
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
            try h.append(prompt(Double(i) * 10), now: start)
            #expect(h.bytes <= 20_000)
        }
        let left = try h.events(now: start)
        #expect(left.count > 10 && left.last!.time == start.addingTimeInterval(1990))
        #expect(zip(left, left.dropFirst()).allSatisfy { $1.time.timeIntervalSince($0.time) == 10 }, "only old ones are dropped")
    }

    @Test func oneHugeEventDoesNotPushOutTheOthers() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt(), now: start)
        var big = prompt(60)
        big.ancestry = (0..<64).map { Event.Step(pid: $0, name: "sh", path: "/bin/sh", command: Array(repeating: String(repeating: "x", count: 1000), count: 100)) }
        big.unreadable = Array(repeating: String(repeating: "y", count: 1_000_000), count: 50)
        try h.append(big, now: start)
        #expect(h.bytes < 40_000)
        #expect(try h.events(now: start).count == 2)
    }

    @Test func noSecretFromALogLineReachesTheDisk() throws {
        let f = Folder(), h = try f.open()
        var e = prompt()
        e.unreadable = ["AUTHREQ_ODD: path=/opt/tool --token hunter2 https://me:hunter2@host/ ghp_abcdefghijklmnop"]
        try h.append(e, now: start)
        let text = try String(contentsOfFile: f.history, encoding: .utf8)
        #expect(text.contains("AUTHREQ_ODD") && !text.contains("hunter2") && !text.contains("ghp_"))
    }

    @Test func oldEventsAreHiddenAtOnceAndThenDeleted() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt(), now: start)
        try h.append(prompt(20 * 86400), now: start)
        let later = start.addingTimeInterval(31 * 86400)
        #expect(try h.events(now: later).count == 1)
        try h.tidy(now: later)
        #expect(try h.events(now: start).count == 1)
    }

    @Test func removesOnlyItsOwnFiles() throws {
        let f = Folder(), h = try f.open()
        try h.append(prompt()); _ = try h.lock()
        #expect(h.holdsLock)
        f.write("mine", to: f.path + "/askedby/notes.txt")
        #expect(Set(h.remove(events: false)) == ["recorder.lock"])
        #expect(!h.holdsLock)
        #expect(try h.events(now: start).count == 1)
        #expect(h.remove(events: true) == ["history.ndjson"])
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.path + "/askedby") == ["notes.txt"])
    }
}
