import Foundation
import Testing
@testable import AskedbyCore

// tccd and its log, with everything that can bring lines of two requests together: the same permission several times, several
// Automation requests, no activity, pids and message ids that come back, prompts that are held back for an hour, and lines
// that are lost, one by one or in a row, repeated or swapped. Then the way of a request through askedby: read, written to JSON and read again,
// a second reading of the log, and both put together.

/// One request, and when each of its lines was written.
private struct Played {
    var it: Happened, thread: UInt64, activity: UInt64, lines: [(time: Double, text: String)]
    var start: Double { lines.first!.time }
    var end: Double { lines.last!.time }
}

@Suite struct Simulator {
    /// How requests share threads and activities. macOS 27.3.1 gave each of 3,213 requests its own. All else is worse than that.
    enum Places: CaseIterable { case own, sharedOneAfterTheOther, sharedAtOnce, twoThreads, none }

    private static func play(_ places: Places, _ dice: inout Dice) -> [Played] {
        let services = ["kTCCServiceCamera", "kTCCServiceMicrophone", "kTCCServiceSystemPolicyDocumentsFolder"]
        // Half of the time as much as possible is the same: the app, the permission, the kind of request and the id.
        let isTwin = Bool.random(using: &dice), kind = [Scene.Shape.viaDaemon, .direct].randomElement(using: &dice)!
        let isSameService = isTwin || Bool.random(using: &dice), isSameApp = isTwin || Bool.random(using: &dice), comesBack = isTwin || Int.random(in: 0..<3, using: &dice) == 0
        let automation = isTwin ? [0, 10].randomElement(using: &dice)! : [0, 1, 3, 10].randomElement(using: &dice)!
        var all: [Played] = [], now = 0.0, numbers: [Int32: Int] = [:]
        for n in 0..<Int.random(in: 2...5, using: &dice) {
            let isAutomation = Int.random(in: 0..<10, using: &dice) < automation
            let shape = isAutomation ? .automation : isTwin ? kind : [Scene.Shape.viaDaemon, .direct, .alone].randomElement(using: &dice)!
            // With `comesBack`, a pid is another program's a while later, and tccd's clients count from 1 again.
            let app = isSameApp ? 0 : n
            var it = Happened(scene: Scene(shape: shape, app: Party(identifier: "app\(app)", pid: comesBack ? 10 : Int32(10 + app), path: "/Applications/App\(app)"),
                                           tool: Party(identifier: "tool\(n)", pid: comesBack ? 20 : Int32(20 + n), path: "/usr/local/bin/tool\(n)")),
                              number: 0, service: isAutomation ? "kTCCServiceAppleEvents" : services[isSameService ? 0 : Int.random(in: 0..<3, using: &dice)], prompts: Bool.random(using: &dice), answer: nil)
            it.number = comesBack ? 1 : numbers[it.scene.client.pid, default: 0] + 1
            numbers[it.scene.client.pid] = it.number
            it.isForged = Int.random(in: 0..<10, using: &dice) == 0
            it.isPreflight = !isAutomation && !it.prompts && Int.random(in: 0..<3, using: &dice) == 0
            it.answer = it.prompts ? [(2, 2), (0, 2), nil].randomElement(using: &dice)! : [(2, 2), (2, 4), (0, 5)].randomElement(using: &dice)!
            var texts = it.calls.map { $0.logged(mark: false) }, lines: [(time: Double, text: String)] = [], at = now
            // The answer line of a request is its last one or two.
            let answers = it.answer == nil ? 0 : isAutomation ? 1 : 2, tail = texts.suffix(answers)
            texts.removeLast(answers)
            for t in texts { lines.append((at, t)); at += 0.0005 }
            if it.prompts, !isAutomation, Int.random(in: 0..<4, using: &dice) == 0 {
                // Held back, for example by a locked screen. An hour later it appears.
                at += 3600
                for t in texts.filter({ $0.hasPrefix("AUTHREQ_PROMPTING") || $0.hasPrefix("Handling") }).reversed() { lines.append((at, t)); at += 0.0005 }
            }
            if it.prompts { at += [0.3, 4, 60].randomElement(using: &dice)! }
            for t in tail { lines.append((at, t)); at += 0.0005 }
            let place = places == .own ? UInt64(n + 1) : 1
            all.append(Played(it: it, thread: places == .twoThreads ? UInt64(n % 2 + 1) : place, activity: places == .none ? 0 : place, lines: lines))
            now = (places == .sharedAtOnce || places == .twoThreads && Bool.random(using: &dice) ? now : at) + (comesBack ? [100, 5000] : [0.0002, 0.0012, 0.3, 4, 100]).randomElement(using: &dice)!
            if places == .own, Bool.random(using: &dice) { now = max(now - 1, all.last!.start + (comesBack ? 100 : 0.0007)) }
        }
        return all
    }

    /// What one reading of the log finds. `loss` of 10 lines are gone (1: a hole instead), and `isLate`: the short-lived ones too.
    private static func read(_ all: [Played], loss: Int, isLate: Bool, isUntidy: Bool, isLive: Bool, _ dice: inout Dice, _ kept: inout Int) -> [Event] {
        var log = all.flatMap { p in p.lines.map { entry($0.text, at: $0.time, thread: p.thread, activity: p.activity) } }.sorted { $0.time < $1.time }
        if loss == 1, log.count > 4 {
            // A hole: everything from one line to another. It can leave just the answer of a request.
            let ends = [Int.random(in: 1..<log.count, using: &dice), Int.random(in: 1..<log.count, using: &dice)].sorted()
            log.removeSubrange(ends[0]..<ends[1])
        } else { log.removeAll { _ in Int.random(in: 0..<10, using: &dice) < loss } }
        if isLate { log.removeAll { $0.isShortLived } }
        if isUntidy, log.count > 2 { for _ in 0..<2 {
            let i = Int.random(in: 0..<log.count - 1, using: &dice), a = log[i], b = log[i + 1]
            // Lines of the same moment can change places.
            if Bool.random(using: &dice) { log.insert(a, at: i + 1) } else if b.time.timeIntervalSince(a.time) < 0.005 {
                log[i] = LogEntry(time: a.time, process: b.process, pid: b.pid, thread: b.thread, activity: b.activity, message: b.message)
                log[i + 1] = LogEntry(time: b.time, process: a.process, pid: a.pid, thread: a.thread, activity: a.activity, message: a.message)
            }
        } }
        return find(log, isLive: isLive, &kept)
    }

    /// What is shown of these lines in the end: read from the log, or as they come in, the way the recorder does it.
    private static func find(_ log: [LogEntry], isLive: Bool, _ kept: inout Int, _ c: Correlator = Correlator()) -> [Event] {
        guard isLive else { log.forEach { c.ingest($0) }; return c.requests.map { named($0) } }
        var list = EventList()
        let f = Follower<Int>(all: false, correlator: c, capture: { _ in nil }, look: { r, _ in named(r) }, lookAtBlock: { Event($0, app: nil, candidates: nil) }) { e, _ in list.merge(e) }
        log.forEach { f.take($0) }
        // Who follows the log must not keep a name that the whole log takes back.
        let whole = Correlator()
        log.forEach { whole.ingest($0) }
        let certain = Set(whole.requests.filter { $0.asker != nil }.map(\.id))
        kept += list.events.filter { $0.askedBy != nil && !certain.contains($0.id) }.count
        return list.events
    }

    private static func throughTheHistory(_ events: [Event]) throws -> [Event] {
        var template = Array((String(cString: realpath(NSTemporaryDirectory(), nil)) + "/askedby.XXXXXX").utf8CString)
        let folder = String(cString: mkdtemp(&template)), now = Date(timeIntervalSince1970: 1_800_030_000)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let h = try #require(try History(parent: folder, create: true))
        _ = try h.lock()
        for (n, e) in events.enumerated() { try h.append(e); if n == events.count / 2 { try h.tidy(dropOld: true, now: now) } }
        let before = try h.events(now: now)
        try h.tidy(dropOld: true, now: now)
        return before + (try h.events(now: now))
    }

    /// nil, or what is wrong: there has to be one real request for which everything that is shown is true, all at once.
    private static func wrong(_ e: Event, _ all: [Played]) -> Substring? {
        func fits(_ p: Played, name: Bool = true, app: Bool = true, service: Bool = true, prompt: Bool = true, answer: Bool = true, time: Bool = true) -> Bool {
            let s = p.it.scene
            return (!name || e.askedBy == nil || (e.askedBy!.pid == s.asker.pid && e.askedBy!.path == s.asker.path))
                && (!app || ((e.blamed == nil || (e.blamed!.pid == s.app.pid && e.blamed!.path == s.app.path)) && (e.targetPath == nil || e.targetPath == s.target?.path) && (e.grantee == nil || e.grantee == s.app.identifier)))
                && (!service || e.service == "unknown permission" || e.service == p.it.service)
                && (!prompt || e.kind != .prompt || p.it.prompts)
                && (!answer || e.answer == nil || (e.answer!.value == p.it.answer?.value && e.answer!.reason == p.it.answer?.reason))
                && (!time || { let t = e.time.timeIntervalSince1970 - 1_800_000_000; return t > p.start - 0.01 && t < p.end + 0.01 }())
        }
        if all.contains(where: { fits($0) }) { return nil }
        let isAutomation = e.service == "kTCCServiceAppleEvents" ? " (Automation)" : ""
        // What would have to be left out to make it true.
        if let p = all.first(where: { fits($0, answer: false) }) {
            // The answer line holds an id, a value and a reason, nothing else.
            func usedAgain(_ q: Played) -> Bool { q.start != p.start && q.it.id == p.it.id && q.thread == p.thread && q.activity == p.activity && q.it.answer?.value == e.answer?.value && q.it.answer?.reason == 2 }
            return isAutomation.isEmpty && p.activity != 0 && all.contains(where: usedAgain) ? "answer (same id, thread and activity again)" : "answer\(isAutomation)"
        }
        if all.contains(where: { fits($0, prompt: false, answer: false) }) { return "prompt\(isAutomation)" }
        if all.contains(where: { fits($0, service: false, prompt: false, answer: false) }) { return "permission\(isAutomation)" }
        if all.contains(where: { fits($0, name: false, app: false) }) { return "name\(isAutomation)" }
        return "name and more\(isAutomation)"
    }

    @Test(arguments: Places.allCases) func everythingShownIsTrueOfOneRequest(places: Places) throws {
        var dice = Dice(state: 11 + UInt64(Places.allCases.firstIndex(of: places)!)), count: [Substring: Int] = [:], bad: [String] = [], kept = 0, shown = 0, named = 0, prompts = 0, complete = 0
        for round in 0..<Fuzz.rounds {
            let all = Self.play(places, &dice), loss = [0, 1, 3, 5, 8].randomElement(using: &dice)!, isUntidy = loss > 0 && Bool.random(using: &dice), isLive = Bool.random(using: &dice)
            var seen = Self.read(all, loss: loss, isLate: false, isUntidy: isUntidy, isLive: isLive, &dice, &kept)
            if loss == 0, places == .own {
                // Nothing lost: every prompt is there, with its name and its answer.
                for p in all where p.it.prompts && !p.it.isForged {
                    prompts += 1
                    if seen.contains(where: { $0.kind == .prompt && $0.askedBy?.path == p.it.scene.asker.path && (p.it.scene.shape == .automation || $0.answer?.value == p.it.answer?.value) }) { complete += 1 }
                }
            }
            // A second look at the same log finds more or less of it.
            var list = EventList(seen.compactMap { decode(Event.self, Data(json($0, pretty: false).utf8)) })
            let again = Self.read(all, loss: [0, 1, 3, 8].randomElement(using: &dice)!, isLate: Bool.random(using: &dice), isUntidy: false, isLive: isLive, &dice, &kept)
            again.forEach { list.merge($0) }
            seen += again + list.events
            // The same through the history file, with a clean-up in between.
            if round % 200 == 0 { seen += try Self.throughTheHistory(list.events + again) }
            for e in seen {
                shown += 1; if e.askedBy != nil { named += 1 }
                guard let what = Self.wrong(e, all) else { continue }
                count[what + (isLive ? ", live" : ""), default: 0] += 1
                // What no reader of the log can tell apart, because every line that would is lost: two Automation prompts at the same
                // instant, and a second request with the same id of which only the answer is left. It takes two requests in one
                // thread and activity, which was never seen. Counted, printed, limited below, and in the README.
                if places == .sharedAtOnce && what == "prompt (Automation)" || ![.own, .none].contains(places) && what == "answer (same id, thread and activity again)" { continue }
                if bad.count < 6 { bad.append("round \(round), \(loss) of 10 lost\(isUntidy ? ", untidy" : ""), wrong \(what): \(e.id) \(e.kind) \(e.service) by \(e.askedBy?.path ?? "-") \(e.answer?.text ?? "-") at \(e.time.timeIntervalSince1970 - 1_800_000_000)\n"
                    + all.map { "      \($0.it.id) \($0.it.scene.shape) \($0.it.service) \($0.it.scene.asker.path) prompts \($0.it.prompts) \($0.it.answer.map { "\($0)" } ?? "-") \($0.start)...\($0.end)" }.joined(separator: "\n")) }
            }
        }
        print("simulator, \(places): \(Fuzz.rounds) rounds, \(shown) events, \(named) with a name, wrong: \(count.isEmpty ? "0" : count.sorted { $0.key < $1.key }.map { "\($0.value) \($0.key)" }.joined(separator: ", "))")
        #expect(kept == 0, "names that a later line has put in doubt")
        #expect(bad.isEmpty, "\(bad.joined(separator: "\n"))")
        #expect(count.values.reduce(0, +) <= 4 + Fuzz.rounds / 1000, "more than what cannot be told apart")
        if places == .own { #expect(prompts > 0 && complete == prompts, "\(complete) of \(prompts) prompts are complete if no line is lost") }
    }

    /// Someone makes tccd log so much that `log stream` loses lines, and uses one activity for several requests meanwhile. The
    /// limits are smaller here, so that a round is quick: 200 lines in a second are a flood, and 100 activities are remembered.
    @Test(arguments: [5, 50, 75]) func aFloodGainsNothing(loss: Int) {
        var dice = Dice(state: 77 + UInt64(loss)), count: [Substring: Int] = [:], bad: [String] = [], kept = 0, shown = 0, named = 0, wrongApps = 0, apps = 0
        for round in 0..<Fuzz.rounds / 8 {
            let all = Self.play(Places.allCases.randomElement(using: &dice)!, &dice)
            var log = all.flatMap { p in p.lines.map { entry($0.text, at: $0.time, thread: p.thread, activity: p.activity) } }
            // Anywhere in what happens, and so dense that 300 lines a second arrive although the rest is lost.
            let length = Double.random(in: 1..<3, using: &dice), begin = log.randomElement(using: &dice)!.time.timeIntervalSince1970 - 1_800_000_000 - Double.random(in: 0..<length, using: &dice), step = 0.0033 * Double(100 - loss) / 100
            for n in 0..<Int(length / step) {
                let at = begin + Double(n) * step
                if n % 8 == 0 {
                    // Blocked traffic of several apps, on one thread, as macOS logs it.
                    log.append(entry("Got local network blocked notification: pid: \(n + 2), uuid: U\(n), bundle_id: (null)", at: at, process: agent, activity: 0))
                    log.append(entry(n % 16 == 0 ? "Found bundle ID: app\(n)" : "Failed to find bundle ID, ignoring", at: at + 0.0001, process: agent, activity: 0))
                } else { log.append(entry("AttributionChain: x", at: at, thread: 9, activity: UInt64(n + 1000))) }
            }
            log.sort { $0.time < $1.time }
            log.removeAll { let at = $0.time.timeIntervalSince1970 - 1_800_000_000; return at >= begin && at < begin + length && Int.random(in: 0..<100, using: &dice) < loss }
            let c = Correlator(floodLimit: 200, activityLimit: 100)
            for e in Self.find(log, isLive: Bool.random(using: &dice), &kept, c) where e.kind != .localNetwork {
                shown += 1; if e.askedBy != nil { named += 1 }
                let at = e.time.timeIntervalSince1970 - 1_800_000_000, isIn = at > begin + 0.9 && at < begin + length
                guard let what = Self.wrong(e, all) ?? (isIn && (e.kind == .prompt || e.askedBy != nil || e.answer != nil) ? "certain in a flood" : nil) else { continue }
                count[what, default: 0] += 1
                if bad.count < 6 { bad.append("round \(round), \(loss) of 100 lost from \(begin) for \(length), wrong \(what): \(e.id) \(e.kind) \(e.service) by \(e.askedBy?.path ?? "-") \(e.answer?.text ?? "-") at \(e.time.timeIntervalSince1970 - 1_800_000_000)\n"
                    + all.map { "      \($0.it.id) \($0.it.scene.shape) \($0.it.service) \($0.it.scene.asker.path) prompts \($0.it.prompts) \($0.it.answer.map { "\($0)" } ?? "-") thread \($0.thread) \($0.start)...\($0.end)" }.joined(separator: "\n")) }
            }
            for b in c.blocks { if let id = b.bundleID { apps += 1; if b.uuid != "U" + id.dropFirst(3) { wrongApps += 1 } } }
        }
        print("flood, \(loss)% lost: \(Fuzz.rounds / 8) rounds, \(shown) events, \(named) with a name, wrong: \(count.isEmpty ? "0" : count.sorted { $0.key < $1.key }.map { "\($0.value) \($0.key)" }.joined(separator: ", ")); \(apps) bundle ids, \(wrongApps) wrong")
        #expect(bad.isEmpty && wrongApps == 0, "\(bad.joined(separator: "\n"))")
    }
}
