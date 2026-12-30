import Foundation

/// Plain text for people. Every value that came from another program goes through `printable`.
public struct Renderer {
    public var color: Bool
    public var home: String
    public var timeZone: TimeZone
    /// Settings pages are named as in macOS 27. On any other version the text says so.
    public var knowsSettings: Bool

    public init(color: Bool, home: String, timeZone: TimeZone = .current, macOS: Int = 27) {
        self.color = color; self.home = home; self.timeZone = timeZone; knowsSettings = macOS == 27
    }

    func bold(_ s: String) -> String { color ? "\u{1B}[1m\(s)\u{1B}[0m" : s }
    func dim(_ s: String) -> String { color ? "\u{1B}[2m\(s)\u{1B}[0m" : s }

    public func clock(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = timeZone; f.dateFormat = "HH:mm:ss"
        return f.string(from: date)
    }

    /// "Dec 29 14:02:11, 9 h ago". Without the date for today.
    public func ago(_ date: Date, _ now: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = timeZone; f.dateFormat = "MMM d"
        let day = f.string(from: date), s = max(0, Int(now.timeIntervalSince(date)))
        let age = s < 60 ? "\(s) s" : s < 3600 ? "\(s / 60) min" : s < 2 * 86400 ? "\(s / 3600) h" : "\(s / 86400) days"
        return (day == f.string(from: now) ? "" : day + " ") + clock(date) + ", \(age) ago"
    }

    public func short(_ path: String) -> String {
        printable(!home.isEmpty && path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path)
    }

    private func command(_ step: Event.Step) -> String { rawCommand(step) + (lookAlikes(in: step.name).map { " [careful: \($0)]" } ?? "") }

    private func rawCommand(_ step: Event.Step) -> String {
        guard let args = step.command, let title = args.first, args.count > 1 || title != step.name else { return printable(step.name) }
        // npm and others replace their command line with one title and leave the rest empty.
        if args.dropFirst().allSatisfy(\.isEmpty), title.contains(" "), !title.hasPrefix("/") {
            return printable("\(step.name) (\(title))")
        }
        let rest = args.dropFirst().map { !home.isEmpty ? $0.replacingOccurrences(of: home + "/", with: "~/") : $0 }
        return printable(rest.isEmpty ? step.name : step.name + " " + commandLine(rest))
    }

    /// `now` adds how long ago it was. `waiting` is false when nobody was listening for the answer any more.
    public func text(_ e: Event, now: Date? = nil, waiting: Bool = true) -> String {
        var rows: [(String, [String])] = []
        let blamed = e.blamed.map { printable($0.name) } ?? "the app"

        rows.append(("asked by", e.askedBy.map(describe) ?? [printable(e.askedByNote ?? "not in the log" + (e.kind == .prompt ? ". macOS logs it when the process asks. A prompt that was held back can appear hours later." : ""))]))
        if let b = e.blamed { rows.append(("macOS blames", b.pid == e.askedBy?.pid ? ["the same process"] : describe(b))) }
        var chain: [String] = []
        for (depth, step) in e.ancestry.enumerated() {
            chain.append(String(repeating: "  ", count: min(8, max(0, depth - 1))) + (depth > 0 ? "└ " : "") + command(step) + dim("  \(step.pid)"))
        }
        if let note = e.ancestryNote { chain.append(printable(note)) }
        if !chain.isEmpty { rows.append(("started by", chain)) }
        if let candidates = e.candidates, !candidates.isEmpty {
            rows.append(("part of it", candidates.map { printable($0.name) + dim("  \($0.pid)") } + ["These ran when askedby looked. One of them may have sent the traffic, or one that had exited."]))
        }
        if let allow = e.allow {
            var lines = ["\(blamed) can \(printable(allow))."]
            if e.kind != .check {
                lines.append("So can every program that runs as part of \(blamed)" + (e.blamed != nil && e.askedBy != nil && e.blamed?.pid != e.askedBy?.pid ? ", not only \(printable(e.askedBy!.name))." : "."))
            }
            rows.append(("if allowed", lines))
        } else {
            rows.append(("if allowed", ["askedby has no description of \(printable(e.service))."]))
        }
        rows.append(("undo", e.settings.map { ["System Settings > Privacy & Security > \(printable($0))"] + (knowsSettings ? [] : ["This is the name on macOS 27. It may be named differently on your macOS."]) }
            ?? ["askedby does not know the settings page for this permission."]))
        if let a = e.answer { rows.append(("answer", [printable(a.text)])) }
        else if e.kind == .prompt || e.kind == .maybe { rows.append(("answer", [waiting && e.kind == .prompt && e.service != "kTCCServiceAppleEvents" ? "not recorded so far" : "not recorded"])) }
        switch e.kind {
        case .maybe: rows.append(("note", ["macOS had no stored answer, so it may have prompted. The log line that would prove it is missing: macOS may drop those within minutes."]))
        case .localNetwork: rows.append(("note", [(e.count.map { "Blocked \($0) time\($0 == 1 ? "" : "s"). " } ?? "") + "macOS does not log whether it showed a prompt."]))
        case .prompt where e.delayed: rows.append(("note", ["macOS held this prompt back, for example because the screen was locked. It may not have been visible."]))
        default: break
        }
        if !e.unreadable.isEmpty { rows.append(("log line", e.unreadable.prefix(3).map { printable($0) })) }

        let title = [Event.Kind.prompt: "", .maybe: " (possible prompt)", .check: " (silent check)", .localNetwork: " (blocked)"][e.kind]!
        var out = bold("\(now.map { ago(e.time, $0) } ?? clock(e.time))  \(printable(e.serviceName))\(title)") + "\n"
        if let t = e.target { out += "          to control \(printable(t))\(lookAlikes(in: t).map { " [careful: \($0)]" } ?? "")\(e.targetPath.map { ", " + short($0) } ?? "")\n" }
        out += "\n"
        for (label, lines) in rows { out += table(label, lines) }
        return out
    }

    /// A label and its lines, at most 80 columns wide unless a single word is longer.
    public func table(_ label: String, _ lines: [String], column: Int = 18) -> String {
        var out = ""
        for (i, line) in lines.enumerated() {
            let left = "  " + dim((i == 0 ? label : "").padding(toLength: column - 4, withPad: " ", startingAt: 0)) + "  "
            for (n, part) in wrap(line, to: 80 - column).enumerated() {
                out += (n == 0 ? left : String(repeating: " ", count: column)) + part + "\n"
            }
        }
        return out
    }

    private func describe(_ p: Event.Process) -> [String] {
        let file = ((p.path ?? p.name) as NSString).lastPathComponent
        return [bold(printable(p.name)) + ", pid \(p.pid)" + (p.running ? "" : " (already exited)")]
            + (lookAlikes(in: p.name + " " + file).map { ["Careful: this name has \($0)."] } ?? [])
            + (p.path.map { [short($0)] } ?? [])
            + (p.confirmed || p.path == nil ? [] : ["Path from the log only: the process was gone before askedby could check it."])
            + (p.signature.map { [printable($0)] } ?? [])
            + (p.signature != nil && isInterpreter(file) ? ["The signature is that of \(printable(file)). It says nothing about the script that it runs."] : [])
    }

    /// For `watch`, when there is news about a prompt that was already shown.
    public func updateLine(_ e: Event) -> String {
        let when = "\(clock(e.answer?.time ?? e.time))  \(printable(e.serviceName))"
        if e.attribution == .refused { return wrap("\(when): \(bold("disregard the names above.")) \(printable(e.askedByNote ?? ""))", to: 80).joined(separator: "\n") + "\n" }
        if e.kind == .localNetwork { return wrap("\(when): \(bold("disregard the bundle id above.")) So much was logged at once that it may be that of another app.", to: 80).joined(separator: "\n") + "\n" }
        let news = e.answer.map { printable($0.text) } ?? "held back by macOS, for example because the screen is locked"
        return wrap("\(when), asked by \(printable(e.askedBy?.name ?? "unknown"))\(e.askedBy?.path.map { " (\(short($0)))" } ?? ""): \(bold(news))", to: 80).joined(separator: "\n") + "\n"
    }
}

/// Breaks at spaces. Lines after the first get the indentation of the first, plus two.
public func wrap(_ text: String, to width: Int) -> [String] {
    func columns(_ s: String) -> Int { s.replacingOccurrences(of: "\u{1B}\\[[0-9]m", with: "", options: .regularExpression).count }
    if columns(text) <= width { return [text] }
    let indent = String(text.prefix { $0 == " " || $0 == "└" }.map { _ in " " }) + (text.hasPrefix(" ") || text.hasPrefix("└") ? "  " : "")
    var lines: [String] = [], line = String(text.prefix { $0 == " " }), isEmpty = true
    for word in text.drop(while: { $0 == " " }).split(separator: " ", omittingEmptySubsequences: false) {
        if !isEmpty, columns(line) + 1 + columns(String(word)) > width { lines.append(line); line = indent; isEmpty = true }
        line += (isEmpty ? "" : " ") + word
        isEmpty = false
    }
    return lines + [line]
}

/// "30s", "5m", "1h", "2d" in seconds.
public func parseDuration(_ s: String) -> TimeInterval? {
    guard let unit = s.last.flatMap({ ["s": 1.0, "m": 60, "h": 3600, "d": 86400][$0] }),
          let n = Int(s.dropLast()), n > 0, n <= 100_000 else { return nil }
    return Double(n) * unit
}
