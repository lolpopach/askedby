import Foundation

/// Plain text for people. Every value that came from another program goes through `printable`.
public struct Renderer {
    public var color: Bool
    public var home: String
    public var timeZone: TimeZone

    public init(color: Bool, home: String, timeZone: TimeZone = .current) {
        self.color = color; self.home = home; self.timeZone = timeZone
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

    private func command(_ step: Event.Step) -> String {
        guard let args = step.command, let title = args.first else { return printable(step.name) }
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

        if let p = e.askedBy {
            rows.append(("asked by", describe(p)))
        } else {
            rows.append(("asked by", [e.askedByNote ?? "not in the log"]))
        }
        if let b = e.blamed {
            if b.pid == e.askedBy?.pid { rows.append(("macOS blames", ["the same process"])) }
            else { rows.append(("macOS blames", describe(b))) }
        }
        var chain: [String] = []
        for (depth, step) in e.ancestry.enumerated() {
            chain.append(String(repeating: "  ", count: max(0, depth - 1)) + (depth > 0 ? "└ " : "") + command(step) + dim("  \(step.pid)"))
        }
        if let note = e.ancestryNote { chain.append(printable(note)) }
        if !chain.isEmpty { rows.append(("started by", chain)) }
        if let candidates = e.candidates, !candidates.isEmpty {
            rows.append(("part of it", candidates.map { command($0) + dim("  \($0.pid)") } + ["These ran when askedby looked. Any of them may have sent the traffic, or one that had exited."]))
        }
        if let allow = e.allow {
            var lines = ["\(blamed) can \(printable(allow))."]
            if e.kind != .check {
                lines.append(e.blamed != nil && e.askedBy != nil && e.blamed?.pid != e.askedBy?.pid
                    ? "So can every program that runs as part of \(blamed), not only \(printable(e.askedBy!.name))."
                    : "So can every program that runs as part of \(blamed).")
            }
            rows.append(("if allowed", lines))
        } else {
            rows.append(("if allowed", ["askedby has no description of \(printable(e.service))."]))
        }
        rows.append(("undo", [e.settings.map { "System Settings > Privacy & Security > \($0)" } ?? "askedby does not know the settings page for this permission."]))
        if let a = e.answer { rows.append(("answer", [a.text])) }
        else if e.kind == .prompt { rows.append(("answer", [waiting ? "none logged so far" : "not recorded"])) }
        switch e.kind {
        case .maybe: rows.append(("note", ["macOS had no stored answer, so it may have prompted. The log line that would", "prove it is missing: macOS may drop those within minutes."]))
        case .localNetwork: rows.append(("note", [(e.count.map { "Blocked \($0) time\($0 == 1 ? "" : "s"). " } ?? "") + "macOS does not log whether it showed a prompt."]))
        case .prompt where e.delayed: rows.append(("note", ["macOS held this prompt back, for example because the screen was locked.", "It may not have been visible."]))
        default: break
        }
        if !e.unreadable.isEmpty { rows.append(("log line", e.unreadable.prefix(3).map { printable($0) })) }

        let title = [Event.Kind.prompt: "", .maybe: " (possible prompt)", .check: " (silent check)", .localNetwork: " (blocked)"][e.kind]!
        var out = bold("\(now.map { ago(e.time, $0) } ?? clock(e.time))  \(printable(e.serviceName))\(title)") + "\n"
        if let t = e.target { out += "          to control \(printable(t))\n" }
        out += "\n"
        for (label, lines) in rows {
            for (i, line) in lines.enumerated() {
                let left = (i == 0 ? label : "").padding(toLength: 14, withPad: " ", startingAt: 0)
                out += "  " + dim(left) + "  " + line + "\n"
            }
        }
        return out
    }

    private func describe(_ p: Event.Process) -> [String] {
        [bold(printable(p.name)) + ", pid \(p.pid)" + (p.running ? "" : " (already exited)")]
            + (p.path.map { [short($0)] } ?? []) + (p.signature.map { [printable($0)] } ?? [])
    }

    /// One line for `watch` when there is news about a prompt that was already shown.
    public func updateLine(_ e: Event) -> String {
        let news = e.answer?.text ?? "held back by macOS, for example because the screen is locked"
        return "\(clock(e.answer?.time ?? e.time))  \(printable(e.serviceName)), asked by \(printable(e.askedBy?.name ?? "unknown")): \(bold(news))\n"
    }
}

/// "30s", "5m", "1h", "2d" in seconds.
public func parseDuration(_ s: String) -> TimeInterval? {
    guard let unit = s.last.flatMap({ ["s": 1.0, "m": 60, "h": 3600, "d": 86400][$0] }),
          let n = Int(s.dropLast()), n > 0, n <= 100_000 else { return nil }
    return Double(n) * unit
}
