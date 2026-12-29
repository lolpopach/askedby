import Foundation
import AskedbyCore

let version = "0.1.0"

let help = """
    askedby \(version): which process caused a macOS permission prompt, and what Allow would mean.

    USAGE
      askedby on                                  record prompts in the background from now on
      askedby [--last <time>] [--all] [--json]    explain the latest prompts
      askedby status [--json]                     is the recorder running, and what does it cost
      askedby off [--delete-history]              stop the recorder and remove what `on` created
      askedby watch [--all] [--json]              explain each prompt as it appears, in this terminal
      askedby permissions [--json]                list the permissions askedby can explain
      askedby report [--last <time>]              print an anonymised log snippet for a bug report

    OPTIONS
      --last <time>    30s, 5m, 1h or 2d. Default: the last 5 minutes, and at least the latest 3 recorded prompts.
                       Without the recorder there is only the system log, which can forget a prompt within seconds.
      --all            also show silent checks, which never put anything on screen and are not recorded
      --json           one JSON object, or one per line with watch (docs/json.md)
      -h, --help       this text
      --version        the version

    EXIT STATUS
      0  something was found, or the command worked
      1  nothing was found, or the recorder is not running (status)
      2  wrong usage
      3  the system log could not be read
      4  a prompt was found, but its log line could not be read
      5  the recorder or its history could not be used

    askedby changes no permission, answers no prompt and sends nothing. Only `on` writes files: a LaunchAgent
    and a history that only you can read.
    """

func warn(_ text: String) { FileHandle.standardError.write(Data("askedby: \(text)\n".utf8)) }
func fail(_ status: Int32, _ text: String) -> Never { warn(text); exit(status) }

var command = "show", span: Double?, all = false, asJSON = false, deleteHistory = false
var arguments = Array(CommandLine.arguments.dropFirst())
if let first = arguments.first, !first.hasPrefix("-") {
    guard ["on", "off", "status", "watch", "permissions", "report", "record"].contains(first) else { fail(2, "unknown command '\(printable(first))'. Try askedby --help.") }
    command = arguments.removeFirst()
}
while !arguments.isEmpty {
    let option = arguments.removeFirst()
    switch option {
    case "-h", "--help": print(help); exit(0)
    case "--version": print("askedby \(version)"); exit(0)
    case "--all" where command == "show" || command == "watch": all = true
    case "--json" where !["on", "off", "report", "record"].contains(command): asJSON = true
    case "--delete-history" where command == "off": deleteHistory = true
    case "--last" where command == "show" || command == "report":
        guard let value = arguments.first, let seconds = parseDuration(value) else { fail(2, "--last needs a time such as 30s, 5m, 1h or 2d.") }
        span = seconds
        arguments.removeFirst()
    default: fail(2, "unknown option '\(printable(option))' for this command. Try askedby --help.")
    }
}

/// Written straight to the file descriptor so that piped output is never held back.
func output(_ text: String) {
    var rest = Array(text.utf8)[...]
    while !rest.isEmpty {
        let n = rest.withUnsafeBytes { write(STDOUT_FILENO, $0.baseAddress, $0.count) }
        if n < 0 { if errno == EINTR { continue }; watcher?.stop(); exit(0) } // the reader went away
        rest = rest.dropFirst(n)
    }
}
signal(SIGPIPE, SIG_IGN)
var watcher: Watcher?

/// Runs `body` when someone wants this process to end.
func onSignal(_ body: @escaping () -> Void) -> [DispatchSourceSignal] {
    [SIGINT, SIGTERM, SIGHUP].map {
        signal($0, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: $0, queue: .global())
        source.setEventHandler(handler: body)
        source.resume()
        return source
    }
}

/// The recorder, its files and launchd.
func using<T>(_ body: () throws -> T) -> T {
    do { return try body() } catch { fail(5, (error as? AgentFailure)?.message ?? (error as? HistoryError)?.message ?? "\(error)") }
}

let environment = ProcessInfo.processInfo.environment
let renderer = Renderer(color: isatty(STDOUT_FILENO) == 1 && (environment["NO_COLOR"] ?? "").isEmpty && environment["TERM"] != "dumb",
                        home: NSHomeDirectory())
let logHelp = LogTool.isAdmin ? "" : "\nmacOS lets only administrators read the system log, and this account is not one. Run askedby from an administrator account."

switch command {
case "on":
    let program = using { try Agent.on() }
    output("""
        Permission prompts are now recorded in the background, also after a restart.

          runs       \(renderer.short(program)) record
                     If you move this file, run `askedby on` again.
          created    \(renderer.short(Agent.plist))
                     \(renderer.short(History.parent + "/askedby")) (only you can read it)
          keeps      explained prompts for \(Int(History.maxAge / 86400)) days, at most \(History.maxBytes / 1_000_000) MB. Likely secrets in commands are masked.
          explain    askedby
          undo       askedby off --delete-history

        macOS may tell you that a background item was added. That is this one.

        """)

case "off":
    let gone = using { try Agent.off(deleteHistory: deleteHistory) }
    output(gone.isEmpty ? "The recorder was not installed.\n" : "Stopped and removed:\n" + gone.map { "  " + renderer.short($0) + "\n" }.joined())
    if !deleteHistory, let left = using({ try History.open() }), left.bytes > 0 {
        output("Kept:\n  \(renderer.short(History.parent + "/askedby/history.ndjson"))\n  `askedby off --delete-history` deletes it.\n")
    }

case "status":
    let status = using { try Status() }
    output(asJSON ? json(status, pretty: true) + "\n" : status.text(renderer, now: Date()))
    exit(status.running ? 0 : 1)

case "record":
    do { try Recorder.run() } catch {
        // Such as an unusable folder or a full disk. launchd starts this again at once, so wait first.
        warn((error as? HistoryError)?.message ?? "\(error)")
        sleep(600)
        exit(75)
    }

case "permissions":
    if asJSON { output(json(Service.all, pretty: true) + "\n") } else {
        let width = Service.all.map(\.name.count).max()!
        for s in Service.all.sorted(by: { $0.name < $1.name }) {
            output(s.name.padding(toLength: width + 2, withPad: " ", startingAt: 0) + "The app can \(s.allow.replacingOccurrences(of: "{target}", with: "another app")).\n")
        }
    }

case "watch":
    if !LogTool.isAdmin { fail(3, "cannot read the system log." + logHelp) }
    let w = Watcher(all: all) { event, isUpdate in
        if asJSON { output(json(event, pretty: false) + "\n") } else { output((isUpdate ? renderer.updateLine(event) : renderer.text(event)) + "\n") }
        if !isUpdate, event.kind == .prompt, !event.unreadable.isEmpty { warn("please send the output of `askedby report` with a bug report. It is anonymised.") }
    }
    watcher = w
    let signals = onSignal { w.stop(); exit(0) }
    var greeted = false
    do {
        try withExtendedLifetime(signals) {
            try w.run(attached: { _ in if !greeted { greeted = true; warn("watching for permission prompts. Press Control-C to stop.") } }, ended: { warn($0) })
        }
    }
    catch { fail(3, "cannot read the system log. \((error as? LogFailure)?.message ?? "\(error)")") }

default:
    let now = Date(), from = now.addingTimeInterval(-(span ?? 300))
    var events: [Event] = [], sources: [String] = [], since: Date?
    if command == "show" {
        do {
            if let history = try History.open() {
                since = history.recorder == nil ? nil : history.state?.recordingSince
                let recorded = try history.events(now: now), recent = recorded.filter { $0.time >= from }.count
                events = recorded.suffix(span == nil ? max(3, recent) : recent)
                if since != nil || !events.isEmpty { sources = ["history"] }
            }
        } catch { warn("the history is not used: \(printable((error as? HistoryError)?.message ?? "\(error)")).") }
    }
    let needsLog = command == "report" || all || since.map { $0 > from } ?? true
    let correlator = Correlator()
    var raw: [String] = [], network: [String] = []
    if needsLog { do {
        sources.append("log")
        try LogTool.show(from: from) { e in
            correlator.ingest(e)
            guard command == "report" else { return }
            if e.isFromTCC { raw.append(redact(e.message)) } else if case let line = redact(e.message), !network.contains(line) { network.append(line) }
        }
    } catch { fail(3, "cannot read the system log. \(printable((error as? LogFailure)?.message ?? "\(error)"))" + logHelp) } }
    if needsLog, !LogTool.isAdmin && correlator.oldestLine == nil { fail(3, "the system log came back empty." + logHelp) }

    if command == "report" {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        output("askedby \(version), macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)\n")
        output("Names, paths and numbers are replaced. Please read it before you share it. Nothing was sent.\n\n")
        // The lines that matter most, then the latest of the rest.
        let odd = correlator.requests.flatMap(\.unreadable).map(redact)
        let lines = (odd.isEmpty ? [] : ["Lines askedby could not read:"] + odd.suffix(20) + [""]) + ["Latest lines:"] + raw.suffix(40) + network.suffix(5)
        lines.forEach { output($0 + "\n") }
        exit(raw.isEmpty && network.isEmpty ? 1 : 0)
    }

    var inspector = Inspector()
    events = events.map { inspector.refreshed($0) }
    for r in correlator.requests where all ? r.service != nil : r.kind != .check { events.merge(inspector.event(r)) }
    for b in correlator.blocks where all || b.bundleID != nil { events.merge(inspector.event(b)) }
    events.sort { $0.time < $1.time }

    if asJSON {
        output(json(Report(version: version, from: from, to: now, sources: sources, recordingSince: since, promptLinesSince: correlator.oldestPromptLine, events: events), pretty: true) + "\n")
    } else {
        // An answer that came while nobody was listening is lost.
        let listening = max(min(since ?? from, from), now.addingTimeInterval(-86400))
        events.forEach { output(renderer.text($0, now: now, waiting: $0.time >= listening) + "\n") }
        if span == nil, let last = events.last, last.time < from { output("There was no prompt in the last 5 minutes. These are the latest that were recorded.\n") }
        if !events.isEmpty { output("Source: " + sources.map { $0 == "log" ? "the system log" : "the history of the background recorder" }.joined(separator: " and ") + ".\n") }

        if events.isEmpty { warn(needsLog ? "no permission prompt in the log." : "no permission prompt was recorded.") }
        if let since, since > from {
            warn("the recorder has been running only since \(renderer.ago(since, now)). Older prompts may be missing.")
        } else if since == nil, let oldest = correlator.oldestPromptLine, oldest.timeIntervalSince(from) > 30 {
            warn("macOS has already dropped its prompt records from before \(renderer.ago(oldest, now)). Older prompts may be missing.")
        } else if since == nil, correlator.oldestPromptLine == nil {
            warn("the log holds no prompt records at all for this time. macOS can drop them within seconds.")
        }
        if since == nil, events.isEmpty || events.contains(where: { $0.kind != .localNetwork && $0.ancestry.isEmpty }) {
            warn("`askedby on` records prompts from now on, so that they can still be explained later.")
        }
    }
    if events.contains(where: { $0.kind == .prompt && $0.askedBy == nil }) {
        fail(4, "a prompt was logged in a form askedby cannot read reliably. Please send the output of `askedby report` with a bug report. It is anonymised.")
    }
    exit(events.isEmpty ? 1 : 0)
}
