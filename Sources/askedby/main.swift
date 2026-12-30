import Foundation
import AskedbyCore

let version = "0.1.0"

let help = """
    askedby \(version): which process caused a macOS permission prompt, and what
    Allow would mean.

    USAGE
      askedby on                 record prompts in the background from now on
      askedby [--last <time>] [--all]
                                 explain the latest prompts
      askedby status             is the recorder running, and what does it cost
      askedby off [--delete-history]
                                 stop the recorder and remove what `on` created
      askedby watch [--all]      explain each prompt as it appears
      askedby permissions        list the permissions askedby can explain
      askedby report [--last <time>]
                                 print an anonymised log snippet for a bug report

    OPTIONS
      --last <time>    30s, 5m, 1h or 2d. Default: the last 5 minutes, and at
                       least the latest 3 recorded prompts. Without the recorder
                       there is only the system log, which can forget a prompt
                       within seconds.
      --all            also show silent checks, which never put anything on
                       screen and are not recorded
      --json           for the latest prompts, status, permissions, and one
                       object per line for watch (docs/json.md)
      --full-arguments keep whole command lines, with likely secrets masked, in
                       the history (`on`), in JSON and in piped output. The
                       default is program, script and subcommand only.
      -h, --help       this text
      --version        the version

    EXIT STATUS
      0  something was found, or the command worked
      1  nothing was found, or the recorder is not running (status)
      2  wrong usage
      3  the system log could not be read
      4  a prompt was found, but nobody can be named for certain
      5  the recorder or its history could not be used

    askedby changes no permission, answers no prompt and sends nothing. Only `on`
    writes files: a LaunchAgent and a history that only you can read.
    """

func warn(_ text: String) { FileHandle.standardError.write(Data((wrap("askedby: \(text)", to: 80).joined(separator: "\n         ") + "\n").utf8)) }
func fail(_ status: Int32, _ text: String) -> Never { warn(text); exit(status) }

var command = "show", span: Double?, all = false, asJSON = false, deleteHistory = false, fullArguments = false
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
    case "--full-arguments" where ["show", "watch", "on", "record"].contains(command): fullArguments = true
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
let isTerminal = isatty(STDOUT_FILENO) == 1
let renderer = Renderer(color: isTerminal && (environment["NO_COLOR"] ?? "").isEmpty && environment["TERM"] != "dumb",
                        home: NSHomeDirectory(), macOS: ProcessInfo.processInfo.operatingSystemVersion.majorVersion)
/// Whole command lines go only to a person's screen, unless asked for.
let showsArguments = fullArguments || (isTerminal && !asJSON)
let logHelp = LogTool.isAdmin ? "" : "\nmacOS lets only administrators read the system log, and this account is not one. Run askedby from an administrator account."

switch command {
case "on":
    let (program, started) = using { try Agent.on(fullArguments: fullArguments, progress: warn) }
    output((started == .listening ? "Permission prompts are now recorded in the background, also after a restart.\n\n"
        : "The recorder is installed but has not reached the log yet. `askedby status` shows\nwhen it has.\n\n")
        + renderer.table("runs", ["\(renderer.short(program)) record"])
        + (Agent.isTemporary(program) ? renderer.table("", ["Careful: this is a temporary place. Once the file is gone, nothing is recorded. Move it, then run `askedby on` again."])
            : renderer.table("", ["If you move this file, run `askedby on` again."]))
        + renderer.table("created", [renderer.short(Agent.plist), renderer.short(History.parent + "/askedby") + " (only you can read it)"])
        + renderer.table("keeps", ["explained prompts for \(Int(History.maxAge / 86400)) days, at most \(History.maxBytes / 1_000_000) MB",
                                   fullArguments ? "Whole command lines are kept. Likely secrets are masked, but no mask is complete." : "Of command lines only program, script and subcommand are kept."])
        + renderer.table("explain", ["askedby"])
        + renderer.table("undo", ["askedby off --delete-history"])
        + "\nmacOS may tell you that a background item was added. That is this one.\n")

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
    do { try Recorder.run(fullArguments: fullArguments) } catch {
        // Such as an unusable folder or a full disk. launchd starts this again at once, so wait first.
        warn((error as? HistoryError)?.message ?? "\(error)")
        sleep(600)
        exit(75)
    }

case "permissions":
    if asJSON { output(json(Service.all, pretty: true) + "\n") } else {
        for s in Service.all.sorted(by: { $0.name < $1.name }) {
            output(renderer.table(s.name, ["The app can \(s.allow.replacingOccurrences(of: "{target}", with: "another app"))."]
                + (s.targets ?? [:]).sorted { $0.key < $1.key }.map { "For \($0.key): \($0.value)." }, column: 34))
        }
    }

case "watch":
    if !LogTool.isAdmin { fail(3, "cannot read the system log." + logHelp) }
    let w = Watcher(all: all, fullArguments: showsArguments) { event, isUpdate in
        if asJSON { output(json(event, pretty: false) + "\n") } else { output((isUpdate ? renderer.updateLine(event) : renderer.text(event)) + "\n") }
        if event.attribution == .refused, event.kind == .prompt { warn("please send the output of `askedby report` with a bug report. It is anonymised.") }
    }
    watcher = w
    let signals = onSignal { w.stop(); exit(0) }
    var greeted = false
    do {
        try withExtendedLifetime(signals) {
            try w.run(attached: { how in
                if !greeted { greeted = true; warn("watching for permission prompts. Press Control-C to stop.") }
                if case .withGap(let why) = how { warn("prompts may be missing: \(printable(why)).") }
            }, ended: { warn($0) })
        }
    }
    catch { fail(3, "cannot read the system log. \((error as? LogFailure)?.message ?? "\(error)")") }
    exit(0)

default:
    let now = Date(), from = now.addingTimeInterval(-(span ?? 300))
    var list = EventList(), sources: [String] = [], recorder: RecorderState?
    if command == "show" {
        do {
            if let history = try History.open() {
                recorder = history.recorder == nil ? nil : history.state
                let recorded = try history.events(now: now), recent = recorded.filter { $0.time >= from }.count
                list = EventList(recorded.suffix(span == nil ? max(3, recent) : recent).map(Inspector.refreshed))
                if recorder != nil || !list.events.isEmpty { sources = ["history"] }
            }
        } catch { warn("the history is not used: \(printable((error as? HistoryError)?.message ?? "\(error)")).") }
    }
    let since = recorder?.recordingSince
    // Only a recorder that has just proven that it hears the log makes reading the log unnecessary.
    let isCovered = since.map { $0 <= from } ?? false && recorder?.checkedAt.map { abs(now.timeIntervalSince($0)) < 90 } ?? false
    let needsLog = command == "report" || all || !isCovered
    let correlator = Correlator(wantsChecks: all)
    var raw: [String] = [], network: [String] = []
    if needsLog { do {
        sources.append("log")
        try LogTool.show(from: from) { e in
            correlator.ingest(e)
            guard command == "report" else { return }
            if e.isFromTCC { raw.append(redact(e.message)); if raw.count > 2000 { raw.removeFirst(1000) } }
            else if e.isFromNetworkAgent, network.count < 2000, case let line = redact(e.message), !network.suffix(20).contains(line) { network.append(line) }
        }
    } catch { fail(3, "cannot read the system log. \(printable((error as? LogFailure)?.message ?? "\(error)"))" + logHelp) } }
    if needsLog, !LogTool.isAdmin && correlator.oldestLine == nil { fail(3, "the system log came back empty." + logHelp) }

    if command == "report" {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        output("askedby \(version), macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)\n")
        output("Names, paths and numbers are replaced. Please read it before you share it.\nNothing was sent.\n\n")
        // The lines that matter most, then the latest of the rest.
        let odd = correlator.requests.flatMap(\.unreadable).map(redact)
        var lines = odd.isEmpty ? [] : ["Lines askedby could not trust:"] + odd.suffix(20) + [""]
        lines += ["Latest lines:"]
        lines += raw.suffix(40)
        lines += network.suffix(5)
        lines.forEach { output($0 + "\n") }
        exit(raw.isEmpty && network.isEmpty ? 1 : 0)
    }

    let inspector = Inspector(fullArguments: showsArguments)
    for r in correlator.requests where all ? r.service != nil : r.kind != .check {
        // The recorder looked while the process was there. Now it may have become another program.
        let plain = Event(r)
        list.merge(list.known(plain).map { $0.attribution != .missing } ?? false ? plain : inspector.event(r))
    }
    for b in correlator.blocks where all || b.bundleID != nil { list.merge(inspector.event(b)) }
    let events = list.events.sorted { $0.time < $1.time }, dropped = correlator.dropped + (recorder?.dropped ?? 0)

    if asJSON {
        output(json(Report(version: version, from: from, to: now, sources: sources, recorder: recorder, dropped: dropped, promptLinesSince: correlator.oldestPromptLine, events: events), pretty: true) + "\n")
    } else {
        // An answer that came while nobody was listening is lost.
        let listening = max(min(since ?? from, from), now.addingTimeInterval(-86400))
        events.forEach { output(renderer.text($0, now: now, waiting: $0.time >= listening) + "\n") }
        if span == nil, let last = events.last, last.time < from { output("There was no prompt in the last 5 minutes. These are the latest that were\nrecorded.\n") }
        if !events.isEmpty { output("Source: " + sources.map { $0 == "log" ? "the system log" : "the history of the background recorder" }.joined(separator: " and ") + ".\n") }

        if events.isEmpty { warn(needsLog ? "no permission prompt in the log." : "no permission prompt was recorded.") }
        if dropped > 0 { warn("\(dropped) log lines or requests were skipped because there were too many at once. Prompts may be missing.") }
        if let since, since > from {
            warn("the recorder started at \(renderer.ago(since, now)). Older prompts may be missing.")
        } else if since != nil, !isCovered {
            warn("the recorder has not proven lately that it still hears the log, so the log was read too. See `askedby status`.")
        } else if since == nil, let oldest = correlator.oldestPromptLine, oldest.timeIntervalSince(from) > 30 {
            warn("the log holds prompt records only from \(renderer.ago(oldest, now)), on. Older prompts may be missing.")
        } else if since == nil, correlator.oldestPromptLine == nil {
            warn("the log holds no prompt records at all for this time. macOS can drop them within seconds.")
        }
        if since == nil, events.isEmpty || events.contains(where: { $0.kind != .localNetwork && $0.ancestry.isEmpty }) {
            warn("`askedby on` records prompts from now on, so that they can still be explained later.")
        }
    }
    if events.contains(where: { $0.kind == .prompt && $0.attribution == .refused }) {
        fail(4, "a prompt was logged, but askedby cannot say for certain who asked. Please send the output of `askedby report` with a bug report. It is anonymised.")
    }
    if events.contains(where: { $0.kind == .prompt && $0.askedBy == nil }) { exit(4) }
    exit(events.isEmpty ? 1 : 0)
}
