import Foundation
import WhoaskedCore

let version = "0.1.0"

let help = """
    whoasked \(version): which process caused a macOS permission prompt, and what Allow would mean.

    USAGE
      whoasked [--last <time>] [--all] [--json]    explain recent prompts (default: --last 5m)
      whoasked watch [--all] [--json]              explain each prompt as it appears
      whoasked permissions [--json]                list the permissions whoasked can explain
      whoasked report [--last <time>]              print an anonymised log snippet for a bug report

    OPTIONS
      --last <time>    30s, 5m, 1h or 2d. macOS itself forgets prompts within minutes.
      --all            also show silent checks, which never put anything on screen
      --json           one JSON object, or one per line with watch (docs/json.md)
      -h, --help       this text
      --version        the version

    EXIT STATUS
      0  something was found, or watch was stopped
      1  nothing was found
      2  wrong usage
      3  the system log could not be read
      4  a prompt was found, but its log line could not be read

    whoasked only reads. It changes no setting, answers no prompt and sends nothing.
    """

func warn(_ text: String) { FileHandle.standardError.write(Data("whoasked: \(text)\n".utf8)) }
func fail(_ status: Int32, _ text: String) -> Never { warn(text); exit(status) }

var command = "show", span = 300.0, all = false, asJSON = false
var arguments = Array(CommandLine.arguments.dropFirst())
if let first = arguments.first, !first.hasPrefix("-") {
    guard ["watch", "permissions", "report"].contains(first) else { fail(2, "unknown command '\(printable(first))'. Try whoasked --help.") }
    command = arguments.removeFirst()
}
while !arguments.isEmpty {
    let option = arguments.removeFirst()
    switch option {
    case "-h", "--help": print(help); exit(0)
    case "--version": print("whoasked \(version)"); exit(0)
    case "--all" where command == "show" || command == "watch": all = true
    case "--json" where command != "report": asJSON = true
    case "--last" where command == "show" || command == "report":
        guard let value = arguments.first, let seconds = parseDuration(value) else { fail(2, "--last needs a time such as 30s, 5m, 1h or 2d.") }
        span = seconds
        arguments.removeFirst()
    default: fail(2, "unknown option '\(printable(option))' for this command. Try whoasked --help.")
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

let environment = ProcessInfo.processInfo.environment
let renderer = Renderer(color: isatty(STDOUT_FILENO) == 1 && (environment["NO_COLOR"] ?? "").isEmpty && environment["TERM"] != "dumb",
                        home: NSHomeDirectory())
let logHelp = LogTool.isAdmin ? "" : "\nmacOS lets only administrators read the system log, and this account is not one. Run whoasked from an administrator account."

switch command {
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
        if !isUpdate, event.kind == .prompt, !event.unreadable.isEmpty { warn("please send the output of `whoasked report` with a bug report. It is anonymised.") }
    }
    watcher = w
    var sources: [DispatchSourceSignal] = []
    for s in [SIGINT, SIGTERM, SIGHUP] {
        signal(s, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: s, queue: .global())
        source.setEventHandler { w.stop(); exit(0) }
        source.resume()
        sources.append(source)
    }
    do { try w.run { warn("watching for permission prompts. Press Control-C to stop.") } }
    catch { fail(3, "cannot read the system log. \((error as? LogFailure)?.message ?? "\(error)")") }

default:
    let now = Date(), from = now.addingTimeInterval(-span)
    let correlator = Correlator()
    var raw: [String] = [], network: [String] = []
    do {
        try LogTool.show(from: from) { e in
            correlator.ingest(e)
            guard command == "report" else { return }
            if e.isFromTCC { raw.append(redact(e.message)) } else if case let line = redact(e.message), !network.contains(line) { network.append(line) }
        }
    } catch { fail(3, "cannot read the system log. \(printable((error as? LogFailure)?.message ?? "\(error)"))" + logHelp) }
    if !LogTool.isAdmin && correlator.oldestLine == nil { fail(3, "the system log came back empty." + logHelp) }

    if command == "report" {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        output("whoasked \(version), macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)\n")
        output("Names, paths and numbers are replaced. Please read it before you share it. Nothing was sent.\n\n")
        // The lines that matter most, then the latest of the rest.
        let odd = correlator.requests.flatMap(\.unreadable).map(redact)
        let lines = (odd.isEmpty ? [] : ["Lines whoasked could not read:"] + odd.suffix(20) + [""]) + ["Latest lines:"] + raw.suffix(40) + network.suffix(5)
        lines.forEach { output($0 + "\n") }
        exit(raw.isEmpty && network.isEmpty ? 1 : 0)
    }

    var inspector = Inspector()
    let requests = correlator.requests.filter { all ? $0.service != nil : $0.kind != .check }
    var events = requests.map { inspector.event($0) }
    events += correlator.blocks.filter { all || $0.bundleID != nil }.map { inspector.event($0) }
    events.sort { $0.time < $1.time }

    if asJSON {
        output(json(Report(version: version, from: from, to: now, promptLinesSince: correlator.oldestPromptLine, events: events), pretty: true) + "\n")
    } else {
        events.forEach { output(renderer.text($0) + "\n") }
        let span = Int(now.timeIntervalSince(correlator.oldestPromptLine ?? now))
        if events.isEmpty { warn("no permission prompt in the log.") }
        if let oldest = correlator.oldestPromptLine, oldest.timeIntervalSince(from) > 30 {
            warn("macOS has already dropped its prompt records from before \(renderer.clock(oldest)), \(span) s ago. Older prompts may be missing.")
        } else if correlator.oldestPromptLine == nil {
            warn("the log holds no prompt records at all for this time. macOS keeps them only for minutes.")
        }
        if events.isEmpty { warn("to catch the next prompt, leave `whoasked watch` running.") }
    }
    if events.contains(where: { $0.kind == .prompt && $0.askedBy == nil }) {
        fail(4, "a prompt was logged in a form whoasked cannot read reliably. Please send the output of `whoasked report` with a bug report. It is anonymised.")
    }
    exit(events.isEmpty ? 1 : 0)
}
