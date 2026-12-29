import Foundation

/// What askedby reports. This is also the `--json` format: see docs/json.md before changing a name.
public struct Event: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case prompt, maybe, check, localNetwork = "local-network" }

    public struct Process: Codable, Equatable, Sendable {
        public var name: String
        public var pid: Int32
        public var path: String?
        public var identifier: String?
        /// The same process, still alive when askedby looked.
        public var running: Bool
        public var signature: String?
        public init(name: String, pid: Int32, path: String?, identifier: String?, running: Bool, signature: String?) {
            self.name = name; self.pid = pid; self.path = path; self.identifier = identifier
            self.running = running; self.signature = signature
        }
    }

    public struct Step: Codable, Equatable, Sendable {
        public var pid: Int32
        public var name: String
        public var path: String?
        /// Secrets masked. nil when macOS does not let us read it (another user's process).
        public var command: [String]?
        public init(pid: Int32, name: String, path: String?, command: [String]?) {
            self.pid = pid; self.name = name; self.path = path; self.command = command
        }
    }

    public struct Answer: Codable, Equatable, Sendable {
        public var value: Int
        public var reason: Int
        public var text: String
        public var time: Date?
        public init(value: Int, reason: Int, time: Date?) {
            self.value = value; self.reason = reason; self.time = time
            // Checked against lines where tccd logs the words next to the numbers, and against public bug reports.
            let answer = [0: "denied", 1: "not decided", 2: "allowed", 3: "limited"][value] ?? "unknown answer \(value)"
            let why = [2: "by the user", 4: "set in System Settings or by the system", 5: "by system policy"][reason] ?? "macOS reason code \(reason)"
            text = "\(answer), \(why)"
        }
    }

    public var kind: Kind
    /// When the process asked.
    public var time: Date
    public var service: String
    public var serviceName: String
    /// nil when macOS did not log it or the log line is ambiguous. `askedByNote` then says why.
    public var askedBy: Process?
    public var askedByNote: String?
    /// The app named in the prompt, and the one that gets the permission.
    public var blamed: Process?
    /// The identity that tccd stores the answer under: a bundle id or a path.
    public var grantee: String?
    /// Automation only: the app that would be controlled.
    public var target: String?
    /// Outermost first; the last one is the process that asked.
    public var ancestry: [Step]
    public var ancestryNote: String?
    /// Local network only: processes that macOS counted as part of the blamed app when askedby looked. Not evidence.
    public var candidates: [Step]?
    public var allow: String?
    public var settings: String?
    public var answer: Answer?
    public var delayed: Bool
    /// Local network only: how often traffic was blocked.
    public var count: Int?
    /// The log lines, when askedby could not read them reliably.
    public var unreadable: [String]

    public init(kind: Kind, time: Date, service: String) {
        self.kind = kind; self.time = time; self.service = service
        serviceName = Service.find(service)?.name ?? service
        ancestry = []; delayed = false; unreadable = []
        settings = Service.find(service)?.settings
    }
}

/// The top level of `askedby --json`.
public struct Report: Codable, Sendable {
    public var schema = 1
    public var askedby: String
    public var from: Date
    public var to: Date
    /// Where the events come from: `history`, `log` or both.
    public var sources: [String]
    /// The background recorder has missed nothing since then. nil if it is not running.
    public var recordingSince: Date?
    /// Oldest line in the log that can prove a prompt. Anything before it is lost. nil if the log was not read.
    public var promptLinesSince: Date?
    public var events: [Event]
    public init(version: String, from: Date, to: Date, sources: [String], recordingSince: Date?, promptLinesSince: Date?, events: [Event]) {
        askedby = version; self.from = from; self.to = to; self.sources = sources; self.recordingSince = recordingSince
        self.promptLinesSince = promptLinesSince; self.events = events
    }
}

public func json<T: Encodable>(_ value: T, pretty: Bool) -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = pretty ? [.sortedKeys, .withoutEscapingSlashes, .prettyPrinted] : [.sortedKeys, .withoutEscapingSlashes]
    let format = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    encoder.dateEncodingStrategy = .custom { date, e in
        var c = e.singleValueContainer()
        try c.encode(date.formatted(format))
    }
    let text = String(decoding: try! encoder.encode(value), as: UTF8.self)
    // JSON only has to escape ASCII control characters. The others can still drive a terminal.
    return escapeUnsafe(text, except: "\n") { $0.utf16.map { String(format: "\\u%04x", $0) }.joined() }
}
