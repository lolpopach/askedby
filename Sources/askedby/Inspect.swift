import Foundation
import AskedbyCore

/// Adds what the machine knows (live processes, signatures) to what the log says.
struct Inspector {
    private var signatures: [String: String] = [:]

    private mutating func process(_ pid: Int32, _ path: String, _ identifier: String?, _ live: Proc?) -> Event.Process {
        let signed = signatures[path] ?? signature(of: path)
        signatures[path] = signed
        return Event.Process(name: displayName(path), pid: pid, path: path, identifier: identifier, running: live != nil, signature: signed)
    }

    /// `captured` is the ancestry taken while the request was fresh (watch mode).
    mutating func event(_ r: Request, captured: [Captured]? = nil) -> Event {
        var e = Event(kind: [.prompt: .prompt, .maybe: .maybe, .check: .check][r.kind]!, time: r.time, service: r.service ?? "unknown permission")
        e.grantee = r.isAmbiguous ? nil : r.grantee
        e.delayed = r.delayed
        e.answer = r.result.map { Event.Answer(value: $0.value, reason: $0.reason, time: r.time.addingTimeInterval(r.answerDelay)) }
        e.unreadable = r.unreadable
        e.target = r.target.map { displayName($0.path) }
        if let b = r.blamedApp { e.blamed = process(b.pid, b.path, b.identifier, Proc.at(r.time, pid: b.pid, path: b.path)) }

        if let a = r.asker {
            let live = Proc.at(r.time, pid: a.pid, path: a.path)
            e.askedBy = process(a.pid, a.path, a.identifier, live)
            // A helper inside an app is not the app: call it by its own name.
            if a.pid != e.blamed?.pid { e.askedBy!.name = (a.path as NSString).lastPathComponent }
            if let line = captured ?? live?.ancestry.map(Captured.init), !line.isEmpty {
                e.ancestry = line.map(\.step)
                if let blamed = r.blamedApp, !line.contains(where: { $0.proc.pid == blamed.pid }) {
                    e.ancestryNote = "\(line[0].proc.name)'s parent is launchd or has exited, so its link to \(e.blamed?.name ?? "the app") cannot be shown."
                }
            } else {
                e.ancestryNote = "unknown: \(e.askedBy!.name) had already exited."
            }
        } else if r.isAmbiguous {
            e.askedByNote = "cannot tell: the log line can be read in more than one way."
        } else if !r.unreadable.isEmpty {
            e.askedByNote = "cannot tell: askedby does not know this log format."
        }
        e.allow = Service.find(e.service)?.allow.replacingOccurrences(of: "{target}", with: e.target ?? "another app")
        return e
    }

    mutating func event(_ b: NetworkBlock) -> Event {
        var e = Event(kind: .localNetwork, time: b.last, service: "LocalNetwork")
        e.count = b.count
        e.grantee = b.bundleID
        e.allow = Service.find(e.service)?.allow
        e.askedByNote = "macOS does not log this for Local Network. It logs only the app it holds responsible."
        // There is no path in the log, so the executable's UUID has to confirm that the pid is still the same program.
        if let live = Proc.at(b.first, pid: b.pid, path: nil), live.uuid == b.uuid, let path = live.path {
            e.blamed = process(b.pid, path, b.bundleID, live)
            e.candidates = Proc.responsible(to: b.pid).map(\.step)
        } else {
            e.blamed = Event.Process(name: b.bundleID ?? "unidentified program", pid: b.pid, path: nil, identifier: b.bundleID, running: false,
                                     signature: "The log has only the UUID of its executable, \(b.uuid).")
        }
        return e
    }

    /// An event from the history says what was alive then. Look again.
    func refreshed(_ event: Event) -> Event {
        func look(_ p: Event.Process?) -> Event.Process? {
            guard var p else { return nil }
            p.running = p.running && Proc.at(event.time, pid: p.pid, path: p.path) != nil
            return p
        }
        var e = event
        e.askedBy = look(e.askedBy)
        e.blamed = look(e.blamed)
        return e
    }
}
