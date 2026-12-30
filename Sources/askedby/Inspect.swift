import Foundation
import AskedbyCore

/// Adds what the machine knows (live processes, signatures) to what the log says.
struct Inspector {
    private let signatures = Signatures()
    /// Show every argument, with likely secrets masked, instead of the short form.
    let fullArguments: Bool

    init(fullArguments: Bool) { self.fullArguments = fullArguments }

    /// The asking process and what started it, read while the request was fresh. Nothing if the kernel does not confirm the log.
    static func capture(_ r: Request) -> [Captured]? {
        guard case .proven(let proof) = r.verdict, case .same(let p) = Proc.check(r.time, pid: proof.asker.party.pid, path: proof.asker.party.path) else { return nil }
        return p.ancestry.map(Captured.init)
    }

    /// `captured` is what `capture` returned earlier, when the process may have still been alive.
    func event(_ r: Request, captured: [Captured]? = nil) -> Event {
        var e = Event(r), conflict: String?
        // First, so that signature and command line are those of one program.
        let captured = captured ?? Self.capture(r)
        func look(_ p: Party) -> Event.Process {
            let known = captured?.first { $0.proc.pid == p.pid && $0.proc.path.map { Proc.same($0, p.path) } ?? false }?.proc
            var live: Proc?
            switch Proc.check(r.time, pid: p.pid, path: p.path) {
            case .same(let proc): live = proc
            case .cannotCheck: break
            // It was right when it was captured, so it has started another program since.
            case .differs(let now): if known == nil { conflict = "the log names \(p.path) for pid \(p.pid), but that process runs \(now)." }
            }
            // It started its own file again since it was captured: not the process that asked any more.
            let isRunning = live != nil && (known == nil || known!.version == live!.version)
            return Event.Process(name: displayName(p.path), pid: p.pid, path: p.path, identifier: p.identifier, running: isRunning,
                                 confirmed: live != nil || known != nil, signature: live.map { signatures.of(known ?? $0) } ?? signatures.of(exited: p.path))
        }
        switch r.verdict {
        case .refused: return e
        case .missing(let blamed):
            if let blamed { e.name(blamed: blamed, look: look) }
        case .proven(let proof):
            e.name(proof, targetName: proof.target.map { displayName($0.party.path) }) { party in
                var p = look(party)
                // A helper inside an app is not the app: call it by its own name.
                if party == proof.asker.party, proof.asker != proof.blamed { p.name = (party.path as NSString).lastPathComponent }
                return p
            }
            if let line = captured, !line.isEmpty {
                let blamed = proof.blamed.party
                e.trace(line.map { $0.step(full: fullArguments) }, note: line.contains { $0.proc.pid == blamed.pid } ? nil
                    : "\(line[0].proc.name)'s parent is launchd or has exited, so its link to \(displayName(blamed.path)) cannot be shown.")
            } else { e.trace([], note: "unknown: \((proof.asker.party.path as NSString).lastPathComponent) had already exited.") }
        }
        if let conflict { e.refuse(conflict, r.unreadable) }
        return e
    }

    func event(_ b: NetworkBlock) -> Event {
        // There is no path in the log, so the executable's UUID has to confirm that the pid is still the same program.
        guard let live = Proc(b.pid), live.start <= b.first, live.uuid == b.uuid, let path = live.path else { return Event(b, app: nil, candidates: nil) }
        let app = Event.Process(name: displayName(path), pid: b.pid, path: path, identifier: b.bundleID, running: true, confirmed: true, signature: signatures.of(live))
        return Event(b, app: app, candidates: Proc.responsible(to: b.pid).filter(Self.needsPermission).map { Event.Step(pid: $0.pid, name: $0.name, path: $0.path, command: nil) })
    }

    /// Apple TN3179: macOS allows the local network to "any program running as root" and to "command-line tools run from Terminal or
    /// over SSH, including any child processes they spawn". Those never cause this prompt. Other terminals are not mentioned there.
    static func needsPermission(_ p: Proc) -> Bool {
        if p.user == 0 { return false }
        let above = p.ancestry.dropLast().map { $0.path ?? "" }
        return !above.contains { $0 == "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal" || $0 == "/usr/sbin/sshd" || $0 == "/usr/libexec/sshd-session" }
    }

    /// An event from the history says what was alive then. Look again.
    static func refreshed(_ event: Event) -> Event {
        event.refreshed { p in
            guard let path = p.path else { return Proc(p.pid).map { $0.start <= event.time } ?? false }
            if case .same = Proc.check(event.time, pid: p.pid, path: path) { return true } else { return false }
        }
    }
}
