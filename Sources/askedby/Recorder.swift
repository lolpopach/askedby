import Darwin
import Foundation
import AskedbyCore

extension History {
    static var parent: String { home + "/Library/Application Support" }

    static func open(create: Bool = false) throws -> History? { try History(parent: parent, create: create) }
}

/// The home folder without links, because the history refuses paths that contain any.
let home = withoutLinks(NSHomeDirectory())

/// The path itself if it cannot be followed.
func withoutLinks(_ path: String) -> String {
    guard let real = realpath(path, nil) else { return path }
    defer { free(real) }
    return String(cString: real)
}

/// What `askedby on` lets launchd run. Exit status 0 means "do not start me again", anything else means "try again".
enum Recorder {
    static let interval = 60.0

    static func run(fullArguments: Bool) throws -> Never {
        guard let history = try History.open(create: true) else { fail(1, "cannot open the history.") }
        // The recorder before this one may still be on its way out.
        var tries = 0
        while try !history.lock() {
            tries += 1
            if tries > 20 { warn("a recorder is already running."); exit(0) }
            usleep(250_000)
        }
        // What the last recorder saw says nothing about now.
        var state = RecorderState(version: version)
        guard LogTool.isAdmin else {
            state.error = "macOS lets only administrators read the system log."
            try history.save(state)
            exit(0)
        }
        try history.save(state)
        var since: Date?, streamProblem: String?, watcher: Watcher?
        let access = NSLock()
        func guarded(_ body: () throws -> Void) {
            access.lock(); defer { access.unlock() }
            do { try body() } catch {
                // Someone deleted or replaced the folder: another recorder could be writing. A new one starts over.
                if !history.holdsLock { watcher?.stop(); exit(75) }
                state.error = (error as? HistoryError)?.message ?? "\(error)"
                // An event may be lost, so do not claim otherwise.
                since = since.map { _ in Date() }
                if state.recordingSince != nil { state.recordingSince = since }
                try? history.save(state)
            }
        }
        // Does not delete by age yet: right after a start the clock may still be wrong.
        guarded { try history.tidy(dropOld: false) }
        var known = EventList(try history.events())
        // The line that proves a prompt never lived longer than minutes here.
        let w = Watcher(all: false, from: Date().addingTimeInterval(-900), fullArguments: fullArguments) { event, _ in
            guarded {
                known.keep(last: 2000)
                if let news = known.merge(event) { try history.append(news) }
            }
        }
        watcher = w
        let signals = onSignal { w.stop(); exit(0) }

        let binary = fingerprint
        var clock = Clock(), nextTidy = 3600.0
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .seconds(10))
        timer.setEventHandler {
            // Upgraded, moved or deleted. launchd starts the new one, or waits without retrying until the file is back.
            // The same if someone deleted the history folder: a new recorder makes a new one.
            if fingerprint != binary || !history.holdsLock { w.stop(); exit(75) }
            if clock.elapsed > nextTidy {
                // Never delete by a clock that jumped.
                let isSteady = clock.isSteady
                clock = Clock(); nextTidy = 86400
                guarded { try history.tidy(dropOld: isSteady) }
            }
        }
        timer.resume()
        try withExtendedLifetime((signals, timer)) {
            try w.run(attached: { how in guarded {
                          switch how {
                          case .new: since = Date()
                          case .withoutGap: break
                          case .withGap(let why):
                              since = Date()
                              streamProblem = "prompts from before \(Renderer(color: false, home: "").clock(since!)) may be missing, because `log stream` had to be restarted: \(why)"
                          }
                          state.recordingSince = since
                          if state.error == nil || state.error!.hasPrefix("`log stream` ended") { state.error = nil }
                          if case .withGap = how { state.error = streamProblem }
                          try history.save(state)
                      } },
                      checked: { guarded { state.checkedAt = Date(); state.dropped = w.dropped == 0 ? nil : w.dropped; try history.save(state) } },
                      ended: { why in guarded { state.recordingSince = nil; state.error = why; try history.save(state) } })
        }
        exit(0)
    }

    /// Compares the clock on the wall with the one that nobody can set.
    struct Clock {
        private let wall = Date(), steady = Self.now
        /// Seconds since boot, also those asleep.
        private static var now: Double { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9 }
        var elapsed: Double { Self.now - steady }
        var isSteady: Bool { abs(Date().timeIntervalSince(wall) - elapsed) < 300 }
    }

    /// Identity of the file that launchd starts, looked up again through any link.
    private static var fingerprint: [Int]? {
        var info = stat()
        guard stat(CommandLine.arguments[0], &info) == 0 else { return nil }
        return [Int(info.st_dev), Int(info.st_ino), Int(info.st_size), info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec]
    }
}
