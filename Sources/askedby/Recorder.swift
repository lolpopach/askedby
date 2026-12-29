import Darwin
import Foundation
import AskedbyCore

extension History {
    static var parent: String { home + "/Library/Application Support" }

    static func open(create: Bool = false) throws -> History? { try History(parent: parent, create: create) }
}

/// The home folder without links, because the history refuses paths that contain any.
let home: String = realpath(NSHomeDirectory(), nil).map { defer { free($0) }; return String(cString: $0) } ?? NSHomeDirectory()

/// What `askedby on` lets launchd run. Exit status 0 means "do not start me again", anything else means "try again".
enum Recorder {
    static let interval = 60.0

    static func run() throws -> Never {
        guard let history = try History.open(create: true) else { fail(1, "cannot open the history.") }
        // The recorder before this one may still be on its way out.
        var tries = 0
        while try !history.lock() {
            tries += 1
            if tries > 20 { warn("a recorder is already running."); exit(0) }
            usleep(250_000)
        }
        guard LogTool.isAdmin else {
            try history.save(RecorderState(version: version, recordingSince: nil, error: "macOS lets only administrators read the system log."))
            exit(0)
        }
        // What the last recorder saw says nothing about now.
        try history.save(RecorderState(version: version, recordingSince: nil, error: nil))
        var problem: String?
        let access = NSLock()
        func guarded(_ body: () throws -> Void) {
            access.lock(); defer { access.unlock() }
            do { try body() } catch {
                problem = (error as? HistoryError)?.message ?? "\(error)"
                warn(problem!)
            }
        }
        guarded { try history.tidy() }
        var known = try history.events()
        // The line that proves a prompt never lived longer than minutes here.
        let w = Watcher(all: false, from: Date().addingTimeInterval(-900)) { event, _ in
            guarded {
                known.removeAll { event.time.timeIntervalSince($0.time) > 2 * 86400 }
                if let news = known.merge(event) { try history.append(news) }
            }
        }
        let signals = onSignal { w.stop(); exit(0) }

        let binary = fingerprint
        var slept = asleep, tidied = Date()
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .seconds(10))
        timer.setEventHandler {
            // Upgraded, moved or deleted. launchd starts the new one, or waits without retrying until the file is back.
            if fingerprint != binary { w.stop(); exit(75) }
            // After sleep, do not trust the old stream.
            if asleep - slept > 30 { slept = asleep; w.restart() }
            if Date().timeIntervalSince(tidied) > 86400 { tidied = Date(); guarded { try history.tidy() } }
        }
        timer.resume()
        try withExtendedLifetime((signals, timer)) {
            try w.run(attached: { since in guarded { try history.save(RecorderState(version: version, recordingSince: since, error: problem)) } },
                      ended: { why in guarded { try history.save(RecorderState(version: version, recordingSince: nil, error: why)) } })
        }
    }

    /// Identity of the file that launchd starts, looked up again through any link.
    private static var fingerprint: [Int]? {
        var info = stat()
        guard stat(CommandLine.arguments[0], &info) == 0 else { return nil }
        return [Int(info.st_dev), Int(info.st_ino), Int(info.st_size), info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec]
    }

    /// Seconds spent asleep since boot: only one of the two clocks runs then.
    private static var asleep: Double {
        (Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) - Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW))) / 1e9
    }
}
