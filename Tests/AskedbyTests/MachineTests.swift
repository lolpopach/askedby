import Darwin
import Foundation
import Testing
import AskedbyCore
@testable import askedby

private func temporaryFolder() -> String {
    var template = Array((String(cString: realpath(NSTemporaryDirectory(), nil)) + "/askedby.XXXXXX").utf8CString)
    return String(cString: mkdtemp(&template))
}

/// A child that ends with the test.
private func start(_ path: String, _ arguments: [String]) throws -> Process {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = arguments
    p.standardOutput = FileHandle.nullDevice
    try p.run()
    usleep(100_000)
    return p
}

@Suite struct Processes {
    @Test func ancestryLeadsFromTheOutsideToTheProcess() throws {
        // The shell stays in between because it has something left to do.
        let shell = try start("/bin/sh", ["-c", "/bin/sleep 20 3; true"])
        defer { shell.terminate() }
        var children = [Int32](repeating: 0, count: 8), tries = 0
        while proc_listchildpids(shell.processIdentifier, &children, 32) < 1, tries < 50 { usleep(100_000); tries += 1 }
        try #require(children[0] > 1, "kill(0) would end the tests themselves")
        defer { kill(children[0], SIGKILL) }
        let line = try #require(Proc(children[0])).ancestry
        #expect(line.suffix(3).map(\.pid) == [getpid(), shell.processIdentifier, children[0]])
        #expect(!line.contains { $0.pid <= 1 })
        #expect(zip(line, line.dropFirst()).allSatisfy { $0.start <= $1.start && $1.parent == $0.pid })

        let sleep = Captured(line.last!)
        #expect(sleep.arguments == ["/bin/sleep", "20", "3"], "argv only, nothing from the environment")
        #expect(sleep.step(full: false).command == ["sleep", "…"])
        #expect(sleep.step(full: true).command == ["/bin/sleep", "20", "3"])
        #expect(Captured(line[line.count - 2]).step(full: false).command == ["bash", "…"], "what the kernel says /bin/sh is")
    }

    @Test func theKernelConfirmsOrContradictsTheLog() throws {
        let p = try start("/bin/sleep", ["20"]), pid = p.processIdentifier
        func check(_ path: String, _ time: Date = Date()) -> String {
            switch Proc.check(time, pid: pid, path: path) { case .same: "same"; case .cannotCheck: "cannot check"; case .differs(let now): now }
        }
        #expect(check("/bin/sleep") == "same" && check("/private/bin/sleep") == "same")
        #expect(check("/bin/ls") == "/bin/sleep")
        #expect(check("/bin/sleep", Date().addingTimeInterval(-60)) == "cannot check", "a pid that is used again")
        p.terminate(); p.waitUntilExit()
        #expect(check("/bin/sleep") == "cannot check")
        #expect(Proc.same("/tmp/a", "/private/tmp/a") && Proc.same("/System/Volumes/Data/x", "/x") && !Proc.same("/private/a", "/ab"))
    }
}

/// A program that waits. With "first" as its argument it starts its own file again after a second, with "second".
private func compile(in folder: String) throws -> String {
    try """
    #include <stdlib.h>
    #include <string.h>
    #include <unistd.h>
    int main(int c, char **v) { char *path = getenv("SELF"), *a[] = {path, "second", 0}; if (path && c > 1 && !strcmp(v[1], "first")) { sleep(1); execv(path, a); } sleep(20); }
    """.write(toFile: folder + "/x.c", atomically: true, encoding: .utf8)
    let compiler = try start("/usr/bin/clang", ["-w", "-o", folder + "/built", folder + "/x.c"])
    compiler.waitUntilExit()
    return folder + "/built"
}

private func spawn(_ path: String, _ argv: [String], _ environment: [String]) throws -> Int32 {
    var pid: Int32 = 0
    let a = argv.map { strdup($0) } + [nil], e = environment.map { strdup($0) } + [nil]
    defer { (a + e).forEach { free($0) } }
    try #require(posix_spawn(&pid, path, nil, nil, a, e) == 0)
    usleep(100_000)
    return pid
}

@Suite struct SecondReviewOnThisMac {
    /// The path is followed by zeros, and an empty argv[0] is one more. The number of zeros depends on the length of the path.
    @Test func anEmptyFirstArgumentDoesNotLetTheEnvironmentIn() throws {
        let folder = temporaryFolder(), built = try compile(in: folder)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        for n in 1...9 {
            let path = folder + "/" + String(repeating: "t", count: n)
            try FileManager.default.copyItem(atPath: built, toPath: path)
            for argv in [[""], ["", ""], ["", "a", "", "b"], ["x"], ["x", "", "y"], []] {
                let pid = try spawn(path, argv, ["SECRET=hunter2", "TOKEN=hunter2"])
                defer { kill(pid, SIGKILL); waitpid(pid, nil, 0) }
                let seen = Proc(pid)?.arguments
                // macOS puts an empty argv[0] where there was none.
                #expect(seen == argv || (argv.isEmpty && seen == [""]), "\(argv) became \(seen ?? ["nil"]), path of \(path.utf8.count) bytes")
            }
        }
    }

    @Test func theSameFileStartedAgainIsAnotherProgram() throws {
        let folder = temporaryFolder(), built = try compile(in: folder), path = folder + "/tool"
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try FileManager.default.copyItem(atPath: built, toPath: path)
        let pid = try spawn(path, ["tool", "first"], ["SELF=" + path])
        defer { kill(pid, SIGKILL); waitpid(pid, nil, 0) }
        let before = try #require(Proc(pid)), captured = Captured(before)
        #expect(captured.arguments == ["tool", "first"] && before.isUnchanged && Signatures().of(before).hasPrefix("ad hoc"))
        let c = Correlator(), chain = "requesting={TCCDProcess: identifier=tool, pid=\(pid), auid=501, euid=501, binary_path=\(path)},"
        for m in ["REQUEST_MSG: msgID=\(pid).1, msg={\n\tservice=\"kTCCServiceCamera\"\n\ttarget_token={NULL}\n}", "AttributionChain: " + chain] {
            c.ingest(LogEntry(time: Date(), process: "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd", pid: 600, thread: 1, activity: 1, message: m))
        }
        let r = try #require(c.requests.first), inspector = Inspector(fullArguments: false)
        #expect(inspector.event(r, captured: [captured]).askedBy?.running == true)
        for _ in 0..<50 where before.isUnchanged { usleep(100_000) }
        let ended = try #require(inspector.event(r, captured: [captured]).askedBy)
        #expect(!ended.running && ended.confirmed, "this pid runs the same file, but not the program that asked")
        let after = try #require(Proc(pid))
        #expect(after.path == before.path && after.start == before.start && after.arguments == [path, "second"])
        #expect(after.version != before.version && !before.isUnchanged)
        #expect(Signatures().of(before) == "signature unknown: the process has ended or started another program since")
        #expect(Captured(before).arguments == nil, "not the arguments of the second program")
    }

    @Test func aFolderThatBecameALinkDoesNotLendASignature() throws {
        let folder = temporaryFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        symlink("/bin", folder + "/mydir")
        #expect(Signatures().of(exited: folder + "/mydir/ls") == "signature unknown: the path leads through a link now")
        #expect(Signatures().of(exited: "/bin/ls") == "signed by Apple")
    }

    @Test func anAppCannotHideItsName() throws {
        let folder = temporaryFolder(), app = folder + "/Real.app/Contents"
        defer { try? FileManager.default.removeItem(atPath: folder) }
        for (name, shown) in [("\u{200B} ", "Real"), ("", "Real"), ("Other", "Other")] {
            let app = app.replacingOccurrences(of: "Real", with: "Real" + String(repeating: "l", count: name.count)) // Bundle keeps what it has read once
            try FileManager.default.createDirectory(atPath: app + "/MacOS", withIntermediateDirectories: true)
            #expect((["CFBundleDisplayName": name] as NSDictionary).write(toFile: app + "/Info.plist", atomically: true))
            #expect(displayName(app + "/MacOS/x").hasPrefix(shown), "\(name.debugDescription)")
        }
    }

    @Test func aProgramInAFolderThatOthersCanChangeIsRefused() throws {
        let folder = temporaryFolder(), inner = folder + "/bin"
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try FileManager.default.createDirectory(atPath: inner, withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: inner + "/x", contents: Data())
        #expect(Agent.objection(to: inner + "/x") == nil)
        for f in [inner, folder] {
            chmod(f, 0o777)
            #expect(Agent.objection(to: inner + "/x")?.contains("can change \(f)") == true)
            chmod(f, 0o755)
        }
        symlink(inner + "/x", folder + "/link"); chmod(inner, 0o777)
        #expect(Agent.objection(to: folder + "/link") != nil, "behind a link too")
    }
}

@Suite struct SignatureOfWhatRuns {
    @Test func aSwappedFileDoesNotGetTheSignatureOfTheOldOne() throws {
        let folder = temporaryFolder(), tool = folder + "/tool", files = FileManager.default
        defer { try? files.removeItem(atPath: folder) }
        // macOS does not run copies of its own programs, so this needs one that is not Apple's.
        try "int sleep(int); int main() { return sleep(20); }".write(toFile: folder + "/x.c", atomically: true, encoding: .utf8)
        let compiler = try start("/usr/bin/clang", ["-o", folder + "/built", folder + "/x.c"])
        compiler.waitUntilExit()
        for swap in ["replace", "link", "delete"] {
            try? files.removeItem(atPath: tool)
            try files.copyItem(atPath: folder + "/built", toPath: tool)
            let p = try start(tool, ["20"]), live = try #require(Proc(p.processIdentifier))
            defer { p.terminate() }
            #expect(Signatures().of(live).hasPrefix("ad hoc"))
            unlink(tool)
            if swap == "replace" { try files.copyItem(atPath: "/bin/ls", toPath: tool) }
            if swap == "link" { symlink("/bin/ls", tool) }
            #expect(Signatures().of(live) == "signature unknown: the file was replaced or deleted after this process started", "\(swap)")
        }
    }

    @Test func aFileThatIsReplacedIsCheckedAgain() throws {
        let folder = temporaryFolder(), file = folder + "/x", s = Signatures()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try FileManager.default.copyItem(atPath: "/bin/ls", toPath: file)
        #expect(s.of(exited: file).hasPrefix("signed by Apple") && s.of(exited: file).contains("may have changed"))
        #expect(s.of(exited: "/bin/ls") == "signed by Apple", "nothing changes on the system volume")
        unlink(file)
        try Data("#!/bin/sh\n".utf8).write(to: URL(fileURLWithPath: file))
        #expect(s.of(exited: file).hasPrefix("not signed"))
        unlink(file); symlink("/bin/ls", file)
        #expect(s.of(exited: file).contains("through a link"))
        unlink(file)
        #expect(s.of(exited: file).contains("no longer there"))
    }

    @Test func aRunningProcessOfMacOS() throws { #expect(Signatures().of(try #require(Proc(1))).contains("Apple")) }
}

@Suite struct TheLaunchAgent {
    @Test func containsWhatTheReadmeSays() throws {
        let c = Agent.content(program: "/opt/homebrew/bin/askedby", fullArguments: false)
        #expect(Set(c.keys) == ["Label", "ProgramArguments", "RunAtLoad", "KeepAlive", "ThrottleInterval"])
        #expect(c["ProgramArguments"] as? [String] == ["/opt/homebrew/bin/askedby", "record"])
        #expect(c["KeepAlive"] as? [String: Bool] == ["SuccessfulExit": false])
        #expect(Agent.content(program: "/x", fullArguments: true)["ProgramArguments"] as? [String] == ["/x", "record", "--full-arguments"])
        #expect(try PropertyListSerialization.data(fromPropertyList: c, format: .xml, options: 0).count > 0)
    }

    @Test func aFileThatOthersCanChangeIsRefused() throws {
        let folder = temporaryFolder(), file = folder + "/x"
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try Data().write(to: URL(fileURLWithPath: file))
        for (mode, isFine) in [(0o755, true), (0o775, false), (0o757, false)] as [(mode_t, Bool)] {
            chmod(file, mode)
            #expect((Agent.objection(to: file) == nil) == isFine)
        }
        #expect(Agent.objection(to: "/bin/ls") == nil && Agent.objection(to: "/nowhere") != nil)
        #expect(Agent.isTemporary(file) && Agent.isTemporary("/x/.build/release/askedby") && !Agent.isTemporary("/usr/local/bin/askedby"))
    }
}

/// These replace `log`, so they run one after the other.
@Suite(.serialized) struct Watching {
    static let tccd = "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd"

    static func line(_ message: String, _ time: Date, activity: Int = 1, micro: String = "000") throws -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS'\(micro)'Z"
        return String(decoding: try JSONSerialization.data(withJSONObject: ["timestamp": f.string(from: time), "eventMessage": message, "processImagePath": tccd, "processID": 600, "threadID": 1, "activityIdentifier": activity]), as: UTF8.self)
    }

    /// The lines of a prompt by a process that has exited.
    static func prompt(_ id: Int, _ time: Date, micro: String = "000") throws -> [String] {
        func p(_ role: String, _ name: String, _ pid: Int) -> String { "\(role)={TCCDProcess: identifier=\(name), pid=\(pid), auid=501, euid=501, " + (role == "responsible" ? "responsible_path=/x/\(name), " : "") + "binary_path=/x/\(name)}" }
        let chain = p("responsible", "app", 999_990) + ", " + p("accessing", "tool\(id)", 999_991) + ", " + p("requesting", "sandboxd", 614) + ","
        let who = "Sub:{app}Resp:" + p("responsible", "app", 999_990).dropFirst("responsible=".count)
        return try ["REQUEST_MSG: msgID=614.\(id), msg={\n\tservice=\"kTCCServiceCamera\"\n}", "AUTHREQ_ATTRIBUTION: msgID=614.\(id), attribution={\(chain) },", "Handling access request to kTCCServiceCamera, from \(who), ReqResult(Auth Right: Unknown (None), promptType: 1)", "AUTHREQ_PROMPTING: msgID=614.\(id), service=kTCCServiceCamera, subject=\(who),"].map { try line($0, time, activity: id, micro: micro) }
    }

    /// A `log` whose stream prints `stream` and then hangs without a word, and whose `show` prints `show`.
    static func watch(stream: [String], show: [String], backfill: Bool, seconds: Double) throws -> (names: [String], attached: [String], ended: Int) {
        let folder = temporaryFolder()
        defer { try? FileManager.default.removeItem(atPath: folder); LogTool.path = "/usr/bin/log" }
        try (["Filtering the log data"] + stream).joined(separator: "\n").appending("\n").write(toFile: folder + "/stream", atomically: true, encoding: .utf8)
        try show.joined(separator: "\n").appending("\n").write(toFile: folder + "/show", atomically: true, encoding: .utf8)
        try "#!/bin/sh\n/bin/cat '\(folder)'/$1\n[ $1 = show ] || exec /bin/sleep 60\n".write(toFile: folder + "/log", atomically: true, encoding: .utf8)
        chmod(folder + "/log", 0o755)
        LogTool.path = folder + "/log"

        let lock = NSLock()
        var names: [String] = [], attached: [String] = [], ended = 0
        let w = Watcher(all: false, from: backfill ? Date().addingTimeInterval(-60) : nil, fullArguments: false, pulse: 0.3, patience: 0.5) { e, _ in lock.lock(); names.append(e.askedBy?.name ?? "nobody"); lock.unlock() }
        let done = DispatchSemaphore(value: 0)
        Thread {
            try? w.run(attached: { how in
                lock.lock(); defer { lock.unlock() }
                switch how { case .new: attached.append("new"); case .withoutGap: attached.append("without gap"); case .withGap: attached.append("with gap") }
            }, ended: { _ in ended += 1 })
            done.signal()
        }.start()
        Thread.sleep(forTimeInterval: seconds)
        w.stop()
        #expect(done.wait(timeout: .now() + 8) == .success)
        return (names, attached, ended)
    }

    @Test func aHangingStreamIsReplacedAndItsGapIsClosedOnce() throws {
        let now = Date(), first = try Self.prompt(1, now.addingTimeInterval(-2)), again = try Self.prompt(1, now.addingTimeInterval(-2), micro: "004"), second = try Self.prompt(2, now.addingTimeInterval(1))
        // The stream hangs after the first prompt. The log still has both.
        let r = try Self.watch(stream: first, show: again + second, backfill: false, seconds: 5)
        #expect(r.ended >= 1)
        #expect(r.names == ["tool1", "tool2"], "each once")
        #expect(r.attached.prefix(2) == ["new", "without gap"])
    }

    @Test func aGapThatCannotBeClosedIsSaid() throws {
        let now = Date()
        let r = try Self.watch(stream: Self.prompt(1, now.addingTimeInterval(-2)), show: Self.prompt(3, now.addingTimeInterval(1)), backfill: false, seconds: 5)
        #expect(r.attached.prefix(2) == ["new", "with gap"], "the last known line is no longer in the log")
        #expect(r.names == ["tool1", "tool3"])
    }

    @Test func theBackfillComesAfterTheRecorderIsListening() throws {
        let r = try Self.watch(stream: [], show: Self.prompt(1, Date().addingTimeInterval(-30)), backfill: true, seconds: 1)
        #expect(r.attached.first == "new" && r.names == ["tool1"])
    }

    @Test func aFullQueueCountsWhatItLoses() throws {
        let pipe = Pipe(), q = LineQueue(reading: pipe.fileHandleForReading, limit: 100)
        pipe.fileHandleForWriting.write(Data((0..<250).map { "\($0)\n" }.joined().utf8))
        try pipe.fileHandleForWriting.close()
        usleep(200_000)
        let batch = try #require(q.next())
        #expect(batch.lines.map { String(decoding: $0, as: UTF8.self) } == (0..<100).map(String.init) && batch.lost == 150)
        #expect(q.next() == nil)
    }

    @Test func aClockThatJumpsIsNotSteady() { #expect(Recorder.Clock().isSteady) }
}
