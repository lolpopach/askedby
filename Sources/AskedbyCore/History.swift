import Darwin
import Foundation

public struct HistoryError: Error { public let message: String }

/// What the recorder tells the other commands.
public struct RecorderState: Codable, Equatable, Sendable {
    public var version: String
    /// Nothing was missed since then.
    public var recordingSince: Date?
    public var error: String?
    public init(version: String, recordingSince: Date?, error: String?) { self.version = version; self.recordingSince = recordingSince; self.error = error }
}

/// A folder that only its owner can read, with one JSON event per line. Only the process that holds the lock writes.
/// Every file is opened relative to the folder and without following links.
public final class History {
    public static let maxBytes = 2_000_000, maxAge: TimeInterval = 30 * 86400
    static let maxLine = 64_000
    static let file = "history.ndjson", temporary = "history.tmp", lockFile = "recorder.lock", stateFile = "recorder.json"

    private let folder: Int32
    private let maxBytes: Int
    private var lockDescriptor: Int32 = -1

    /// `parent` has to exist. Returns nil if the folder does not exist and `create` is false.
    public init?(parent: String, name: String = "askedby", create: Bool, maxBytes: Int = History.maxBytes) throws {
        self.maxBytes = maxBytes
        let up = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY)
        guard up >= 0 else { throw HistoryError(message: "cannot use \(parent): \(errno == ELOOP ? "a part of this path is a symbolic link" : reason())") }
        defer { close(up) }
        if create, mkdirat(up, name, 0o700) != 0, errno != EEXIST { throw HistoryError(message: "cannot create \(parent)/\(name): \(reason())") }
        folder = openat(up, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        if folder < 0 {
            if errno == ENOENT { return nil }
            throw HistoryError(message: "cannot use \(parent)/\(name): \(errno == ELOOP || errno == ENOTDIR ? "it is not a folder" : reason())")
        }
        var info = stat()
        guard fstat(folder, &info) == 0, info.st_uid == geteuid() else { close(folder); throw HistoryError(message: "\(parent)/\(name) belongs to another user") }
        if info.st_mode & 0o077 != 0, fchmod(folder, 0o700) != 0 { close(folder); throw HistoryError(message: "cannot make \(parent)/\(name) private: \(reason())") }
    }

    deinit { close(folder); if lockDescriptor >= 0 { close(lockDescriptor) } }

    // MARK: Files

    private func file(_ name: String, _ flags: Int32) throws -> Int32? {
        let fd = openat(folder, name, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw HistoryError(message: "cannot open \(name): \(errno == ELOOP ? "it is a symbolic link" : reason())")
        }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1 else {
            close(fd)
            throw HistoryError(message: "\(name) is not a plain file of this user")
        }
        if info.st_mode & 0o077 != 0, fchmod(fd, 0o600) != 0 { close(fd); throw HistoryError(message: "cannot make \(name) private: \(reason())") }
        return fd
    }

    private func size(_ fd: Int32) -> Int { var info = stat(); return fstat(fd, &info) == 0 ? Int(info.st_size) : 0 }

    /// Reads at most `limit` bytes, counted from the end.
    private func read(_ name: String, limit: Int) throws -> Data? {
        guard let fd = try file(name, O_RDONLY) else { return nil }
        defer { close(fd) }
        var offset = max(0, size(fd) - limit), data = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while data.count < limit {
            let n = pread(fd, &buffer, min(buffer.count, limit - data.count), off_t(offset))
            if n < 0, errno == EINTR { continue }
            if n < 0 { throw HistoryError(message: "cannot read \(name): \(reason())") }
            if n == 0 { break }
            data.append(contentsOf: buffer[..<n]); offset += n
        }
        return data
    }

    /// All or nothing: a reader sees the old file or the new one.
    private func replace(_ name: String, with data: Data) throws {
        guard unlinkat(folder, Self.temporary, 0) == 0 || errno == ENOENT else { throw HistoryError(message: "cannot remove \(Self.temporary): \(reason())") }
        guard let fd = try file(Self.temporary, O_WRONLY | O_CREAT | O_EXCL) else { throw HistoryError(message: "cannot create \(Self.temporary)") }
        defer { close(fd) }
        guard writeAll(fd, data), fsync(fd) == 0, renameat(folder, Self.temporary, folder, name) == 0 else {
            let why = reason()
            unlinkat(folder, Self.temporary, 0)
            throw HistoryError(message: "cannot write \(name): \(why)")
        }
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        var rest = data[...]
        while !rest.isEmpty {
            let n = rest.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
            if n < 0 { if errno == EINTR { continue }; return false }
            rest = rest.dropFirst(n)
        }
        return true
    }

    // MARK: Events

    /// Oldest first. A line that cannot be read, such as one cut off by a power failure, is skipped.
    public func events(now: Date = Date()) throws -> [Event] {
        var list: [Event] = []
        for line in try read(Self.file, limit: maxBytes)?.split(separator: 0x0A) ?? [] {
            if let e = decode(Event.self, Data(line)) { list.merge(e) }
        }
        return list.filter { now.timeIntervalSince($0.time) < Self.maxAge }.sorted { $0.time < $1.time }
    }

    /// Adds one line. An event that is already there is written again in full, and `events` puts the two together.
    public func append(_ event: Event, now: Date = Date()) throws {
        var line = Data(json(Self.trimmed(event), pretty: false).utf8)
        line.append(0x0A)
        guard let fd = try file(Self.file, O_RDWR | O_CREAT | O_APPEND) else { throw HistoryError(message: "cannot create \(Self.file)") }
        defer { close(fd) }
        let before = size(fd)
        if before + line.count + 1 > maxBytes {
            var list = try events(now: now)
            list.merge(event)
            return try rewrite(list, limit: maxBytes / 2)
        }
        // A cut-off last line must not swallow this one.
        var last: UInt8 = 0x0A
        if before > 0, pread(fd, &last, 1, off_t(before - 1)) == 1, last != 0x0A { line.insert(0x0A, at: 0) }
        guard writeAll(fd, line) else {
            let why = reason()
            ftruncate(fd, off_t(before))
            throw HistoryError(message: "cannot write \(Self.file): \(why)")
        }
    }

    /// Drops what is too old and lines that newer ones replaced. Does nothing if there is nothing to drop.
    public func tidy(now: Date = Date()) throws {
        guard let data = try read(Self.file, limit: maxBytes + 1) else { return }
        let keep = try events(now: now)
        if data.count > maxBytes || data.split(separator: 0x0A).count != keep.count { try rewrite(keep, limit: maxBytes) }
    }

    /// Writes the newest events that fit.
    private func rewrite(_ events: [Event], limit: Int) throws {
        var lines: [Data] = [], total = 0
        for e in events.reversed() {
            let line = Data(json(Self.trimmed(e), pretty: false).utf8)
            total += line.count + 1
            if total > limit { break }
            lines.append(line)
        }
        try replace(Self.file, with: Data(lines.reversed().flatMap { $0 + [0x0A] }))
    }

    /// No single event may push out all the others.
    static func trimmed(_ event: Event) -> Event {
        var e = event
        // A log line can quote anything. Command lines were masked when they were read.
        e.unreadable = event.unreadable.prefix(3).flatMap { maskSecrets([$0]) }
        if json(e, pretty: false).utf8.count > maxLine {
            for i in e.ancestry.indices { e.ancestry[i].command = nil }
            e.candidates = nil
            e.ancestryNote = "The command lines were too long to keep."
        }
        return e
    }

    // MARK: Recorder

    /// One recorder at a time. The lock ends with the process that holds it, however it ends.
    public func lock() throws -> Bool {
        guard let fd = try file(Self.lockFile, O_RDWR | O_CREAT) else { throw HistoryError(message: "cannot create \(Self.lockFile)") }
        var wanted = flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
        guard fcntl(fd, F_SETLK, &wanted) == 0 else { close(fd); return false }
        lockDescriptor = fd
        return true
    }

    /// False once the lock file was deleted: another recorder could then start.
    public var holdsLock: Bool { var info = stat(); return lockDescriptor >= 0 && fstat(lockDescriptor, &info) == 0 && info.st_nlink == 1 }

    /// The process that holds the lock. Not for that process itself: closing the file here would release its lock.
    public var recorder: Int32? {
        guard let fd = try? file(Self.lockFile, O_RDWR) else { return nil }
        defer { close(fd) }
        var found = flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
        return fcntl(fd, F_GETLK, &found) == 0 && found.l_type != Int16(F_UNLCK) ? found.l_pid : nil
    }

    public var state: RecorderState? {
        get { (try? read(Self.stateFile, limit: 65536)).flatMap { $0 }.flatMap { decode(RecorderState.self, $0) } }
    }
    public func save(_ state: RecorderState) throws { try replace(Self.stateFile, with: Data(json(state, pretty: false).utf8)) }

    public var bytes: Int {
        guard let fd = try? file(Self.file, O_RDONLY) else { return 0 }
        defer { close(fd) }
        return size(fd)
    }

    /// Removes known files only, never whatever else is in the folder. Returns the names that were there.
    public func remove(events: Bool) -> [String] {
        ([Self.stateFile, Self.lockFile, Self.temporary] + (events ? [Self.file] : [])).filter { unlinkat(folder, $0, 0) == 0 }
    }
}

private func reason() -> String { String(cString: strerror(errno)) }
