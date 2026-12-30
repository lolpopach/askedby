import Darwin
import Foundation

public struct HistoryError: Error { public let message: String }

/// What the recorder tells the other commands.
public struct RecorderState: Codable, Equatable, Sendable {
    public var version: String
    /// The recorder has been listening since then. macOS can still lose lines without saying so.
    public var recordingSince: Date?
    /// The last time a test line that the recorder wrote to the log came back.
    public var checkedAt: Date?
    public var error: String?
    /// The recorder gave up this many requests and blocks because there were too many at once.
    public var dropped: Int?
    public init(version: String) { self.version = version }
}

/// A folder that only its owner can read, with one JSON event per line. Only the process that holds the lock writes.
/// Every file is opened relative to the folder and without following links.
public final class History {
    public static let maxBytes = 2_000_000, maxAge: TimeInterval = 30 * 86400
    /// Blocked local traffic is frequent and must not push out the prompts.
    static let maxBlocks = 200
    static let maxLine = 64_000, maxForeign = 64_000_000
    static let file = "history.ndjson", temporary = "history.tmp", lockFile = "recorder.lock", stateFile = "recorder.json"

    private let folder: Int32, path: String
    private let maxBytes: Int
    private var lockDescriptor: Int32 = -1

    /// `parent` has to exist. Returns nil if the folder does not exist and `create` is false.
    public init?(parent: String, name: String = "askedby", create: Bool, maxBytes: Int = History.maxBytes) throws {
        self.maxBytes = maxBytes
        path = "\(parent)/\(name)"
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
    private func replace(_ name: String, with data: Data, sync: Bool = true) throws {
        guard unlinkat(folder, Self.temporary, 0) == 0 || errno == ENOENT else { throw HistoryError(message: "cannot remove \(Self.temporary): \(reason())") }
        guard let fd = try file(Self.temporary, O_WRONLY | O_CREAT | O_EXCL) else { throw HistoryError(message: "cannot create \(Self.temporary)") }
        defer { close(fd) }
        guard writeAll(fd, data), !sync || fsync(fd) == 0, renameat(folder, Self.temporary, folder, name) == 0 else {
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

    /// What a line in the file is.
    private enum Item {
        /// `raw` as long as one line says it all: it may hold fields of a newer version.
        case event(Event, raw: Data?)
        /// A kind of event that only a newer version knows.
        case foreign(Data)
    }

    /// In the order of the file, each event once. A line that is not JSON, such as one cut off by a power failure, is left out.
    private func items() throws -> (items: [Item], lines: Int) {
        var list = EventList(), order: [(at: Int?, raw: Data, event: Event?)] = [], lines = 0, count: [Int: Int] = [:]
        // The recorder never writes more than `maxBytes`. The rest of the limit is for a file that something else has added to.
        for line in try read(Self.file, limit: maxBytes + Self.maxForeign)?.split(separator: 0x0A) ?? [] {
            lines += 1
            if line.count > Self.maxLine { continue }
            let raw = Data(line)
            if let e = decode(Event.self, raw) {
                guard e.obeysTheRule else { continue }
                guard let at = list.place(e).at else { continue }
                count[at, default: 0] += 1
                if count[at] == 1 { order.append((at, raw, e)) }
            } else if let o = try? JSONSerialization.jsonObject(with: raw) as? [String: Any], let kind = o["kind"] as? String, Event.Kind(rawValue: kind) == nil {
                order.append((nil, raw, nil))
            }
        }
        return (order.compactMap { o in
            guard let at = o.at else { return .foreign(o.raw) }
            return list.slots[at].map { .event($0, raw: count[at] == 1 && $0 == o.event ? o.raw : nil) }
        }, lines)
    }

    /// Oldest first. Hides what is too old, but deletes nothing: the clock may be wrong.
    public func events(now: Date = Date()) throws -> [Event] {
        try items().items.compactMap { if case .event(let e, _) = $0 { return e } else { return nil } }
            .filter { now.timeIntervalSince($0.time) < Self.maxAge }.sorted { $0.time < $1.time }
    }

    /// Adds one line. An event that is already there is written again in full, and `events` puts the two together.
    public func append(_ event: Event) throws {
        try requireLock()
        var line = Data(json(event.trimmed(to: Self.maxLine), pretty: false).utf8)
        line.append(0x0A)
        guard let fd = try file(Self.file, O_RDWR | O_CREAT | O_APPEND) else { throw HistoryError(message: "cannot create \(Self.file)") }
        defer { close(fd) }
        let before = size(fd)
        // A cut-off last line must not swallow this one.
        var last: UInt8 = 0x0A
        if before > 0, pread(fd, &last, 1, off_t(before - 1)) == 1, last != 0x0A { line.insert(0x0A, at: 0) }
        guard writeAll(fd, line) else {
            let why = reason()
            ftruncate(fd, off_t(before))
            throw HistoryError(message: "cannot write \(Self.file): \(why)")
        }
        if before + line.count > maxBytes { try rewrite(items().items, limit: maxBytes / 2) }
    }

    /// Joins lines about the same event. `dropOld` also deletes what is older than `maxAge`: only for a caller that trusts the clock.
    public func tidy(dropOld: Bool, now: Date = Date()) throws {
        try requireLock()
        var (all, lines) = try items()
        if dropOld { all.removeAll { if case .event(let e, _) = $0 { return now.timeIntervalSince(e.time) >= Self.maxAge } else { return false } } }
        if bytes > maxBytes || lines != all.count { try rewrite(all, limit: maxBytes) }
    }

    /// Writes the newest events that fit.
    private func rewrite(_ items: [Item], limit: Int) throws {
        var lines: [Data] = [], total = 0, blocks = 0
        for item in items.reversed() {
            let line: Data
            switch item {
            case .foreign(let raw): line = raw
            case .event(let e, let raw):
                if e.kind == .localNetwork { blocks += 1; if blocks > Self.maxBlocks { continue } }
                line = raw ?? Data(json(e.trimmed(to: Self.maxLine), pretty: false).utf8)
            }
            if line.count > Self.maxLine { continue } // one huge line must not push out all others
            total += line.count + 1
            if total > limit { break }
            lines.append(line)
        }
        try replace(Self.file, with: Data(lines.reversed().flatMap { $0 + [0x0A] }))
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

    /// False once the lock file or the folder was deleted or replaced: another recorder could then be writing.
    public var holdsLock: Bool {
        var mine = stat(), there = stat()
        guard lockDescriptor >= 0, fstat(lockDescriptor, &mine) == 0, fstatat(folder, Self.lockFile, &there, AT_SYMLINK_NOFOLLOW) == 0,
              mine.st_dev == there.st_dev, mine.st_ino == there.st_ino else { return false }
        return fstat(folder, &mine) == 0 && lstat(path, &there) == 0 && mine.st_dev == there.st_dev && mine.st_ino == there.st_ino
    }

    private func requireLock() throws { if !holdsLock { throw HistoryError(message: "this recorder no longer owns the history folder") } }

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
    public func save(_ state: RecorderState) throws {
        try requireLock()
        try replace(Self.stateFile, with: Data(json(state, pretty: false).utf8), sync: false)
    }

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
