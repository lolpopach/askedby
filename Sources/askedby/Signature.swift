import Foundation
import Security

private func requirement(_ text: String) -> SecRequirement {
    var r: SecRequirement?
    SecRequirementCreateWithString(text as CFString, [], &r)
    return r!
}
private let apple = requirement("anchor apple")
private let appStore = requirement("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists")
private let developerID = requirement("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists")

/// Remembers what it has checked: a program by its process, a file by its identity on disk.
final class Signatures {
    private var known: [String: String] = [:]

    private func remember(_ key: String, _ make: () -> String) -> String {
        if let old = known[key] { return old }
        if known.count >= 500 { known.removeAll() }
        let new = make()
        known[key] = new
        return new
    }

    /// Who signed the program in this running process. The kernel knows it by its code, not by its path.
    func of(_ p: Proc) -> String {
        guard let version = p.version else { return of(exited: p.path ?? "") }
        return remember("\(p.pid) \(version)") {
            var token = audit_token_t()
            token.val.5 = UInt32(bitPattern: p.pid); token.val.7 = UInt32(bitPattern: version)
            let data = withUnsafeBytes(of: &token) { Data($0) }
            var guest: SecCode?
            var status = SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: data] as CFDictionary, [], &guest)
            if let guest { status = SecCodeCheckValidity(guest, [], nil) }
            // Measured: replaced, or replaced by a link, and deleted (100000 + ENOENT).
            if status == errSecCSStaticCodeChanged || status == 100_002 { return "signature unknown: the file was replaced or deleted after this process started" }
            if status == errSecCSNoSuchCode || status == 100_003 { return "signature unknown: the process has ended or started another program since" }
            if status == errSecCSUnsigned { return "not signed" }
            guard status == errSecSuccess, let guest else { return "signature not valid (error \(status))" }
            var code: SecStaticCode?
            guard SecCodeCopyStaticCode(guest, [], &code) == errSecSuccess, let code else { return "signature could not be read" }
            return describe(code) { SecCodeCheckValidity(guest, [], $0) == errSecSuccess }
        }
    }

    /// Who signed the file that is at `path` now. It may not be the one that ran.
    func of(exited path: String) -> String {
        var info = stat()
        guard lstat(path, &info) == 0 else { return "signature unknown: the file is no longer there" }
        // The kernel logs paths without links. If there is one now, someone put it there later.
        guard hasNoLinks(path) else { return "signature unknown: the path leads through a link now" }
        guard info.st_mode & S_IFMT == S_IFREG else { return "signature unknown: there is something else at this path now" }
        let key = "\(path) \(info.st_dev) \(info.st_ino) \(info.st_size) \(info.st_mtimespec.tv_sec) \(info.st_mtimespec.tv_nsec) \(info.st_ctimespec.tv_sec) \(info.st_ctimespec.tv_nsec)"
        return remember(key) {
            var created: SecStaticCode?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &created) == errSecSuccess, let code = created else { return "signature could not be read" }
            let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
            let status = SecStaticCodeCheckValidity(code, flags, nil)
            let text = status == errSecCSUnsigned ? "not signed" : status != errSecSuccess ? "signature not valid (error \(status))"
                : describe(code) { SecStaticCodeCheckValidity(code, flags, $0) == errSecSuccess }
            guard hasNoLinks(path) else { return "signature unknown: the path leads through a link now" }
            return text + (isSealed(path) ? "" : ". This is the file that is there now, which may have changed since")
        }
    }

    private func hasNoLinks(_ path: String) -> Bool {
        guard let real = realpath(path, nil) else { return false }
        defer { free(real) }
        return Proc.same(String(cString: real), path)
    }

    /// On the system volume nothing can change without an update of macOS. These folders are there, wherever links lead.
    private func isSealed(_ path: String) -> Bool {
        guard ["/System/", "/usr/", "/bin/", "/sbin/"].contains(where: path.hasPrefix) else { return false }
        var fs = statfs()
        guard statfs(path, &fs) == 0, fs.f_flags & UInt32(MNT_RDONLY) != 0 else { return false }
        return withUnsafeBytes(of: fs.f_mntonname) { $0.prefix { $0 != 0 }.elementsEqual("/".utf8) }
    }

    private func describe(_ code: SecStaticCode, meets: (SecRequirement) -> Bool) -> String {
        if meets(apple) { return "signed by Apple" }
        var raw: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &raw)
        let info = raw as? [String: Any] ?? [:]
        if let f = info[kSecCodeInfoFlags as String] as? UInt32, f & 0x2 != 0 { return "ad hoc signature: no author, valid for this exact build only" }
        let leaf = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first
        let author = leaf.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "unknown author"
        if meets(developerID) { return "signed with \(author)" } // the summary reads "Developer ID Application: Name (TEAM)"
        if meets(appStore) { return "from the Mac App Store, team \(info[kSecCodeInfoTeamIdentifier as String] as? String ?? "unknown")" }
        return "signed with \(author), which is not a Developer ID"
    }
}
