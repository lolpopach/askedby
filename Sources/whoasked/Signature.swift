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

/// Who signed the file that is at `path` now. Checks the executable, not the other files in its bundle.
func signature(of path: String) -> String {
    let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
    var created: SecStaticCode?
    guard FileManager.default.fileExists(atPath: path) else { return "signature unknown: the file is no longer there" }
    guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &created) == errSecSuccess, let code = created else { return "signature could not be read" }
    let status = SecStaticCodeCheckValidity(code, flags, nil)
    if status == errSecCSUnsigned { return "not signed" }
    guard status == errSecSuccess else { return "signature not valid (error \(status))" }

    // The file has just been checked, so the rest only looks at the certificates.
    let basic = SecCSFlags(rawValue: kSecCSDoNotValidateResources | kSecCSDoNotValidateExecutable)
    func meets(_ r: SecRequirement) -> Bool { SecStaticCodeCheckValidity(code, basic, r) == errSecSuccess }
    if meets(apple) { return "signed by Apple, part of macOS" }
    var raw: CFDictionary?
    SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &raw)
    let info = raw as? [String: Any] ?? [:]
    if let f = info[kSecCodeInfoFlags as String] as? UInt32, f & 0x2 != 0 {
        return "ad hoc signature: no author, and the permission is tied to this exact build"
    }
    let leaf = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first
    let author = leaf.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "unknown author"
    if meets(developerID) { return "signed with \(author)" } // the summary reads "Developer ID Application: Name (TEAM)"
    if meets(appStore) { return "from the Mac App Store, team \(info[kSecCodeInfoTeamIdentifier as String] as? String ?? "unknown")" }
    return "signed with \(author), which is not a Developer ID"
}
