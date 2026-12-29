import Foundation

/// Makes text from other programs safe to print: control characters (terminal escapes), and invisible or
/// direction-changing characters (which can make a path look like another path) become visible `\u{..}`.
public func printable(_ text: String) -> String {
    escapeUnsafe(text) { "\\u{\(String($0.value, radix: 16))}" }
}

func escapeUnsafe(_ text: String, except allowed: Unicode.Scalar? = nil, _ escape: (Unicode.Scalar) -> String) -> String {
    var out = String.UnicodeScalarView()
    for s in text.unicodeScalars {
        switch s.value {
        case 0...0x1F, 0x7F...0x9F, 0xAD, 0x061C, 0x180E, 0x200B...0x200F, 0x2028...0x202E, 0x2060...0x206F,
             0xFEFF, 0xFFF9...0xFFFB, 0xE0000...0xE007F:
            if s == allowed { out.append(s) } else { out.append(contentsOf: escape(s).unicodeScalars) }
        default:
            out.append(s)
        }
    }
    return String(out)
}

private let secretWord = "(?:token|secret|passw(?:or)?d|passphrase|pwd|api[-_]?key|access[-_]?key|private[-_]?key|auth(?!or)|bearer|credential|cookie|session[-_]?id)"

private func regex(_ pattern: String) -> NSRegularExpression {
    try! NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
}

private let secretFlag = regex("^--?[\\w.-]*\(secretWord)[\\w.-]*$")
/// Each pattern keeps group 1 and masks the rest of the match.
private let secretPatterns = [
    // Authorization: Bearer x / Cookie: x
    regex("((?:authorization|cookie|x-[\\w-]*(?:key|token))\\s*:\\s*)[^'\"]+"),
    // --token=x, TOKEN=x, password: x, ?token=x&
    // The look-behind lets a match start only at the start of a word. Without it a long word takes seconds.
    regex("((?<![\\w.-])[\\w.-]*\(secretWord)[\\w.-]*\\s*[=:]\\s*)(?:\"[^\"]*\"|'[^']*'|[^\\s&'\"]+)"),
    // --token x inside one string, as in sh -c "tool --token x"
    regex("((?<![\\w.-])--?[\\w.-]*\(secretWord)[\\w.-]*\\s+)(?:\"[^\"]*\"|'[^']*'|[^\\s'\"-][^\\s'\"]*)"),
    // https://user:password@host
    regex("(://)[^/\\s@]+(?=@)"),
    // Well-known key shapes
    regex("()\\b(?:(?:sk|pk|rk)[-_][\\w-]{8,}|gh[pousr]_\\w{8,}|github_pat_\\w+|glpat-[\\w-]+|xox[a-z]-[\\w-]+|npm_\\w{8,}|hf_\\w{8,}|AKIA\\w{8,}|AIza[\\w-]{8,}|eyJ[\\w-]+\\.[\\w-]+\\.?[\\w-]*)"),
    // Any long run of letters and digits that is not part of a path
    regex("()(?<![\\w/+.=-])(?=[\\w+=-]*\\d)(?=[\\w+=-]*[a-z])[\\w+=-]{32,}"),
]

/// Whole scripts are passed as arguments, and matching patterns against them is slow. Cuts at a space,
/// so that no half of a secret is left that the patterns would not recognise.
private func cut(_ arg: String, to limit: Int = 1000) -> String {
    guard arg.utf8.count > limit else { return arg }
    let head = arg.prefix(limit)
    return head.lastIndex(where: \.isWhitespace).map { head[..<$0] + " …" } ?? "…"
}

/// Hides values in a command line that look like secrets. Best effort: it prefers hiding too much.
public func maskSecrets(_ arguments: [String]) -> [String] {
    let args = arguments.prefix(100).map { cut($0) }
    var hideNext = false
    let program = args.first.map { ($0 as NSString).lastPathComponent } ?? ""
    return args.enumerated().map { index, arg in
        if hideNext {
            hideNext = false
            if !arg.hasPrefix("-") { return "***" }
        }
        if index == 0 { return maskPatterns(arg) } // programs such as npm put their whole command line here
        let whole = NSRange(arg.startIndex..., in: arg)
        if secretFlag.firstMatch(in: arg, range: whole) != nil { hideNext = true; return arg }
        if program == "sshpass", arg == "-p" { hideNext = true; return arg }
        if program == "curl", ["-u", "--user", "-b"].contains(arg) { hideNext = true; return arg }
        if program.hasPrefix("mysql") || program.hasPrefix("mariadb") || program == "sshpass",
           arg.hasPrefix("-p"), arg.count > 2 { return "-p***" }
        return maskPatterns(arg)
    }
}

private func maskPatterns(_ arg: String) -> String {
    secretPatterns.reduce(arg) { text, pattern in
        pattern.stringByReplacingMatches(in: text, range: NSRange(text.startIndex..., in: text), withTemplate: "$1***")
    }
}

/// A command line a person can read: quoted where needed and shortened.
public func commandLine(_ args: [String], limit: Int = 160) -> String {
    let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./-_*~")
    let text = args.map { arg in
        !arg.isEmpty && arg.unicodeScalars.allSatisfy(safe.contains) ? arg : "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }.joined(separator: " ")
    return text.count > limit ? text.prefix(limit - 1) + "…" : text
}

/// Words that macOS itself writes in these lines. They show the format and give nobody away.
private let formatWords = Set("""
    Sub Resp Obj TCCDProcess REQUEST_MSG REPLY_MSG AttributionChain ReqResult Auth Right Unknown Denied Allowed Limited None \
    Service Policy System User Set Consent promptType DB Action Handling Delaying Prompting access request prompt to for from by \
    indirect object does not allow prompting returning denied recording msg true false yes no null private error function preflight \
    TCCAccessRequest TCCAccessRequestIndirect Got local network blocked notification pid uuid bundle_id Found Failed find bundle ID ignoring
    """.split(whereSeparator: \.isWhitespace).map(String.init))

/// Rewrites a log line so that it shows its shape and nothing else: words that macOS did not write become
/// `x` and longer numbers `0`. Keys in front of "=" stay, because a new one is what a bug report is about.
public func redact(_ message: String) -> String {
    let fixed = regex("^(?:AUTHREQ_[A-Z_]+|kTCCService\\w*|\\d{1,2})$")
    let key = regex("^[a-z]+(?:ID|Value|Reason|Version|_[a-z]+)*$")
    let words = regex("[\\p{L}\\p{N}\\p{M}_]+")
    let text = message as NSString
    var out = "", end = 0
    for match in words.matches(in: message, range: NSRange(location: 0, length: text.length)) {
        let word = text.substring(with: match.range)
        let whole = NSRange(location: 0, length: match.range.length)
        out += text.substring(with: NSRange(location: end, length: match.range.location - end))
        end = match.range.location + match.range.length
        let isKey = end < text.length && text.character(at: end) == 0x3D && key.firstMatch(in: word, range: whole) != nil // "="
        if isKey || formatWords.contains(word) || fixed.firstMatch(in: word, range: whole) != nil { out += word }
        else { out += word.allSatisfy(\.isNumber) ? "0" : "x" }
    }
    return printable(out + text.substring(from: end))
}
