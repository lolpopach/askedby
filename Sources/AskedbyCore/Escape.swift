import Foundation

/// Makes text from other programs safe to print: control characters (terminal escapes), and invisible or
/// direction-changing characters (which can make a path look like another path) become visible `\u{..}`.
public func printable(_ text: String) -> String {
    escapeUnsafe(text) { "\\u{\(String($0.value, radix: 16))}" }
}

func escapeUnsafe(_ text: String, except allowed: Unicode.Scalar? = nil, _ escape: (Unicode.Scalar) -> String) -> String {
    if text.utf8.allSatisfy({ (0x20..<0x7F).contains($0) }) { return text }
    var out = String.UnicodeScalarView()
    for s in text.unicodeScalars {
        if s == allowed || !looksLikeNothing(s) { out.append(s) } else { out.append(contentsOf: escape(s).unicodeScalars) }
    }
    return String(out)
}

/// Controls, and characters that show as nothing or as a plain space.
private func looksLikeNothing(_ s: Unicode.Scalar) -> Bool {
    if s == " " { return false }
    let p = s.properties
    switch p.generalCategory {
    case .control, .format, .spaceSeparator, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: return true
    default: return p.isDefaultIgnorableCodePoint || s.value == 0x2800 // empty Braille pattern
    }
}

/// Says when a name is written with letters that look like others, for example a Cyrillic "а" in "Sаfari".
public func lookAlikes(in name: String) -> String? {
    func isLatin(_ s: Unicode.Scalar) -> Bool { s.properties.isAlphabetic && (s.value < 0x250 || (0x1E00...0x1EFF).contains(s.value)) }
    let foreign = [("Greek", 0x370...0x3FF), ("Cyrillic", 0x400...0x52F), ("Armenian", 0x530...0x58F), ("Cherokee", 0x13A0...0x13FF), ("Lisu", 0xA4D0...0xA4FF)]
    // The Greek and Cyrillic letters that most fonts draw like Latin ones.
    let twins = Set("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧοανικρυАВЕКМНОРСТУХѕаеорсухіјһԁԛԝЅІЈҮүӏ".unicodeScalars)
    for word in name.unicodeScalars.split(whereSeparator: { !$0.properties.isAlphabetic }) {
        // Bold, fullwidth and circled variants of plain letters.
        if word.contains(where: { $0.value > 0x7F && String($0).precomposedStringWithCompatibilityMapping.unicodeScalars.allSatisfy { $0.isASCII } }) { return "styled look-alikes of plain letters" }
        for (script, range) in foreign where word.contains(where: { range.contains(Int($0.value)) }) {
            if word.contains(where: isLatin) { return "Latin and \(script) letters in one word" }
            if word.allSatisfy(twins.contains) { return "\(script) letters that look like Latin ones" }
        }
    }
    return nil
}

private let secretWord = "(?:token|secret|passw(?:or)?d|passphrase|pwd|api[-_]?key|access[-_]?key|private[-_]?key|auth(?!or)|bearer|credential|cookie|session[-_]?id|(?:pass|key)(?![a-z])|(?<![a-z])pw(?![a-z]))"

private func regex(_ pattern: String) -> NSRegularExpression {
    try! NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
}

private let secretFlag = regex("^--?[\\w.-]*\(secretWord)[\\w.-]*$")
/// Each pattern keeps group 1 and masks the rest of the match.
private let secretPatterns = [
    // A private key, up to the end
    regex("(-----BEGIN[A-Z ]*)[\\s\\S]+"),
    // Authorization: Digest username="x", response="y" / Cookie: x. Everything after it, because the forms are endless.
    regex("((?:authorization|cookie|x-[\\w-]*(?:key|token|auth))\\s*:\\s*)[\\s\\S]+"),
    // {"password":"x"}, {'password':'x'}, {\"password\":\"x\"}, ["--password","x"]
    regex("([\"'][\\w.-]*\(secretWord)[\\w.-]*\\\\*[\"']\\s*[:,]\\s*)(?:\"(?:[^\"\\\\]|\\\\.)*\"?|'(?:[^'\\\\]|\\\\.)*'?|\\\\+\"[^\"]*\"?|[^\\s,}\\]]+)"),
    regex("(\\b(?:bearer|basic)\\s+)[^\\s'\"]{6,}"),
    // The short options below, in the command of sh -c
    regex("(\\b(?:sshpass|docker|podman|mysql|mysqldump|mysqladmin|mariadb|7za?|7zz)\\s(?:[^|;&]*?\\s)?-p)\\s*[^\\s'\"]+"),
    regex("(\\bredis-cli\\s(?:[^|;&]*?\\s)?-a|\\bcurl\\s(?:[^|;&]*?\\s)?-[uUb]|\\bldapsearch\\s(?:[^|;&]*?\\s)?-w|\\b(?:un)?zip\\s(?:[^|;&]*?\\s)?-P|\\bopenssl\\s(?:[^|;&]*?\\s)?-(?:pass(?:in|out)?|[kK]))\\s*[^\\s'\"]+"),
    // --token=x, TOKEN=x, password: x, ?token=x&
    // The look-behind lets a match start only at the start of a word. Without it a long word takes seconds.
    regex("((?<![\\w.-])[\\w.-]*\(secretWord)[\\w.-]*\\s*[=:]\\s*)(?:\"[^\"]*\"|'[^']*'|[^\\s&'\"]+)"),
    // --token x inside one string, as in sh -c "tool --token x"
    regex("((?<![\\w.-])--?[\\w.-]*\(secretWord)[\\w.-]*\\s+)(?:\"[^\"]*\"|'[^']*'|[^\\s'\"]+)"),
    // https://user:p@ssword@host
    regex("(://)[^/\\s]+(?=@)"),
    // Slack, Discord and others put the secret into the path
    regex("((?:hooks|webhooks?)[\\w.-]*/)[^\\s'\"]+"),
    // Well-known key shapes
    regex("()\\b(?:(?:sk|pk|rk)[-_][\\w-]{8,}|gh[pousr]_\\w{8,}|github_pat_\\w+|glpat-[\\w-]+|xox[a-z]-[\\w-]+|npm_\\w{8,}|hf_\\w{8,}|A(?:KIA|SIA|GPA|IDA|ROA)\\w{8,}|SG\\.[\\w.-]{8,}|whsec_[\\w+/=-]+|ya29\\.[\\w.-]+|AIza[\\w-]{8,}|eyJ[\\w-]+\\.[\\w-]+\\.?[\\w-]*)"),
    // Any long run of letters and digits that is not part of a path
    regex("()(?<![\\w/+.=-])(?=[\\w+=-]*\\d)(?=[\\w+=-]*[a-z])[\\w+=-]{32,}"),
    // The same with slashes, as in AWS secret keys: exactly 40 characters, not starting like a path
    regex("()(?<![\\w/+.=~-])(?=[\\w+/]*\\d)(?=[\\w+/]*[a-z])[\\w+][\\w+/]{39}(?![\\w+/.=-])"),
    // Base64 of any length with both + or = and a slash, which a path hardly has
    regex("()(?<![\\w/+.=~-])(?=[\\w+/]*[+=])(?=[\\w+/]*/)(?=[\\w+/]*\\d)[\\w+][\\w+/]{23,}={0,2}"),
]

/// Whole scripts are passed as arguments, and matching patterns against them is slow. Cuts at a space,
/// so that no half of a secret is left that the patterns would not recognise.
private func cut(_ arg: String, to limit: Int = 1000) -> String {
    guard arg.utf8.count > limit else { return arg }
    let head = arg.prefix(limit)
    return head.lastIndex(where: \.isWhitespace).map { head[..<$0] + " …" } ?? "…"
}

/// Programs whose short options carry a password.
private let shortSecrets: [String: [String]] = ["sshpass": ["-p"], "docker": ["-p"], "podman": ["-p"], "redis-cli": ["-a"], "curl": ["-u", "--user", "--proxy-user", "-U", "-b"],
                                                "wget": ["--password"], "mysql": ["-p"], "mysqldump": ["-p"], "mysqladmin": ["-p"], "mariadb": ["-p"], "ldapsearch": ["-w"], "smbclient": ["-U"],
                                                "7z": ["-p"], "7za": ["-p"], "7zz": ["-p"], "zip": ["-P"], "unzip": ["-P"], "openssl": ["-pass", "-passin", "-passout", "-k", "-K"]]

/// Hides values in a command line that look like secrets. Best effort: it prefers hiding too much.
public func maskSecrets(_ arguments: [String]) -> [String] {
    let args = arguments.prefix(100).map { cut($0) }
    var hideNext = false
    let program = args.first.map { ($0 as NSString).lastPathComponent } ?? ""
    let short = shortSecrets[program] ?? []
    return args.enumerated().map { index, arg in
        if hideNext { hideNext = false; return "***" }
        if index == 0 { return maskPatterns(arg) } // programs such as npm put their whole command line here
        let whole = NSRange(arg.startIndex..., in: arg)
        if secretFlag.firstMatch(in: arg, range: whole) != nil { hideNext = true; return arg }
        for option in short {
            // mysql -p alone asks for the password instead of taking the next argument
            if arg == option { hideNext = !program.hasPrefix("m"); return arg }
            if arg.hasPrefix(option), option.count == 2 || arg.dropFirst(option.count).first == "=" { return option + (option.count == 2 ? "" : "=") + "***" }
        }
        let masked = maskPatterns(arg)
        // The start of a key whose rest is the next argument
        if keyStart.firstMatch(in: arg, range: whole) != nil { hideNext = true; return "***" }
        return masked
    }
}
private let keyStart = regex("^(?:sk-|gh[pousr]_|github_pat_|glpat-|npm_|hf_|AKIA|ASIA|SG\\.|whsec_|xox[a-z]-)$")

/// What the history keeps of a command line: the program, the script it runs and well-known subcommands. Everything else
/// becomes `…`, because no list of secret shapes is ever complete.
public func summarize(_ arguments: [String], program path: String?) -> [String] {
    guard let title = arguments.first else { return [] }
    // npm and others replace their command line with one text. It is cut like the rest.
    let isTitle = arguments.dropFirst().allSatisfy(\.isEmpty) && title.contains(" ") && !title.hasPrefix("/")
    let words = isTitle ? title.split(separator: " ").map(String.init) : arguments.filter { !$0.isEmpty }
    let name = ((path ?? words.first ?? "") as NSString).lastPathComponent.lowercased()
    let runsScripts = isInterpreter(name)
    // argv[0] is free text. The kernel knows the program, and of a title only names known to be harmless stay.
    let isKnown = ["npm", "npx", "pnpm", "yarn", "bun", "corepack"].contains(words.first)
    var out = [isTitle ? (isKnown ? words[0] : "…") : path.map { ($0 as NSString).lastPathComponent } ?? "…"], mayBeCommand = true, scriptSeen = !runsScripts || isTitle
    for word in words.dropFirst().prefix(30) {
        if !scriptSeen, isScript(word) {
            out.append(maskPatterns(word)); scriptSeen = true; mayBeCommand = true
        } else if !scriptSeen, isHarmless(option: word) {
            if out.last != "…" { out.append("…") }
        } else if mayBeCommand, subcommands.contains(word) { out.append(word) }
        else {
            // After `-c`, `-e` and unknown options the next word can be anything.
            mayBeCommand = false; scriptSeen = true
            if out.last != "…" { out.append("…") }
        }
    }
    if words.count > 31, out.last != "…" { out.append("…") }
    return isTitle ? [out.joined(separator: " ")] : out
}

private let subcommands = Set("""
    add apply audit build bundle check ci clean clone commit compile create deploy destroy dev diff doctor down exec fetch generate get \
    import info init inspect install lint list login logout logs migrate new outdated pack plan plugin preview publish pull push rebuild remove \
    release restart restore run run-script search serve server shell show start status stop sync test tool uninstall up update upgrade validate version view watch
    """.split(whereSeparator: \.isWhitespace).map(String.init))

public func isInterpreter(_ name: String) -> Bool {
    let base = name.lowercased().prefix { $0.isLetter || $0 == "-" }
    return ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "python", "pythonw", "node", "nodejs", "bun", "deno", "ruby", "irb", "perl", "php", "lua", "osascript", "java",
            "tclsh", "wish", "expect", "awk", "swift", "rscript", "julia", "pwsh"].contains(String(base))
}

private let scriptName = regex("^[\\w@%+,. ()/~-]{1,300}\\.(?:js|mjs|cjs|ts|mts|tsx|py|rb|sh|zsh|bash|fish|pl|php|lua|swift|jar|scpt|applescript|command|tcl|r|jl|ps1)$")
/// Options of interpreters that take no value, so that the script can still follow.
private func isHarmless(option: String) -> Bool {
    option.hasPrefix("--") ? option.contains("=") || ["--no-warnings", "--enable-source-maps", "--expose-gc", "--login", "--norc", "--noprofile", "--posix"].contains(option)
        : option.hasPrefix("-") && option.count > 1 && option.dropFirst().allSatisfy("uBSsOlxwI".contains)
}

private func isScript(_ word: String) -> Bool {
    guard !word.hasPrefix("-"), !word.contains(" ") || word.contains("/") else { return false }
    if scriptName.firstMatch(in: word, range: NSRange(word.startIndex..., in: word)) != nil { return true }
    // `node /opt/homebrew/bin/npm install`: a program without an ending, in a folder for programs
    return word.hasPrefix("/") && word.count < 300 && word.contains("/bin/") && !word.contains(where: { $0 == "=" || $0 == ":" || $0.isWhitespace })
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
        arg == "…" || !arg.isEmpty && arg.unicodeScalars.allSatisfy(safe.contains) ? arg : "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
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
