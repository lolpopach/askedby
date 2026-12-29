import Foundation
import Testing
@testable import WhoaskedCore

@Suite struct Speed {
    /// `sh -c` with a whole script as its argument is common. The masking patterns must not choke on it.
    @Test(arguments: [String(repeating: "a1", count: 100_000), String(repeating: "echo hello; token ", count: 10_000), String(repeating: "x=", count: 100_000), String(repeating: "x", count: 999), String(repeating: "token", count: 199)])
    func longArgumentsAreMaskedQuickly(argument: String) {
        let start = Date()
        _ = maskSecrets(["sh", "-c", argument])
        let ms = Int(Date().timeIntervalSince(start) * 1000)
        print("masking \(argument.count) characters: \(ms) ms")
        #expect(ms < 50)
    }
}
