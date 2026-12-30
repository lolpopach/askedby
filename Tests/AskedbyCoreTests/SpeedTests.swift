import Foundation
import Testing
@testable import AskedbyCore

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

@Suite struct Floods {
    /// One program can cause thousands of requests per second. Time per line and memory have to stay the same, and what is given up is counted.
    @Test func requestsStayBounded() {
        let c = Correlator(limit: 2000), start = Date()
        for i in 0..<20_000 { promptLines(id: "614.\(i)").forEach { c.ingest(entry($0, at: Double(i) * 0.001, activity: UInt64(i + 1))) } }
        print("20,000 prompts: \(Int(Date().timeIntervalSince(start) * 1000)) ms")
        #expect(c.requests.count <= 2000 && c.dropped == 20_000 - c.requests.count)
        #expect(Date().timeIntervalSince(start) < 20)
        #expect(c.requests.last?.asker != nil)
    }

    @Test func networkBlocksStayBounded() {
        let c = Correlator()
        for i in 0..<20_000 {
            c.ingest(entry("Got local network blocked notification: pid: \(i + 2), uuid: U\(i), bundle_id: (null)", process: agent, thread: UInt64(i % 7)))
            c.ingest(entry("Found bundle ID: org.example.lan", process: agent, thread: UInt64(i % 7)))
        }
        #expect(c.blocks.count <= 500 && c.dropped == 20_000 - c.blocks.count)
    }

    /// Checks that never show anything are not a loss, except for someone who asked for them.
    @Test func finishedChecksAreNotCountedAsLost() {
        for wants in [false, true] {
            let c = Correlator(limit: 100, wantsChecks: wants)
            for i in 0..<1000 {
                c.ingest(entry("REQUEST_MSG: msgID=5.\(i), msg={\n\tservice=\"kTCCServiceCamera\"\n\tpreflight=true\n}", activity: UInt64(i + 1)))
                c.ingest(entry("REPLY_MSG: msg={\n\tauth_value=0 (0x0)\n\tauth_reason=5 (0x5)\n}", activity: UInt64(i + 1)))
            }
            #expect(wants ? c.dropped > 800 : c.dropped == 0)
        }
    }
}
