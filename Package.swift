// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "whoasked",
    platforms: [.macOS(.v13)],
    targets: [
        // Pure: parsing, correlation, wording. No processes, no files, no clock.
        .target(name: "WhoaskedCore", resources: [.embedInCode("services.json")]),
        // Everything that touches the machine.
        .executableTarget(name: "whoasked", dependencies: ["WhoaskedCore"]),
        .testTarget(name: "WhoaskedCoreTests", dependencies: ["WhoaskedCore"], resources: [.copy("Fixtures")]),
    ]
)
