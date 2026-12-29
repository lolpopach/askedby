// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "askedby",
    platforms: [.macOS(.v13)],
    targets: [
        // Pure: parsing, correlation, wording. No processes, no files, no clock.
        .target(name: "AskedbyCore", resources: [.embedInCode("services.json")]),
        // Everything that touches the machine.
        .executableTarget(name: "askedby", dependencies: ["AskedbyCore"]),
        .testTarget(name: "AskedbyCoreTests", dependencies: ["AskedbyCore"], resources: [.copy("Fixtures")]),
    ]
)
