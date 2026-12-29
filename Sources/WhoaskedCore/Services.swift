import Foundation

/// One permission. The data lives in services.json so that it can be extended without writing Swift.
public struct Service: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    /// Completes the sentence "The app can …". `{target}` is the app that would be controlled.
    public let allow: String
    /// Page under System Settings > Privacy & Security, or nil when it is not known.
    public let settings: String?

    public static let all: [Service] = try! JSONDecoder().decode([Service].self, from: Data(PackageResources.services_json))
    private static let byID = Dictionary(uniqueKeysWithValues: all.map { ($0.id, $0) })

    public static func find(_ id: String) -> Service? { byID[id] }
}
