import Foundation

enum ApprovalMode: Equatable, Sendable {
    case strict
    case open
    case auto
    case approveEverything(until: Date)
}

/// An actor-published value, also used by the UI without optimistic local edits.
struct ApprovalPolicy: Equatable, Sendable {
    let mode: ApprovalMode
    let allowSecrets: Bool
    let revision: String
    let endpoints: [String]
    let error: String?

    init(mode: ApprovalMode = .auto, allowSecrets: Bool = false, revision: String = "",
         endpoints: [String] = [], error: String? = nil) {
        self.mode = mode
        self.allowSecrets = allowSecrets
        self.revision = revision
        self.endpoints = endpoints
        self.error = error
    }
}
