import Foundation

/// A host-configured OCI registry origin in the same host + request-target
/// form that the proxy supplies for intercepted requests.
struct OCIRegistry: Hashable, Sendable {
    let host: String
    let port: Int?

    var authority: String {
        port.map { "\(host):\($0)" } ?? host
    }

    init?(_ url: String) {
        guard url.hasPrefix("https://") else { return nil }
        let authority = url.dropFirst("https://".count)
        guard !authority.isEmpty,
              !authority.contains(where: { "/?#@".contains($0) }) else { return nil }

        let hostPart: Substring
        let portPart: Substring?
        if let colon = authority.lastIndex(of: ":") {
            hostPart = authority[..<colon]
            portPart = authority[authority.index(after: colon)...]
        } else {
            hostPart = authority
            portPart = nil
        }

        let host = hostPart.lowercased()
        guard !host.isEmpty, Self.isValidHost(host) else { return nil }

        let port: Int?
        if let portPart {
            guard !portPart.isEmpty,
                  portPart.allSatisfy(\.isNumber),
                  let value = Int(portPart),
                  (1...65_535).contains(value) else { return nil }
            port = value
        } else {
            port = nil
        }

        self.host = host
        self.port = port
    }

    private static func isValidHost(_ host: String) -> Bool {
        host.utf8.count <= 253 && host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            guard !label.isEmpty, label.utf8.count <= 63,
                  label.first != "-", label.last != "-" else { return false }
            return label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
    }
}

/// Session consent for explicitly configured OCI registries.
final class OCIRegistryApprovalEngine: BaseApprovalEngine {
    override var name: String { "OCI" }
    override var activityGroup: EngineActivityGroup? { .containers }
    override var interceptInOpen: Set<String> { Set(registries.map(\.host)) }

    private struct Consent: Hashable {
        let registry: String
        let authorization: OCIRegistryAuthorization
        let headers: [ProxyApprovalHeader]
    }

    private static let repositoryPattern = #"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"#
    private static let digestPattern = #"sha256:[0-9a-f]{64}"#
    private static let referencePattern = #"(?:sha256:[0-9a-f]{64}|[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})"#
    private static let uploadPattern = #"[A-Za-z0-9._~-]{1,128}"#

    private static let versionRegex = regex(#"\A/v2/?\z"#)
    private static let tagsRegex = regex(#"\A/v2/(\#(repositoryPattern))/tags/list\z"#)
    private static let manifestsRegex = regex(#"\A/v2/(\#(repositoryPattern))/manifests/\#(referencePattern)\z"#)
    private static let blobsRegex = regex(#"\A/v2/(\#(repositoryPattern))/blobs/\#(digestPattern)\z"#)
    private static let uploadsStartRegex = regex(#"\A/v2/(\#(repositoryPattern))/blobs/uploads/\z"#)
    private static let uploadRegex = regex(#"\A/v2/(\#(repositoryPattern))/blobs/uploads/\#(uploadPattern)\z"#)

    private let registries: Set<OCIRegistry>
    private var approved: Set<Consent> = []

    init(registries: Set<OCIRegistry>) {
        self.registries = registries
    }

    override func evaluate(_ request: ProxyApprovalRequest) -> EngineEvaluation {
        guard let consent = consent(for: request) else { return .notApplicable }
        if approved.contains(consent) { return .approved }
        return .needsConsent(.presentation(ApprovalPromptPresentation(
            title: "OCI registry session",
            subtitle: consent.registry,
            warnings: [
                "Begin session allows pulling and pushing images to this registry until vzm exits. New registries, credentials, or unfamiliar headers require approval.",
            ],
            sections: ApprovalPromptSection.requestDetails(for: request),
            actions: [
                ApprovalPromptAction(id: .deny, label: "❌ Deny", keyboardShortcut: .cancelAction),
                ApprovalPromptAction(id: .approveEngine, label: "↪️ Begin session", keyboardShortcut: .optionReturn),
                ApprovalPromptAction(id: .approveOnce, label: "✅ Approve once", keyboardShortcut: .defaultAction),
            ]
        )))
    }

    override func onEngineApproved(_ request: ProxyApprovalRequest) {
        if let consent = consent(for: request) {
            approved.insert(consent)
        }
    }

    private func consent(for request: ProxyApprovalRequest) -> Consent? {
        let domain = request.domain.lowercased()
        guard request.type == "REQUEST",
              let registry = registries.first(where: {
                  $0.host == domain || $0.authority == domain
              }),
              let url = URLComponents(string: "https://\(request.url.trimmingCharacters(in: .whitespacesAndNewlines))"),
              url.host?.lowercased() == registry.host,
              url.port == nil || url.port == registry.port,
              url.user == nil,
              url.password == nil,
              url.fragment == nil,
              matches(method: request.method.uppercased(), url: url),
              let authorization = OCIRegistryApprovalHeaders.authorization(in: request)
        else { return nil }

        return Consent(
            registry: registry.authority,
            authorization: authorization,
            headers: OCIRegistryApprovalHeaders.requiringConsent(in: request, registry: registry)
        )
    }

    private func matches(method: String, url: URLComponents) -> Bool {
        let path = url.percentEncodedPath
        let hasQuery = url.query != nil

        if matches(Self.versionRegex, path, requiringRepository: false) {
            return method == "GET" && !hasQuery
        }
        if matches(Self.tagsRegex, path) {
            return method == "GET" && !hasQuery
        }
        if matches(Self.manifestsRegex, path) {
            return (method == "GET" || method == "HEAD" || method == "PUT") && !hasQuery
        }
        if matches(Self.blobsRegex, path) {
            return (method == "GET" || method == "HEAD") && !hasQuery
        }
        if matches(Self.uploadsStartRegex, path) {
            return method == "POST" && !hasQuery
        }
        if matches(Self.uploadRegex, path) {
            if method == "PATCH" && !hasQuery { return true }
            if method == "PUT" && isDigestCompletion(url) { return true }
            return false
        }
        return false
    }

    private func isDigestCompletion(_ url: URLComponents) -> Bool {
        guard let queryItems = url.queryItems,
              queryItems.count == 1,
              queryItems[0].name == "digest",
              let digest = queryItems[0].value else { return false }
        let range = NSRange(digest.startIndex..<digest.endIndex, in: digest)
        return Self.digestRegex.firstMatch(in: digest, range: range) != nil
    }

    private func matches(_ regex: NSRegularExpression, _ string: String, requiringRepository: Bool = true) -> Bool {
        let range = NSRange(string.startIndex..<string.endIndex, in: string)
        guard let match = regex.firstMatch(in: string, range: range) else { return false }
        guard requiringRepository, match.numberOfRanges > 1,
              let repositoryRange = Range(match.range(at: 1), in: string) else { return !requiringRepository }
        return string[repositoryRange].count <= 255
    }

    private static let digestRegex = regex(#"\A\#(digestPattern)\z"#)

    private static func regex(_ pattern: String) -> NSRegularExpression {
        try! NSRegularExpression(pattern: pattern)
    }
}
