import Foundation

/// A host-configured inference URL, in the same host + request-target form
/// that the proxy supplies for intercepted requests.
struct LLMEndpoint: Hashable, Sendable {
    let host: String
    let requestURL: String
    let protocolKind: ProtocolKind

    enum ProtocolKind: Hashable, Sendable {
        case openAI
        case anthropicMessages

        var authHeader: String {
            switch self {
            case .openAI: return "authorization"
            case .anthropicMessages: return "x-api-key"
            }
        }

        var secretLocation: ProxySecretLocation {
            switch self {
            case .openAI: return .authorizationHeader
            case .anthropicMessages: return .header
            }
        }
    }

    init?(_ url: String) {
        // Only literal HTTPS endpoints on the default port. Reject user info,
        // wildcards, fragments and ambiguous path encodings. Messages can opt
        // in to the exact ?beta=true variant as a separate route.
        let pattern = #"\Ahttps://[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?:/[A-Za-z0-9_-][A-Za-z0-9._~-]*)*/(?:responses|completions|messages(?:\?beta=true)?)\z"#
        guard url.range(of: pattern, options: .regularExpression) != nil else { return nil }
        let authorityAndPath = url.dropFirst("https://".count)
        guard let slash = authorityAndPath.firstIndex(of: "/") else { return nil }
        host = authorityAndPath[..<slash].lowercased()
        requestURL = host + authorityAndPath[slash...]
        protocolKind = requestURL.hasSuffix("/messages") || requestURL.hasSuffix("/messages?beta=true")
            ? .anthropicMessages : .openAI
    }
}

/// Session consent for explicitly configured LLM inference routes.
final class LLMApprovalEngine: BaseApprovalEngine {
    override var name: String { "LLM" }
    override var activityGroup: EngineActivityGroup? { .llm }
    override var interceptInOpen: Set<String> { Set(endpoints.map(\.host)) }

    private struct Consent: Hashable {
        let endpoint: LLMEndpoint
        let secret: String
        let headers: [ProxyApprovalHeader]
    }

    private let endpoints: Set<LLMEndpoint>
    private var approved: Set<Consent> = []

    init(endpoints: Set<LLMEndpoint>) {
        self.endpoints = endpoints
    }

    override func evaluate(_ request: ProxyApprovalRequest) -> EngineEvaluation {
        guard let consent = consent(for: request) else { return .notApplicable }
        if approved.contains(consent) { return .approved }
        return .needsConsent(.presentation(ApprovalPromptPresentation(
            title: "LLM session",
            subtitle: consent.endpoint.requestURL,
            warnings: [
                "Begin session allows changing prompts, models, and other request content to be sent to this endpoint with this secret until vzm exits. New endpoints, secrets, or unfamiliar headers require approval.",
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
        guard request.type == "REQUEST", request.method == "POST", request.body != nil,
              let endpoint = endpoints.first(where: { $0.host == request.domain && $0.requestURL == request.url }),
              let secret = LLMApprovalHeaders.secretName(in: request, authName: endpoint.protocolKind.authHeader),
              // Use the proxy's inspection, not the possibly truncated body preview.
              // The proxy deduplicates by secret name and location category, not by header.
              // Other headers using the same Messages key are covered by header consent.
              request.secrets == [.init(name: secret, location: endpoint.protocolKind.secretLocation)]
        else { return nil }
        let headers = LLMApprovalHeaders.requiringConsent(in: request, for: endpoint.protocolKind)
        return Consent(endpoint: endpoint, secret: secret, headers: headers)
    }
}
