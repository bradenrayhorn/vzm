import XCTest
@testable import vzm

@ApprovalExecutor
final class LLMApprovalTests: XCTestCase {
    private let chat = LLMEndpoint("https://api.deepinfra.com/v1/openai/chat/completions")!
    private let responses = LLMEndpoint("https://api.deepinfra.com/v1/openai/responses")!
    private let router = LLMEndpoint("https://router.example.com/prefix/chat/completions")!

    private func request(_ endpoint: LLMEndpoint, secret: String = "MODEL_API_KEY") -> ProxyApprovalRequest {
        ProxyApprovalRequest(
            id: UUID().uuidString, type: "REQUEST", domain: endpoint.host, method: "POST", url: endpoint.requestURL,
            headers: [
                .init(name: "Content-Type", value: "application/json"),
                .init(name: "Content-Length", value: "123"),
                .init(name: "Authorization", value: "Bearer {vzm:\(secret)}"),
            ],
            body: .init(text: #"{"model":"example","stream":true}"#, warning: ""),
            secrets: [.init(name: secret, location: .authorizationHeader)]
        )
    }

    func testEndpointConfigurationIsLiteral() {
        XCTAssertEqual(
            LLMEndpoint("https://BEDROCK-MANTLE.us-east-1.api.aws/v1/responses")?.requestURL,
            "bedrock-mantle.us-east-1.api.aws/v1/responses"
        )
        XCTAssertNotNil(LLMEndpoint("https://router.example.com/completions"))
        for url in [
            "http://example.com/v1/responses", "https://*.example.com/v1/responses",
            "https://example.com:8443/v1/responses", "https://user@example.com/v1/responses",
            "https://example.com/v1/responses?", "https://example.com/v1/responses#",
            "https://example.com/v1/../responses", "https://example.com/v1/%2f/responses",
            "https://example.com/v1/responses/", "https://example.com/v1/models",
            "https://example.com/v1/messages?beta=false", "https://example.com/v1/messages?beta=true&extra=1",
        ] {
            XCTAssertNil(LLMEndpoint(url), url)
        }
    }

    func testMessagesOnCustomRouterUsesOnlyMessagesAuthAndHeaderRules() {
        let endpoint = LLMEndpoint("https://router.example.com/v1/messages?beta=true")!
        let engine = LLMApprovalEngine(endpoints: [endpoint, router])
        var messages = request(endpoint)
        messages.headers[2] = .init(name: "X-Api-Key", value: "{vzm:MODEL_API_KEY}")
        messages.secrets[0].location = .header
        engine.onEngineApproved(messages)
        messages.headers.append(.init(name: "Anthropic-Version", value: "2023-06-01"))
        if case .approved = engine.evaluate(messages) {} else { XCTFail("Expected Messages approval") }
        messages.secrets[0].location = .authorizationHeader
        if case .notApplicable = engine.evaluate(messages) {} else { XCTFail("Unexpected secret location match") }
        var completions = request(router)
        engine.onEngineApproved(completions)
        completions.headers.append(.init(name: "Anthropic-Version", value: "2023-06-01"))
        if case .needsConsent = engine.evaluate(completions) {} else { XCTFail("Messages headers must not be masked on other routes") }
    }

    func testAffinityHeadersOnlyIgnoreUUIDs() {
        let engine = LLMApprovalEngine(endpoints: [router])
        let initial = request(router)
        engine.onEngineApproved(initial)
        for name in ["X-Session-Id", "session_id", "X-Client-Request-Id", "X-Session-Affinity"] {
            var followup = initial
            followup.headers.append(.init(name: name, value: "01901234-1234-7123-8123-123456789ABC"))
            if case .approved = engine.evaluate(followup) {} else { XCTFail("Expected UUID recognition for \(name)") }
            followup.headers[followup.headers.count - 1].value = "arbitrary-data"
            if case .needsConsent = engine.evaluate(followup) {} else { XCTFail("Expected consent for non-UUID \(name)") }
        }
    }

    func testExactPiAttributionIsRecognizedOnCustomRouters() {
        let engine = LLMApprovalEngine(endpoints: [router])
        let initial = request(router)
        engine.onEngineApproved(initial)
        for (name, value) in [
            ("HTTP-Referer", "https://pi.dev"),
            ("X-OpenRouter-Title", "pi"),
            ("X-OpenRouter-Categories", "cli-agent"),
        ] {
            var followup = initial
            followup.headers.append(.init(name: name, value: value))
            if case .approved = engine.evaluate(followup) {} else { XCTFail("Expected exact Pi attribution to be recognized") }
        }
    }

    func testConsentIsScopedToEndpointSecretAndHeaderProfile() {
        let engine = LLMApprovalEngine(endpoints: [chat, responses, router])
        var initial = request(chat)
        initial.headers.append(.init(name: "X-Router-Account", value: "one"))
        guard case .needsConsent = engine.evaluate(initial) else { return XCTFail("Expected initial consent") }
        engine.onEngineApproved(initial)

        var followup = initial
        followup.body?.text = #"{"model":"other","stream":false}"#
        followup.headers[1].value = "345"
        guard case .approved = engine.evaluate(followup) else { return XCTFail("Expected session approval") }

        for other in [responses, router] {
            var changed = followup
            changed.domain = other.host
            changed.url = other.requestURL
            if case .needsConsent = engine.evaluate(changed) {} else { XCTFail("Expected separate endpoint consent") }
        }

        var newKey = request(chat, secret: "NEW_API_KEY")
        newKey.headers.append(.init(name: "X-Router-Account", value: "two"))
        engine.onEngineApproved(newKey)
        followup.headers[3].value = "two"
        if case .needsConsent = engine.evaluate(followup) {} else { XCTFail("Consent should not mix keys and headers") }
        initial.headers.append(.init(name: "X-Router-Account", value: "one"))
        if case .needsConsent = engine.evaluate(initial) {} else { XCTFail("Duplicate header changes the profile") }
    }

    func testIneligibleRequestsNeverGetSessionConsent() {
        let engine = LLMApprovalEngine(endpoints: [chat])
        engine.onEngineApproved(request(chat))
        let mutations: [(inout ProxyApprovalRequest) -> Void] = [
            { $0.type = "WEBSOCKET" },
            { $0.method = "GET" },
            { $0.body = nil },
            { $0.domain = "other.example.com" },
            { $0.url += "?debug=true" },
            { $0.url += "/" },
            { $0.url = "api.deepinfra.com/v1/openai/models" },
            { $0.headers[2].value = "Bearer raw-key" },
            { $0.headers[2].value = "Bearer {vzm:MODEL_API_KEY}suffix" },
            { $0.headers.append(.init(name: "authorization", value: "Bearer {vzm:MODEL_API_KEY}")) },
            { $0.headers.append(.init(name: "X-Api-Key", value: "second-key")) },
            { $0.secrets = [] },
            { $0.secrets[0].location = .header },
            { $0.secrets.append(.init(name: "MODEL_API_KEY", location: .body)) },
            { $0.secrets.append(.init(name: "ANOTHER_KEY", location: .header)) },
        ]
        for (index, mutate) in mutations.enumerated() {
            var changed = request(chat)
            mutate(&changed)
            if case .notApplicable = engine.evaluate(changed) {} else { XCTFail("Unexpected match for mutation \(index)") }
        }
        let unconfigured = LLMApprovalEngine(endpoints: [])
        if case .notApplicable = unconfigured.evaluate(request(chat)) {} else { XCTFail("Engine must be opt-in") }
    }

    func testDefaultServiceUsesConfiguredEngineAndStrictNeverReusesConsent() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = try RecognizedElementStore(directoryURL: directory)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = TestApprovalPolicy()
        let activity = EngineActivityStore()
        activity.start()
        let service = try ApprovalService(
            llmEndpoints: [responses], recognizedElementStore: store, policy: policy.snapshot,
            secretMetadata: { [StoredSecret(name: "MODEL_API_KEY", hosts: [])] },
            engineActivity: activity,
            promptUser: { request in
                switch request.presentation.title {
                case "LLM session":
                    XCTAssertTrue(request.presentation.actions.contains { $0.id == .approveEngine })
                    return .approveEngine
                case "Secret access approval":
                    return .deny
                default:
                    XCTAssertEqual(request.presentation.title, "Outbound")
                    return .deny
                }
            }
        )
        XCTAssertTrue(service.interceptDomainsInOpen().contains(responses.host))
        let began = await service.askForApproval(request: request(responses))
        XCTAssertTrue(began)
        policy.select(.open)
        let reused = await service.askForApproval(request: request(responses))
        XCTAssertTrue(reused)
        XCTAssertNotNil(activity.snapshot().lastApprovals[.llm])
        let unconfigured = await service.askForApproval(request: request(chat))
        XCTAssertFalse(unconfigured)
        policy.select(.strict)
        let strict = await service.askForApproval(request: request(responses))
        XCTAssertFalse(strict)
    }
}
