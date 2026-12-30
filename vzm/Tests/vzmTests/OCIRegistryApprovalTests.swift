import XCTest
@testable import vzm

@ApprovalExecutor
final class OCIRegistryApprovalTests: XCTestCase {
    private let host = "zot.example.com"
    private let registry = OCIRegistry("https://zot.example.com:5000")!

    private func basicAuth(secret: String) -> String {
        "Basic " + Data("user:{vzm:\(secret)}".utf8).base64EncodedString()
    }

    private func request(
        _ method: String,
        _ target: String,
        secret: String? = "REGISTRY_AUTH",
        headers: [ProxyApprovalHeader] = [],
        body: ProxyApprovalBody? = nil
    ) -> ProxyApprovalRequest {
        var allHeaders = headers
        var secrets: [ProxyApprovalSecret] = []
        if let secret {
            allHeaders.append(.init(name: "Authorization", value: basicAuth(secret: secret)))
            secrets.append(.init(name: secret, location: .authorizationHeader))
        }
        return ProxyApprovalRequest(
            id: UUID().uuidString, type: "REQUEST", domain: host, method: method,
            url: "\(host)\(target)", headers: allHeaders, body: body, secrets: secrets
        )
    }

    private func isApproved(_ result: EngineEvaluation) -> Bool {
        if case .approved = result { return true }
        return false
    }

    private func isNotApplicable(_ result: EngineEvaluation) -> Bool {
        if case .notApplicable = result { return true }
        return false
    }

    func testRegistryConfigurationIsLiteral() {
        XCTAssertEqual(registry.host, "zot.example.com")
        XCTAssertEqual(registry.authority, "zot.example.com:5000")
        XCTAssertEqual(OCIRegistry("https://REGISTRY.EXAMPLE.COM")?.authority, "registry.example.com")
        for value in [
            "http://registry.example.com", "https://*.example.com", "https://registry.example.com/v2",
            "https://user@registry.example.com", "https://registry.example.com:0",
            "https://registry.example.com:70000", "https://registry.example.com?x=1",
            "https://registry.example.com#frag", "https://registry.example.com/",
        ] {
            XCTAssertNil(OCIRegistry(value), value)
        }
    }

    func testConfigCreatesEmptyFileAndRejectsMalformedEntries() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent(OCIRegistryConfig.filename)
        XCTAssertTrue(try OCIRegistryConfig.loadOrCreate(at: url).isEmpty)
        XCTAssertTrue(try OCIRegistryConfig.loadOrCreate(at: url).isEmpty)
        let custom = Data(#"{"registries":["https://zot.example.com:5000","https://zot.example.com:5000"]}"#.utf8)
        try custom.write(to: url)
        XCTAssertEqual(try OCIRegistryConfig.loadOrCreate(at: url), [registry])

        for value in ["{", #"{"registries":["http://zot.example.com:5000"]}"#] {
            let data = Data(value.utf8)
            try data.write(to: url)
            XCTAssertThrowsError(try OCIRegistryConfig.loadOrCreate(at: url)) {
                XCTAssertTrue($0.localizedDescription.contains(url.path))
            }
            XCTAssertEqual(try Data(contentsOf: url), data)
        }
    }

    func testPushSequenceIsApprovedAfterBeginningSession() {
        let engine = OCIRegistryApprovalEngine(registries: [registry])
        let uuid = "744c9d9b-cb93-446a-9335-07c9c76280b7"
        let digest = String(repeating: "a", count: 64)
        let digestQuery = "sha256%3A\(digest)"
        let requests = [
            request("GET", "/v2/"),
            request("GET", "/v2/"),
            request("HEAD", "/v2/flux/garden/manifests/391f9dd217b74912bb7d8a5d76d0db80baa8127b"),
            request("HEAD", "/v2/flux/garden/blobs/sha256:\(digest)"),
            request("POST", "/v2/flux/garden/blobs/uploads/", headers: [.init(name: "Content-Length", value: "0")]),
            request("PATCH", "/v2/flux/garden/blobs/uploads/\(uuid)", headers: [
                .init(name: "Content-Type", value: "application/octet-stream"),
                .init(name: "Content-Range", value: "0-65535"),
            ]),
            request("PUT", "/v2/flux/garden/blobs/uploads/\(uuid)?digest=\(digestQuery)"),
            request("PUT", "/v2/flux/garden/manifests/391f9dd217b74912bb7d8a5d76d0db80baa8127b", headers: [
                .init(name: "Content-Type", value: "application/vnd.oci.image.manifest.v1+json"),
            ], body: .init(text: #"{"schemaVersion":2}"#, warning: "")),
            request("GET", "/v2/"),
            request("GET", "/v2/flux/garden/manifests/sha256:\(digest)"),
            request("PUT", "/v2/flux/garden/manifests/latest", headers: [
                .init(name: "Content-Type", value: "application/vnd.oci.image.manifest.v1+json"),
                .init(name: "Accept", value: "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json"),
            ], body: .init(text: #"{"schemaVersion":2}"#, warning: "")),
        ]

        let first = engine.evaluate(requests[0])
        guard case let .needsConsent(prompt) = first,
              case let .presentation(presentation) = prompt else {
            return XCTFail("Expected initial OCI session consent")
        }
        XCTAssertEqual(presentation.title, "OCI registry session")
        XCTAssertEqual(presentation.subtitle, "zot.example.com:5000")
        XCTAssertTrue(presentation.actions.contains { $0.id == .approveEngine })
        engine.onEngineApproved(requests[0])
        for item in requests {
            XCTAssertTrue(isApproved(engine.evaluate(item)), "\(item.method) \(item.url)")
        }
    }

    func testHostHeaderWithRegistryPortMatchesTheSession() {
        let engine = OCIRegistryApprovalEngine(registries: [registry])
        let version = request("GET", "/v2/", secret: nil, headers: [
            .init(name: "Host", value: "zot.example.com:5000"),
        ])
        guard case .needsConsent = engine.evaluate(version) else {
            return XCTFail("Expected the basic GET /v2/ request to reach the OCI engine")
        }
        engine.onEngineApproved(version)
        XCTAssertTrue(isApproved(engine.evaluate(version)))

        var withoutSlash = version
        withoutSlash.url = "\(host)/v2"
        XCTAssertTrue(isApproved(engine.evaluate(withoutSlash)))

        var withoutPort = version
        withoutPort.headers = [.init(name: "Host", value: "zot.example.com")]
        XCTAssertTrue(isApproved(engine.evaluate(withoutPort)))

        var wrongHost = version
        wrongHost.headers = [.init(name: "Host", value: "other.example.com:5000")]
        if case .needsConsent = engine.evaluate(wrongHost) {} else { XCTFail("Expected unknown Host header consent") }
    }

    func testProtocolHeadersAreRecognizedAndUnknownHeadersRequireConsent() {
        let engine = OCIRegistryApprovalEngine(registries: [registry])
        let initial = request("GET", "/v2/", headers: [
            .init(name: "Accept", value: "application/vnd.oci.image.index.v1+json, */*"),
            .init(name: "Content-Length", value: "0"),
            .init(name: "Expect", value: "100-continue"),
            .init(name: "Docker-Distribution-Api-Version", value: "registry/2.0"),
        ])
        engine.onEngineApproved(initial)

        var changed = request("PATCH", "/v2/flux/garden/blobs/uploads/upload-id", headers: [
            .init(name: "Content-Range", value: "bytes 100-200/1000"),
            .init(name: "Content-Type", value: "application/octet-stream"),
            .init(name: "Content-Length", value: "101"),
        ])
        XCTAssertTrue(isApproved(engine.evaluate(changed)))

        changed.headers.append(.init(name: "X-Custom", value: "example"))
        XCTAssertFalse(isApproved(engine.evaluate(changed)))
        engine.onEngineApproved(changed)
        XCTAssertTrue(isApproved(engine.evaluate(changed)))

        changed.headers[changed.headers.count - 1].value = "different"
        XCTAssertFalse(isApproved(engine.evaluate(changed)))
    }

    func testConsentIsScopedByRegistrySecretAndHeaders() {
        let other = OCIRegistry("https://registry.example.com")!
        let engine = OCIRegistryApprovalEngine(registries: [registry, other])
        let initial = request("GET", "/v2/")
        engine.onEngineApproved(initial)
        XCTAssertTrue(isApproved(engine.evaluate(initial)))

        let otherSecret = request("GET", "/v2/", secret: "OTHER_AUTH")
        if case .needsConsent = engine.evaluate(otherSecret) {} else { XCTFail("Expected new secret consent") }

        var otherRegistry = request("GET", "/v2/")
        otherRegistry.domain = other.host
        otherRegistry.url = "\(other.host)/v2/"
        if case .needsConsent = engine.evaluate(otherRegistry) {} else { XCTFail("Expected new registry consent") }

        var extraHeader = request("GET", "/v2/")
        extraHeader.headers.append(.init(name: "X-Custom", value: "one"))
        if case .needsConsent = engine.evaluate(extraHeader) {} else { XCTFail("Expected new header consent") }
    }

    func testNoAuthWorksAndInvalidRequestsDoNotMatch() {
        let engine = OCIRegistryApprovalEngine(registries: [registry])
        let anonymous = request("GET", "/v2/", secret: nil)
        engine.onEngineApproved(anonymous)
        XCTAssertTrue(isApproved(engine.evaluate(anonymous)))
        var anonymousWrite = request("POST", "/v2/flux/garden/blobs/uploads/", secret: nil)
        anonymousWrite.body = .init(text: "x", warning: "")
        XCTAssertTrue(isApproved(engine.evaluate(anonymousWrite)))

        for item in [
            request("GET", "/v2/other"),
            request("DELETE", "/v2/flux/garden/manifests/latest"),
            request("GET", "/v2/flux/garden/manifests/latest?extra=1"),
            request("GET", "/v2/Flux/garden/manifests/latest"),
            request("PUT", "/v2/flux/garden/blobs/uploads/\(UUID().uuidString)"),
        ] {
            XCTAssertTrue(isNotApplicable(engine.evaluate(item)), "\(item.method) \(item.url)")
        }

        var wrongHost = request("GET", "/v2/")
        wrongHost.domain = "other.example.com"
        wrongHost.url = "other.example.com/v2/"
        XCTAssertTrue(isNotApplicable(engine.evaluate(wrongHost)))

        var rawAuth = request("GET", "/v2/", secret: nil)
        rawAuth.headers = [.init(name: "Authorization", value: "Basic " + Data("user:password".utf8).base64EncodedString())]
        XCTAssertTrue(isNotApplicable(engine.evaluate(rawAuth)))

        var extraSecret = request("GET", "/v2/")
        extraSecret.secrets.append(.init(name: "BODY_SECRET", location: .body))
        XCTAssertTrue(isNotApplicable(engine.evaluate(extraSecret)))

        var duplicateAuth = request("GET", "/v2/")
        duplicateAuth.headers.append(.init(name: "authorization", value: basicAuth(secret: "REGISTRY_AUTH")))
        XCTAssertTrue(isNotApplicable(engine.evaluate(duplicateAuth)))
    }

    func testApprovalServiceBeginsSessionAndStrictNeverReusesIt() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try RecognizedElementStore(directoryURL: directory)
        let policy = TestApprovalPolicy()
        let activity = EngineActivityStore()
        activity.start()
        let service = try ApprovalService(
            ociRegistries: [registry], recognizedElementStore: store, policy: policy.snapshot,
            engineActivity: activity,
            promptUser: { request in
                switch request.presentation.title {
                case "OCI registry session":
                    XCTAssertTrue(request.presentation.actions.contains { $0.id == .approveEngine })
                    return .approveEngine
                default:
                    return .deny
                }
            }
        )
        XCTAssertTrue(service.interceptDomainsInOpen().contains(host))
        let began = await service.askForApproval(request: request("GET", "/v2/"))
        XCTAssertTrue(began)
        XCTAssertNotNil(activity.snapshot().lastApprovals[.containers])
        let reused = await service.askForApproval(request: request("PUT", "/v2/flux/garden/manifests/latest"))
        XCTAssertTrue(reused)
        policy.select(.strict)
        let strict = await service.askForApproval(request: request("GET", "/v2/"))
        XCTAssertFalse(strict)
    }
}
