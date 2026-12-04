import XCTest
import NIOCore
import NIOEmbedded
@testable import vzm

@ApprovalExecutor
final class PolicyStoreTests: XCTestCase {
    private func connect(_ policy: PolicyStore) async throws -> NIOAsyncTestingChannel {
        let channel = NIOAsyncTestingChannel()
        try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1234)).get()
        policy.subscribe(channel)
        let ready = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
        XCTAssertEqual(String(buffer: ready), "{\"type\":\"NETWORK_READY\"}\n")
        return channel
    }

    private func recognizedStore() throws -> RecognizedElementStore {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return try RecognizedElementStore(directoryURL: directory)
    }

    func testModesAndSecretsHaveOneAuthorityEvenOffline() {
        let policy = PolicyStore()
        XCTAssertEqual(policy.mode, .auto)
        policy.select(.open)
        policy.setAllowSecrets(true)
        policy.expire(now: .distantFuture)
        XCTAssertEqual(policy.mode, .open)
        XCTAssertFalse(policy.allowSecrets)
        XCTAssertEqual(policy.snapshot().mode, .open, "The host has no replication state to wait for")

        let deadline = Date().addingTimeInterval(60)
        policy.select(.approveEverything(until: deadline))
        policy.setAllowSecrets(true)
        XCTAssertTrue(policy.allowSecrets)
        policy.expire(now: deadline)
        XCTAssertEqual(policy.mode, .auto)
        XCTAssertFalse(policy.allowSecrets)
        policy.select(.strict)
        policy.setAllowSecrets(true)
        policy.expire(now: .distantFuture)
        XCTAssertEqual(policy.mode, .strict)
        XCTAssertFalse(policy.allowSecrets)
    }


    func testOpenUsesAutoEnginesAndPreservesGitApproval() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.select(.open)
        _ = try await connect(policy)
        let store = try recognizedStore()
        let service = try ApprovalService(
            denyRules: [], engines: [NixCacheApprovalEngine()], recognizedElementStore: store,
            policy: policy.snapshot, promptUser: { _ in .deny }
        )
        let request = ProxyApprovalRequest(
            id: "1", type: "REQUEST", domain: "cache.nixos.org", method: "GET",
            url: "cache.nixos.org/nix-cache-info", headers: [], secrets: []
        )
        let approved = await service.askForApproval(request: request)
        XCTAssertTrue(approved)
        for type in ["GIT", "CONNECT", "TCP_CONNECT"] {
            var other = request
            other.type = type
            let result = await service.askForApproval(request: other)
            XCTAssertFalse(result, "Open must not bypass normal approval for \(type)")
        }
        let denied = try ApprovalService(
            denyRules: [AlwaysDeny()], engines: [NixCacheApprovalEngine()], recognizedElementStore: store,
            policy: policy.snapshot,
            promptUser: { _ in XCTFail("Hard denial prompted"); return .approveOnce }
        )
        let deniedResult = await denied.askForApproval(request: request)
        XCTAssertFalse(deniedResult)
    }


    func testEngineInterceptionDomains() async throws {
        let store = try recognizedStore()
        let service = try ApprovalService(recognizedElementStore: store)
        let domains = service.interceptDomainsInOpen()
        XCTAssertEqual(domains, ["api.datadoghq.com", "chatgpt.com", "openrouter.ai", "pkgs.dev.azure.com"])
        XCTAssertTrue(DockerHubApprovalEngine().interceptInOpen.isEmpty)
        XCTAssertTrue(SecretRequestApprovalEngine(recognizedElementStore: store).interceptInOpen.isEmpty)
    }


    func testTimerExpiresOfflineWithoutAnApprovalRead() async throws {
        let policy = PolicyStore()
        policy.select(.approveEverything(until: Date().addingTimeInterval(0.02)))
        policy.setAllowSecrets(true)
        for _ in 0..<100 {
            if policy.mode == .auto { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertEqual(policy.mode, .auto)
        XCTAssertFalse(policy.allowSecrets)
    }


    func testOldExpirationCannotOverrideALaterSelection() async throws {
        let policy = PolicyStore()
        policy.select(.approveEverything(until: Date().addingTimeInterval(0.02)))
        policy.select(.strict)
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(policy.mode, .strict)
    }


    func testControlActivityAndInvalidMessagesDoNotRequestApproval() async throws {
        let policy = PolicyStore()
        let messages = [
            "{\"type\":\"NETWORK_ACTIVITY\",\"uploadBytes\":12,\"downloadBytes\":34}\n",
            "{\"type\":\"UNKNOWN\"}\n",
            "{\"type\":\"NETWORK_POLICY_ACK\"}\n",
            "not json\n",
            String(repeating: "x", count: (1 << 20) + 1),
        ]
        for message in messages {
            let channel = try await NIOAsyncTestingChannel {
                let recorder = ProxyActivityRecorder(eventLoop: $0.eventLoop, monitor: ProxyActivityMonitor())
                try $0.pipeline.syncOperations.addHandler(ProxyControlHandler(
                    settings: policy, activityRecorder: recorder,
                    approve: { _ in XCTFail("Unexpected approval dispatch"); return false }
                ))
            }
            try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1234)).get()
            try await channel.writeInbound(channel.allocator.buffer(string: message))
            XCTAssertFalse(channel.isActive)
            let output = try await channel.readOutbound(as: ByteBuffer.self)
            XCTAssertNil(output)
            _ = try await channel.finish(acceptAlreadyClosed: true)
        }
    }


    func testPrivateEndpointInput() throws {
        XCTAssertEqual(try PolicyStore.resolve(endpoint: "192.168.1.1:54321"), ["192.168.1.1:54321"])
        XCTAssertEqual(try PolicyStore.resolve(endpoint: " 10.1.2.3:5432\n"), ["10.1.2.3:5432"])
        XCTAssertEqual(try PolicyStore.resolve(endpoint: "[fd00::2]:5432"), ["[fd00::2]:5432"])
        for endpoint in ["", "10.1.2.3", ":5432", "10.1.2.3:", "10.1.2.3:0",
                         "10.1.2.3:65536", "10.1.2.3:abc", "10.1.2.3:+123",
                         "fd00::2:5432", "[fd00::2]", "[fd00::2]:", "127.0.0.1:5432"] {
            XCTAssertThrowsError(try PolicyStore.resolve(endpoint: endpoint), endpoint)
        }
    }


    func testPrivateEndpointResolutionPinsNumericAddresses() throws {
        XCTAssertEqual(try PolicyStore.resolve(host: "10.1.2.3", port: 5432), ["10.1.2.3:5432"])
        XCTAssertEqual(try PolicyStore.resolve(host: "fd00::2", port: 5432), ["[fd00::2]:5432"])
        XCTAssertEqual(try PolicyStore.resolve(host: "100.64.1.2", port: 22), ["100.64.1.2:22"])
        for ip in ["127.0.0.1", "169.254.169.254", "1.1.1.1", "::1", "fe80::1"] {
            XCTAssertThrowsError(try PolicyStore.resolve(host: ip, port: 443))
        }
    }

    func testChangesRevokeConnectionsWithoutPublishingOptions() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: ["api.example.com"])
        let first = try await connect(policy)
        let initial = policy.revision
        policy.select(.open)
        XCTAssertNotEqual(initial, policy.revision)
        XCTAssertFalse(policy.isConnected)
        XCTAssertEqual(policy.snapshot().mode, .open)
        try await first.closeFuture.get()
        let extra = try await first.readOutbound(as: ByteBuffer.self)
        XCTAssertNil(extra)

        let second = try await connect(policy)
        let revision = policy.revision
        policy.add(["10.1.2.3:5432"], revision: revision)
        XCTAssertEqual(policy.endpoints, ["10.1.2.3:5432"])
        try await second.closeFuture.get()
        policy.add(["10.1.2.4:5432"], revision: revision)
        XCTAssertEqual(policy.endpoints, ["10.1.2.3:5432"], "Stale confirmations cannot grant access")
        _ = try await connect(policy)
        policy.remove("10.1.2.3:5432")
        XCTAssertFalse(policy.isConnected)
        XCTAssertTrue(policy.endpoints.isEmpty)
        policy.select(.auto)
        XCTAssertTrue(policy.endpoints.isEmpty)
        _ = try await first.finish(acceptAlreadyClosed: true)
        _ = try await second.finish(acceptAlreadyClosed: true)
    }

    func testDisconnectFailsClosedAndOldCallbacksCannotDetachReplacement() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        let first = try await connect(policy)
        let second = try await connect(policy)
        let revision = policy.revision
        try await first.closeFuture.get()
        for _ in 0..<20 { await Task.yield() }
        XCTAssertTrue(policy.isConnected)
        XCTAssertEqual(policy.revision, revision)
        XCTAssertTrue(policy.connectionDecision(host: "example.com", port: "443").approved)

        try await second.close().get()
        for _ in 0..<1000 {
            if policy.error != nil { break }
            await Task.yield()
        }
        XCTAssertFalse(policy.isConnected)
        XCTAssertNotEqual(policy.revision, revision)
        XCTAssertNotNil(policy.error)
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "443").approved)
        _ = try await connect(policy)
        XCTAssertNil(policy.error)
        XCTAssertTrue(policy.connectionDecision(host: "example.com", port: "443").approved)
        _ = try await first.finish(acceptAlreadyClosed: true)
        _ = try await second.finish(acceptAlreadyClosed: true)
    }

    func testConnectionQueriesUseCurrentHostOptions() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: ["api.example.com"])
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "443").approved)
        _ = try await connect(policy)
        XCTAssertTrue(policy.connectionDecision(host: "example.com", port: "443").intercept)
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "80").intercept)

        policy.select(.open)
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "443").approved)
        _ = try await connect(policy)
        let opaque = policy.connectionDecision(host: "example.com", port: "443")
        XCTAssertTrue(opaque.approved)
        XCTAssertTrue(opaque.open)
        XCTAssertFalse(opaque.intercept)
        XCTAssertTrue(policy.connectionDecision(host: "API.EXAMPLE.COM.", port: "443").intercept)
        XCTAssertFalse(policy.connectionDecision(host: "api.example.com", port: "80").intercept)
        for port in ["0", "-1", "65536", "garbage"] {
            XCTAssertFalse(policy.connectionDecision(host: "example.com", port: port).approved)
        }

        policy.select(.approveEverything(until: .distantPast))
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "443").approved)
        XCTAssertEqual(policy.mode, .auto)
    }

    func testDestinationQueriesUseExactSessionGrants() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.select(.open)
        XCTAssertFalse(policy.permitsPrivateEndpoint("1.1.1.1:443"))
        policy.add(["10.1.2.3:5432", "[fd00::2]:5432", "100.64.0.1:80"], revision: policy.revision)
        _ = try await connect(policy)
        XCTAssertFalse(policy.permitsPrivateEndpoint("1.1.1.1:443"))
        for address in ["10.1.2.3:5432", "[fd00::2]:5432", "100.64.0.1:80"] {
            XCTAssertTrue(policy.permitsPrivateEndpoint(address), address)
        }
        for address in ["10.1.2.3:443", "10.1.2.4:5432", "[fd00::3]:5432", "100.64.0.2:80", "example.com:443", "bad", "1.1.1.1:0"] {
            XCTAssertFalse(policy.permitsPrivateEndpoint(address), address)
        }
        policy.remove("10.1.2.3:5432")
        _ = try await connect(policy)
        XCTAssertFalse(policy.permitsPrivateEndpoint("10.1.2.3:5432"))
        policy.select(.auto)
        _ = try await connect(policy)
        XCTAssertFalse(policy.permitsPrivateEndpoint("1.1.1.1:443"))
    }

    func testDisconnectAndReplacementInvalidatePendingConsent() async throws {
        for replacement in [false, true] {
            let policy = PolicyStore()
            defer { policy.detach() }
            policy.select(.strict)
            let channel = try await connect(policy)
            let store = try recognizedStore()
            let service = try ApprovalService(
                denyRules: [], engines: [], recognizedElementStore: store,
                policy: policy.snapshot,
                promptUser: { _ in
                    if replacement {
                        _ = try? await self.connect(policy)
                    } else {
                        await policy.select(.auto)
                    }
                    return .approveOnce
                }
            )
            let request = ProxyApprovalRequest(id: "1", type: "REQUEST", domain: "example.com",
                                              method: "GET", url: "example.com/path", headers: [], secrets: [])
            let approved = await service.askForApproval(request: request)
            XCTAssertFalse(approved)
            XCTAssertFalse(store.contains("example.com", type: .domain))
            _ = try await channel.finish(acceptAlreadyClosed: true)
        }
    }

    func testBackgroundCallerEvaluatesAndCommitsOnPolicyExecutor() async throws {
        for changePolicyDuringPrompt in [false, true] {
            let policy = PolicyStore()
            defer { policy.detach() }
            let store = try recognizedStore()
            let engine = ExecutorCheckingEngine()
            var promptCount = 0
            let service = try ApprovalService(
                denyRules: [], engines: [engine], recognizedElementStore: store,
                policy: policy.snapshot,
                promptUser: { _ in
                    MainActor.preconditionIsolated()
                    promptCount += 1
                    // The prompt remains a suspension boundary: a mode change
                    // must invalidate all consent, not only the returned decision.
                    await Task.yield()
                    if changePolicyDuringPrompt { await policy.select(.strict) }
                    return .approveEngine
                }
            )
            let request = ProxyApprovalRequest(
                id: "executor", type: "REQUEST", domain: "example.com", method: "GET",
                url: "example.com/path", headers: [.init(name: "User-Agent", value: "executor-agent")], secrets: []
            )
            // Exercise entry from outside ApprovalExecutor, like the NIO control handler.
            let approved = await Task.detached {
                await service.askForApproval(request: request)
            }.value
            XCTAssertEqual(approved, !changePolicyDuringPrompt)
            XCTAssertEqual(promptCount, 1)
            XCTAssertEqual(engine.evaluations, 2)
            XCTAssertEqual(engine.consents, changePolicyDuringPrompt ? 0 : 1)
            XCTAssertEqual(store.contains("example.com", type: .domain), !changePolicyDuringPrompt)
            XCTAssertEqual(store.contains("executor-agent", type: .userAgent), !changePolicyDuringPrompt)
        }
    }

    func testControlSubscriptionAndQueryFraming() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        func channel() async throws -> NIOAsyncTestingChannel {
            let channel = try await NIOAsyncTestingChannel {
                let recorder = ProxyActivityRecorder(eventLoop: $0.eventLoop, monitor: ProxyActivityMonitor())
                try $0.pipeline.syncOperations.addHandler(ProxyControlHandler(
                    settings: policy, activityRecorder: recorder,
                    approve: { _ in XCTFail("Network query reached approval"); return false }
                ))
            }
            try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1234)).get()
            return channel
        }
        let subscription = try await channel()
        try await subscription.writeInbound(subscription.allocator.buffer(string: "{\"type\":\"NETWORK_"))
        XCTAssertFalse(policy.isConnected)
        try await subscription.writeInbound(subscription.allocator.buffer(string: "SUBSCRIBE\"}\n"))
        let ready = try await subscription.waitForOutboundWrite(as: ByteBuffer.self)
        XCTAssertEqual(String(buffer: ready), "{\"type\":\"NETWORK_READY\"}\n")
        XCTAssertTrue(policy.isConnected)

        let query = try await channel()
        let request = ProxyApprovalRequest(id: "query", type: "NETWORK_CONNECT", domain: "example.com",
                                          method: "", url: "443", headers: [], secrets: [])
        let data = try JSONEncoder().encode(request)
        try await query.writeInbound(ByteBuffer(bytes: data.prefix(10)))
        let partial = try await query.readOutbound(as: ByteBuffer.self)
        XCTAssertNil(partial)
        try await query.writeInbound(ByteBuffer(bytes: Array(data.dropFirst(10)) + [10]))
        let output = try await query.waitForOutboundWrite(as: ByteBuffer.self)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(output.readableBytesView)) as? [String: Any])
        XCTAssertEqual(json["id"] as? String, "query")
        XCTAssertEqual(json["approved"] as? Bool, true)
        XCTAssertEqual(json["intercept"] as? Bool, true)
        XCTAssertNil(json["revision"])
        XCTAssertNil(json["privateEndpoints"])
        policy.select(.strict)
        try await subscription.closeFuture.get()
        _ = try await subscription.finish(acceptAlreadyClosed: true)
        _ = try await query.finish(acceptAlreadyClosed: true)
    }
}

private final class ExecutorCheckingEngine: BaseApprovalEngine {
    private(set) var evaluations = 0
    private(set) var consents = 0

    override func evaluate(_ request: ProxyApprovalRequest) -> EngineEvaluation {
        ApprovalExecutor.shared.preconditionIsolated()
        XCTAssertFalse(Thread.isMainThread)
        evaluations += 1
        return .needsConsent(.default)
    }

    override func onEngineApproved(_ request: ProxyApprovalRequest) {
        ApprovalExecutor.shared.preconditionIsolated()
        XCTAssertFalse(Thread.isMainThread)
        consents += 1
    }
}

private struct AlwaysDeny: DenyRule {
    var name: String { "test" }
    func shouldDeny(_ request: ProxyApprovalRequest) -> Bool { true }
}
