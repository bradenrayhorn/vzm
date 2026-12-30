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

    private func candidateFile() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory.appendingPathComponent("private-ip-candidates.json")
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
        XCTAssertEqual(domains, [
            "api.datadoghq.com", "api.deepinfra.com", "bedrock-mantle.us-east-1.api.aws",
            "bedrock-runtime.us-east-1.amazonaws.com", "chatgpt.com", "openrouter.ai", "pkgs.dev.azure.com",
        ])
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


    func testPrivateIPInput() throws {
        XCTAssertEqual(try PrivateIPAddress.parse(" 10.1.2.3\n"), "10.1.2.3")
        XCTAssertEqual(try PrivateIPAddress.parse("::ffff:10.1.2.3"), "10.1.2.3")
        XCTAssertEqual(try PrivateIPAddress.parse("FD00:0:0:0::2"), "fd00::2")
        XCTAssertEqual(try PrivateIPAddress.parse("100.64.1.2"), "100.64.1.2")
        for ip in ["", "db.example.com", "10.1.2.3:5432", "10.1.2.3/24", "10.1.2.3\0suffix",
                   "[fd00::2]:5432", "fd00::2%en0", "127.0.0.1", "::ffff:127.0.0.1",
                   "169.254.169.254", "1.1.1.1", "::1", "fe80::1"] {
            XCTAssertThrowsError(try PrivateIPAddress.parse(ip), ip)
        }
    }

    func testAmbiguousIPv4OctetsCannotCreateGrants() throws {
        let file = try candidateFile()
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: [], candidateFile: file)
        policy.select(.open)

        for ip in ["010.0.0.1", "10.00.0.1", "10.0.01.1", "10.0.0.010", "::ffff:10.0.0.010"] {
            XCTAssertThrowsError(try policy.addPrivateIP(ip, sessionID: policy.openSessionID), ip)
        }
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        XCTAssertTrue(try PrivateIPCandidates(file: file).load().isEmpty)
        XCTAssertEqual(try PrivateIPAddress.parse("10.0.0.10"), "10.0.0.10")
        XCTAssertEqual(try PrivateIPAddress.parse("::ffff:10.0.0.10"), "10.0.0.10")
        XCTAssertEqual(try PrivateIPAddress.parse("fd00:0001::0010"), "fd00:1::10")
    }

    func testChangesRevokeConnectionsWithoutPublishingOptions() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: ["api.example.com"], candidateFile: try candidateFile())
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
        try policy.addPrivateIP("10.1.2.3", sessionID: policy.openSessionID)
        XCTAssertEqual(policy.snapshot().enabledPrivateIPs, ["10.1.2.3"])
        try await second.closeFuture.get()
        let third = try await connect(policy)
        policy.setPrivateIP("10.1.2.3", enabled: false, sessionID: policy.openSessionID)
        XCTAssertFalse(policy.isConnected)
        try await third.closeFuture.get()
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        XCTAssertEqual(policy.snapshot().privateIPCandidates, ["10.1.2.3"])
        _ = try await third.finish(acceptAlreadyClosed: true)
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

    func testCustomHTTPSInterceptsExtendInterception() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: ["api.example.com"], httpsIntercepts: ["db.example.com:8443"])
        _ = try await connect(policy)
        XCTAssertTrue(policy.connectionDecision(host: "example.com", port: "443").intercept)
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "80").intercept)
        XCTAssertTrue(policy.connectionDecision(host: "DB.EXAMPLE.COM.", port: "8443").intercept)
        XCTAssertFalse(policy.connectionDecision(host: "db.example.com", port: "9443").intercept)

        policy.select(.open)
        _ = try await connect(policy)
        XCTAssertTrue(policy.connectionDecision(host: "api.example.com", port: "443").intercept)
        XCTAssertFalse(policy.connectionDecision(host: "example.com", port: "443").intercept)
        XCTAssertTrue(policy.connectionDecision(host: "db.example.com", port: "8443").intercept)
    }

    func testDestinationQueriesUseExactIPAcrossPorts() async throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: [], candidateFile: try candidateFile())
        policy.select(.open)
        for ip in ["10.1.2.3", "FD00::2", "100.64.0.1"] {
            try policy.addPrivateIP(ip, sessionID: policy.openSessionID)
        }
        XCTAssertFalse(policy.permitsPrivateEndpoint("10.1.2.3:443"))
        _ = try await connect(policy)
        for address in ["10.1.2.3:5432", "10.1.2.3:443", "[fd00::2]:5432", "[FD00:0::2]:22",
                        "[::ffff:10.1.2.3]:22", "100.64.0.1:80"] {
            XCTAssertTrue(policy.permitsPrivateEndpoint(address), address)
        }
        for address in ["10.1.2.4:5432", "[fd00::3]:5432", "100.64.0.2:80", "example.com:443",
                        "fd00::2:22", "10.1.2.3:0", "10.1.2.3:65536", "10.1.2.3:+22"] {
            XCTAssertFalse(policy.permitsPrivateEndpoint(address), address)
        }
        policy.setPrivateIP("10.1.2.3", enabled: false, sessionID: policy.openSessionID)
        _ = try await connect(policy)
        XCTAssertFalse(policy.permitsPrivateEndpoint("10.1.2.3:5432"))
        policy.select(.auto)
        _ = try await connect(policy)
        XCTAssertFalse(policy.permitsPrivateEndpoint("[fd00::2]:5432"))
    }

    func testCandidatesPersistPerVMWithoutPersistingGrants() async throws {
        let file = try candidateFile()
        let policy = PolicyStore()
        policy.configure(domains: [], candidateFile: file)
        policy.select(.open)
        try policy.addPrivateIP("FD00::2", sessionID: policy.openSessionID)
        try policy.addPrivateIP("fd00:0::2", sessionID: policy.openSessionID)
        XCTAssertEqual(policy.snapshot().privateIPCandidates, ["fd00::2"])
        policy.select(.auto)
        policy.select(.open)
        XCTAssertEqual(policy.snapshot().privateIPCandidates, ["fd00::2"])
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        policy.setPrivateIP("fd00::2", enabled: true, sessionID: policy.openSessionID)
        XCTAssertEqual(policy.snapshot().enabledPrivateIPs, ["fd00::2"])
        policy.configure(domains: [], candidateFile: try candidateFile())
        XCTAssertTrue(policy.snapshot().privateIPCandidates.isEmpty)
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        policy.detach()

        let reopened = PolicyStore()
        defer { reopened.detach() }
        reopened.configure(domains: [], candidateFile: file)
        reopened.select(.open)
        XCTAssertEqual(reopened.snapshot().privateIPCandidates, ["fd00::2"])
        XCTAssertTrue(reopened.snapshot().enabledPrivateIPs.isEmpty)
        _ = try await connect(reopened)
        XCTAssertFalse(reopened.permitsPrivateEndpoint("[fd00::2]:22"))
        reopened.setPrivateIP("fd00::2", enabled: true, sessionID: reopened.openSessionID)
        let granted = try await connect(reopened)
        XCTAssertTrue(reopened.permitsPrivateEndpoint("[fd00::2]:22"))
        reopened.forgetPrivateIP("fd00::2", sessionID: reopened.openSessionID)
        try await granted.closeFuture.get()
        XCTAssertTrue(reopened.snapshot().privateIPCandidates.isEmpty)
        XCTAssertTrue(reopened.snapshot().enabledPrivateIPs.isEmpty)
        XCTAssertTrue(try PrivateIPCandidates(file: file).load().isEmpty)
        _ = try await connect(reopened)
        XCTAssertFalse(reopened.permitsPrivateEndpoint("[fd00::2]:22"))
    }

    func testStalePrivateIPEditsCannotCrossOpenSessionsOrVMs() throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: [], candidateFile: try candidateFile())
        policy.select(.open)
        let firstSession = policy.openSessionID
        try policy.addPrivateIP("10.1.2.3", sessionID: firstSession)

        policy.select(.auto)
        policy.select(.open)
        policy.setPrivateIP("10.1.2.3", enabled: true, sessionID: firstSession)
        policy.forgetPrivateIP("10.1.2.3", sessionID: firstSession)
        XCTAssertThrowsError(try policy.addPrivateIP("10.1.2.4", sessionID: firstSession))
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        XCTAssertEqual(policy.snapshot().privateIPCandidates, ["10.1.2.3"])

        let secondSession = policy.openSessionID
        let otherFile = try candidateFile()
        policy.configure(domains: [], candidateFile: otherFile)
        XCTAssertThrowsError(try policy.addPrivateIP("10.1.2.4", sessionID: secondSession))
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        XCTAssertTrue(try PrivateIPCandidates(file: otherFile).load().isEmpty)
    }

    func testPrivateIPEditsRequireOpenMode() throws {
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: [], candidateFile: try candidateFile())
        policy.select(.open)
        try policy.addPrivateIP("10.1.2.3", sessionID: policy.openSessionID)
        try policy.addPrivateIP("10.1.2.4", sessionID: policy.openSessionID)
        policy.setPrivateIP("10.1.2.3", enabled: false, sessionID: policy.openSessionID)
        policy.setPrivateIP("10.1.2.4", enabled: false, sessionID: policy.openSessionID)
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)

        policy.select(.auto)
        XCTAssertThrowsError(try policy.addPrivateIP("10.1.2.5", sessionID: policy.openSessionID))
        policy.setPrivateIP("10.1.2.3", enabled: true, sessionID: policy.openSessionID)
        policy.forgetPrivateIP("10.1.2.4", sessionID: policy.openSessionID)
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        XCTAssertEqual(policy.snapshot().privateIPCandidates, ["10.1.2.3", "10.1.2.4"])
    }

    func testFailedForgetStillRevokesAccess() async throws {
        let file = try candidateFile()
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: [], candidateFile: file)
        policy.select(.open)
        try policy.addPrivateIP("10.1.2.3", sessionID: policy.openSessionID)
        let channel = try await connect(policy)
        XCTAssertTrue(policy.permitsPrivateEndpoint("10.1.2.3:443"))

        try FileManager.default.removeItem(at: file.deletingLastPathComponent())
        policy.forgetPrivateIP("10.1.2.3", sessionID: policy.openSessionID)
        XCTAssertFalse(policy.isConnected)
        try await channel.closeFuture.get()
        XCTAssertNotNil(policy.snapshot().error)
        XCTAssertEqual(policy.snapshot().privateIPCandidates, ["10.1.2.3"])
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
        _ = try await connect(policy)
        XCTAssertFalse(policy.permitsPrivateEndpoint("10.1.2.3:443"))
    }

    func testFailedCandidateWriteDoesNotEnableAccess() throws {
        let file = try candidateFile()
        let policy = PolicyStore()
        defer { policy.detach() }
        policy.configure(domains: [], candidateFile: file)
        policy.select(.open)
        try FileManager.default.removeItem(at: file.deletingLastPathComponent())
        XCTAssertThrowsError(try policy.addPrivateIP("10.1.2.3", sessionID: policy.openSessionID))
        XCTAssertTrue(policy.snapshot().privateIPCandidates.isEmpty)
        XCTAssertTrue(policy.snapshot().enabledPrivateIPs.isEmpty)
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
