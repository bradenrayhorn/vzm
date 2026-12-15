import XCTest
@testable import vzm

@MainActor
final class PolicyViewModelTests: XCTestCase {
    private func eventually(_ condition: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async throws {
        for _ in 0..<200 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTFail("UI did not receive the actor's state", file: file, line: line)
    }

    func testInitialStateAndMenuCommandsComeFromActor() async throws {
        let policy = PolicyStore()
        await policy.select(.strict)
        let model = PolicyViewModel(store: policy)
        let initial = await policy.snapshot()
        try await eventually { model.state == initial }

        let mode = ApprovalMode.approveEverything(until: Date().addingTimeInterval(60))
        model.select(mode)
        XCTAssertEqual(model.state, initial, "A click must not optimistically edit the UI policy")
        try await eventually { model.state.mode == mode }
        let selected = await policy.snapshot()
        XCTAssertEqual(model.state, selected)

        model.setAllowSecrets(true)
        XCTAssertFalse(model.state.allowSecrets)
        try await eventually { model.state.allowSecrets }
        let secretsEnabled = await policy.snapshot()
        XCTAssertEqual(model.state, secretsEnabled)

        // Expiration happens in the authority, without any further menu command.
        await policy.expire(now: .distantFuture)
        let expired = await policy.snapshot()
        try await eventually { model.state == expired }
        XCTAssertEqual(model.state.mode, .auto)
        XCTAssertFalse(model.state.allowSecrets)
    }

    func testPrivateIPCommandsComeFromActor() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = PolicyStore()
        await policy.configure(domains: [], candidateFile: directory.appendingPathComponent("candidates.json"))
        await policy.select(.open)
        let model = PolicyViewModel(store: policy)
        let initial = await policy.snapshot()
        try await eventually { model.state == initial }

        try await model.addPrivateIP("10.1.2.3", sessionID: model.state.openSessionID)
        let granted = await policy.snapshot()
        try await eventually { model.state == granted }
        XCTAssertEqual(model.state.privateIPCandidates, ["10.1.2.3"])
        XCTAssertEqual(model.state.enabledPrivateIPs, ["10.1.2.3"])

        model.setPrivateIP("10.1.2.3", enabled: false, sessionID: model.state.openSessionID)
        XCTAssertEqual(model.state.enabledPrivateIPs, ["10.1.2.3"])
        try await eventually { model.state.enabledPrivateIPs.isEmpty }
        XCTAssertEqual(model.state.privateIPCandidates, ["10.1.2.3"])

        model.forgetPrivateIP("10.1.2.3", sessionID: model.state.openSessionID)
        try await eventually { model.state.privateIPCandidates.isEmpty }

        await policy.select(.strict)
        do {
            try await model.addPrivateIP("10.1.2.4", sessionID: model.state.openSessionID)
            XCTFail("Adding an IP outside Open mode should fail")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Open mode"))
        }
        let rejected = await policy.snapshot()
        try await eventually { model.state == rejected }
        XCTAssertEqual(model.state.mode, .strict)
        XCTAssertTrue(model.state.privateIPCandidates.isEmpty)
    }

    func testRapidActorUpdatesConvergeOnLatestSnapshot() async throws {
        let policy = PolicyStore()
        let model = PolicyViewModel(store: policy)
        let initial = await policy.snapshot()
        try await eventually { model.state == initial }

        let latest = await Task { @ApprovalExecutor in
            for _ in 0..<100 {
                policy.select(.open)
                policy.select(.auto)
            }
            policy.select(.strict)
            return policy.snapshot()
        }.value
        try await eventually { model.state == latest }
        XCTAssertEqual(model.state.mode, .strict)
        XCTAssertTrue(model.state.enabledPrivateIPs.isEmpty)
    }
}
