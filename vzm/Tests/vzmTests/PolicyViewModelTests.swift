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

    func testEndpointResultsAndErrorsComeFromActor() async throws {
        let policy = PolicyStore()
        await policy.select(.open)
        let model = PolicyViewModel(store: policy)
        let initial = await policy.snapshot()
        try await eventually { model.state == initial }

        let added = try await model.add("10.1.2.3:5432", revision: model.state.revision)
        XCTAssertTrue(added)
        let granted = await policy.snapshot()
        try await eventually { model.state == granted }
        XCTAssertEqual(model.state.endpoints, ["10.1.2.3:5432"])

        model.remove("10.1.2.3:5432")
        XCTAssertEqual(model.state.endpoints, ["10.1.2.3:5432"])
        try await eventually { model.state.endpoints.isEmpty }

        let revision = model.state.revision
        await policy.select(.strict)
        let stale = try await model.add("10.1.2.4:5432", revision: revision)
        XCTAssertFalse(stale)
        let rejected = await policy.snapshot()
        try await eventually { model.state == rejected }
        XCTAssertEqual(model.state.mode, .strict)
        XCTAssertTrue(model.state.endpoints.isEmpty)
        XCTAssertNotNil(model.state.error)
    }

    func testRapidActorUpdatesConvergeOnLatestSnapshot() async throws {
        let policy = PolicyStore()
        let model = PolicyViewModel(store: policy)
        let initial = await policy.snapshot()
        try await eventually { model.state == initial }

        let latest = await Task { @ApprovalExecutor in
            for _ in 0..<100 {
                policy.select(.open)
                policy.add(["10.1.2.3:5432"], revision: policy.revision)
                policy.select(.auto)
            }
            policy.select(.strict)
            return policy.snapshot()
        }.value
        try await eventually { model.state == latest }
        XCTAssertEqual(model.state.mode, .strict)
        XCTAssertTrue(model.state.endpoints.isEmpty)
    }
}
