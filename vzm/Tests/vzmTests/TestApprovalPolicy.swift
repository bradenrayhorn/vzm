import Foundation
@testable import vzm

/// Rule/queue tests supply host policy without running a proxy.
/// PolicyStoreTests exercise connection decisions and revocation separately.
@ApprovalExecutor
final class TestApprovalPolicy {
    private var mode: ApprovalMode = .auto
    private var allowSecrets = false

    func select(_ mode: ApprovalMode) {
        self.mode = mode
        allowSecrets = false
    }

    func setAllowSecrets(_ enabled: Bool) {
        if case let .approveEverything(deadline) = mode, deadline > Date() {
            allowSecrets = enabled
        } else {
            allowSecrets = false
        }
    }

    func current(now: Date = Date()) -> ApprovalMode { policy(now: now).mode }

    func policy(now: Date = Date()) -> ApprovalPolicy {
        if case let .approveEverything(deadline) = mode, now >= deadline {
            mode = .auto
            allowSecrets = false
        }
        return ApprovalPolicy(mode: mode, allowSecrets: allowSecrets, revision: "test")
    }

    func snapshot() -> ApprovalPolicy { policy() }
}
