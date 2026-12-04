/// One background executor owns policy, engine evaluation, and consent commits.
/// UI presentation stays on MainActor; awaiting a prompt does not block this actor.
@globalActor
actor ApprovalExecutor {
    static let shared = ApprovalExecutor()
}
