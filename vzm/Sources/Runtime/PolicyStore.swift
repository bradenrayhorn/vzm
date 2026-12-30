import Foundation
import NIOCore

/// The host is the sole policy authority. The proxy queries it for each new
/// connection/destination; closing the revocation channel cancels existing traffic.
@ApprovalExecutor
final class PolicyStore {
    nonisolated static let shared = PolicyStore()

    private(set) var mode: ApprovalMode = .auto
    private(set) var allowSecrets = false
    // Unlike revision, this stays stable across proxy reconnects and edits within a session.
    private(set) var openSessionID = UUID().uuidString
    private var candidateStore: PrivateIPCandidates?
    private var candidates: Set<String> = []
    private var enabledPrivateIPs: Set<String> = []
    private var candidateError: String?
    // Host-local token for rejecting stale prompts; never sent to the proxy.
    private(set) var revision = UUID().uuidString
    private(set) var error: String?

    private var channel: Channel?
    private var domains: [String] = []
    private var httpsIntercepts: Set<String> = []
    private var expirationTask: Task<Void, Never>?
    private var observer: AsyncStream<ApprovalPolicy>.Continuation?

    nonisolated init() {}

    var isConnected: Bool { channel?.isActive == true }
    func select(_ mode: ApprovalMode) {
        expirationTask?.cancel()
        if self.mode != .open && mode == .open { openSessionID = UUID().uuidString }
        self.mode = mode
        allowSecrets = false
        if mode != .open { enabledPrivateIPs = [] }
        changed()
        guard case let .approveEverything(deadline) = mode else { return }
        expirationTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(0, deadline.timeIntervalSinceNow)))
            guard !Task.isCancelled else { return }
            self?.select(.auto)
        }
    }

    func setAllowSecrets(_ enabled: Bool) {
        expire()
        guard case .approveEverything = mode else { return }
        allowSecrets = enabled
        changed()
    }

    // Reads enforce expiration too, even when the timer has not run yet.
    func expire(now: Date = Date()) {
        if case let .approveEverything(deadline) = mode, now >= deadline { select(.auto) }
    }

    func snapshot() -> ApprovalPolicy {
        expire()
        return value
    }

    private var value: ApprovalPolicy {
        ApprovalPolicy(mode: mode, allowSecrets: allowSecrets, revision: revision,
                       openSessionID: openSessionID, privateIPCandidates: candidates.sorted(),
                       enabledPrivateIPs: enabledPrivateIPs,
                       error: error ?? candidateError)
    }

    // A single UI projection consumes this ordered stream. Slow UI rendering
    // may skip intermediate values, but never overwrites newer state with older state.
    func updates() -> AsyncStream<ApprovalPolicy> {
        let initial = snapshot()
        observer?.finish()
        let (stream, continuation) = AsyncStream<ApprovalPolicy>.makeStream(bufferingPolicy: .bufferingNewest(1))
        observer = continuation
        continuation.yield(initial)
        return stream
    }

    private func publish() { observer?.yield(value) }

    func configure(domains: [String], candidateFile: URL? = nil, httpsIntercepts: Set<String> = []) {
        self.domains = domains
        self.httpsIntercepts = httpsIntercepts
        clearPrivateIPs()
        if let candidateFile {
            let storage = PrivateIPCandidates(file: candidateFile)
            do {
                candidates = try storage.load()
                candidateStore = storage
            } catch {
                candidateError = "Couldn't load saved private IPs: \(error.localizedDescription)"
            }
        }
        changed()
    }

    func subscribe(_ channel: Channel) {
        guard channel.isActive else { return }
        invalidateConnections()
        self.channel = channel
        revision = UUID().uuidString
        error = nil
        channel.closeFuture.whenComplete { _ in
            Task { @ApprovalExecutor in
                guard self.channel === channel else { return }
                self.channel = nil
                self.revision = UUID().uuidString
                self.error = "Proxy disconnected; networking is blocked until reconnected."
                self.publish()
            }
        }
        publish()
        // This is only a readiness handshake, not a replicated policy or ACK.
        channel.writeAndFlush(channel.allocator.buffer(string: "{\"type\":\"NETWORK_READY\"}\n"))
            .whenFailure { _ in channel.close(promise: nil) }
    }

    func connectionDecision(host: String, port: String) -> ProxyNetworkDecision {
        expire()
        guard isConnected, let port = UInt16(port), port > 0 else {
            return ProxyNetworkDecision(approved: false)
        }
        let host = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let intercept = httpsIntercepts.contains("\(host):\(port)") ||
            (port == 443 && (mode != .open || domains.contains(host)))
        return ProxyNetworkDecision(approved: true, open: mode == .open, intercept: intercept)
    }

    func permitsPrivateEndpoint(_ address: String) -> Bool {
        expire()
        // Go independently rejects host-owned and special-purpose addresses.
        guard isConnected, mode == .open, let ip = PrivateIPAddress.fromDialTarget(address) else { return false }
        return enabledPrivateIPs.contains(ip)
    }

    func detach() {
        clearPrivateIPs()
        changed()
    }

    private func clearPrivateIPs() {
        openSessionID = UUID().uuidString
        enabledPrivateIPs = []
        candidates = []
        candidateStore = nil
        candidateError = nil
    }

    private func invalidateConnections() {
        let old = channel
        channel = nil
        old?.close(promise: nil)
    }

    private func changed() {
        revision = UUID().uuidString
        invalidateConnections()
        publish()
    }

    func addPrivateIP(_ input: String, sessionID: String) throws {
        guard mode == .open else {
            throw privateIPError("Switch to Open mode to add a private IP.")
        }
        guard sessionID == openSessionID else {
            throw privateIPError("Open session changed. Add the IP again.")
        }
        guard let candidateStore else {
            throw privateIPError(candidateError ?? "The VM isn't ready to save private IPs.")
        }
        let ip = try PrivateIPAddress.parse(input)
        if !candidates.contains(ip) {
            let updated = candidates.union([ip])
            do {
                try candidateStore.save(updated)
            } catch {
                throw privateIPError("Couldn't save private IP: \(error.localizedDescription)")
            }
            candidates = updated
        }
        setPrivateIP(ip, enabled: true, sessionID: sessionID)
    }

    func setPrivateIP(_ ip: String, enabled: Bool, sessionID: String) {
        guard mode == .open, sessionID == openSessionID, candidates.contains(ip),
              enabledPrivateIPs.contains(ip) != enabled else { return }
        if enabled { enabledPrivateIPs.insert(ip) } else { enabledPrivateIPs.remove(ip) }
        changed()
    }

    func forgetPrivateIP(_ ip: String, sessionID: String) {
        guard mode == .open, sessionID == openSessionID, candidates.contains(ip), let candidateStore else { return }
        // Revocation must not depend on saving preferences.
        setPrivateIP(ip, enabled: false, sessionID: sessionID)
        let updated = candidates.subtracting([ip])
        do {
            try candidateStore.save(updated)
        } catch {
            candidateError = "Couldn't forget private IP: \(error.localizedDescription)"
            publish()
            return
        }
        candidates = updated
        candidateError = nil
        publish()
    }

    private func privateIPError(_ message: String) -> NSError {
        NSError(domain: "Open", code: 2, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
