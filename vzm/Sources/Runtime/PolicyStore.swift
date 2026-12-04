import Darwin
import Foundation
import NIOCore

/// The host is the sole policy authority. The proxy queries it for each new
/// connection/destination; closing the revocation channel cancels existing traffic.
@ApprovalExecutor
final class PolicyStore {
    nonisolated static let shared = PolicyStore()

    private(set) var mode: ApprovalMode = .auto
    private(set) var allowSecrets = false
    private(set) var endpoints: [String] = []
    // Host-local token for rejecting stale prompts and endpoint confirmations;
    // it is never sent to, or acknowledged by, the proxy.
    private(set) var revision = UUID().uuidString
    private(set) var error: String?

    private var channel: Channel?
    private var domains: [String] = []
    private var expirationTask: Task<Void, Never>?
    private var observer: AsyncStream<ApprovalPolicy>.Continuation?

    nonisolated init() {}

    var isConnected: Bool { channel?.isActive == true }
    func select(_ mode: ApprovalMode) {
        expirationTask?.cancel()
        self.mode = mode
        allowSecrets = false
        if mode != .open { endpoints = [] }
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
                       endpoints: endpoints, error: error)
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

    func configure(domains: [String]) {
        self.domains = domains
        endpoints = []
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
        let intercept = port == 443 && (mode != .open || domains.contains(host))
        return ProxyNetworkDecision(approved: true, open: mode == .open, intercept: intercept)
    }

    func permitsPrivateEndpoint(_ address: String) -> Bool {
        expire()
        // Go sends the canonical numeric IP:port after DNS resolution and
        // independently rejects host-owned and special-purpose addresses.
        return isConnected && mode == .open && endpoints.contains(address)
    }

    func detach() {
        endpoints = []
        changed()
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

    @discardableResult
    func add(_ candidates: [String], revision: String) -> Bool {
        guard mode == .open, self.revision == revision else {
            error = "Open session changed. Add the endpoint again."
            publish()
            return false
        }
        endpoints = Array(Set(endpoints + candidates)).sorted()
        changed()
        return true
    }

    func remove(_ endpoint: String) {
        guard mode == .open else { return }
        endpoints.removeAll { $0 == endpoint }
        changed()
    }

    nonisolated static func resolve(endpoint: String) throws -> [String] {
        let endpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let host: String
        let portText: String
        if endpoint.hasPrefix("["), let closing = endpoint.firstIndex(of: "]"),
           endpoint[endpoint.index(after: closing)...].hasPrefix(":") {
            host = String(endpoint[endpoint.index(after: endpoint.startIndex)..<closing])
            portText = String(endpoint[endpoint.index(closing, offsetBy: 2)...])
        } else {
            let parts = endpoint.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw invalidEndpoint() }
            host = String(parts[0])
            portText = String(parts[1])
        }
        guard !host.isEmpty, !portText.isEmpty,
              portText.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = UInt16(portText), port > 0 else { throw invalidEndpoint() }
        return try resolve(host: host, port: port)
    }

    nonisolated private static func invalidEndpoint() -> NSError {
        NSError(domain: "Open", code: 2, userInfo: [
            NSLocalizedDescriptionKey: "Enter an IP or hostname and port, e.g. 10.0.0.2:5432 or [fd00::2]:5432."
        ])
    }

    // Grants pin the resolved IPs, never the name.
    // Go independently rejects host-owned/special addresses on every actual dial.
    nonisolated static func resolve(host: String, port: UInt16) throws -> [String] {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_NUMERICSERV
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &result)
        guard status == 0 else {
            throw NSError(domain: "DNS", code: Int(status), userInfo: [NSLocalizedDescriptionKey: String(cString: gai_strerror(status))])
        }
        defer { freeaddrinfo(result) }
        var endpoints: Set<String> = []
        var cursor = result
        while let entry = cursor {
            defer { cursor = entry.pointee.ai_next }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(entry.pointee.ai_addr, entry.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = String(cString: buffer)
            // Only private/CGNAT exceptions are meaningful. Other ranges are never grantable.
            let bytes = ip.split(separator: ".").compactMap { UInt8($0) }
            let privateV4 = bytes.count == 4 && (bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) || (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 100 && (64...127).contains(bytes[1])))
            let privateV6 = ip.lowercased().hasPrefix("fc") || ip.lowercased().hasPrefix("fd")
            if !ip.contains("%") && (privateV4 || privateV6) {
                endpoints.insert(ip.contains(":") ? "[\(ip)]:\(port)" : "\(ip):\(port)")
            }
        }
        guard !endpoints.isEmpty else {
            throw NSError(domain: "Open", code: 1, userInfo: [NSLocalizedDescriptionKey: "No private or CGNAT addresses found."])
        }
        return endpoints.sorted()
    }
}
