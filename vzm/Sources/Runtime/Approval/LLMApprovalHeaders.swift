import Foundation

/// Shared HTTP header recognition for LLM approval engines.
enum LLMApprovalHeaders {
    private static let versionRegex = try! NSRegularExpression(
        pattern: #"\Av?[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:-[A-Za-z0-9.-]{1,32})?\z"#
    )
    private static let sessionRegex = try! NSRegularExpression(
        pattern: #"\A[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\z"#
    )
    private static let dateRegex = try! NSRegularExpression(pattern: #"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z"#)
    private static let betaRegex = try! NSRegularExpression(pattern: #"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\z"#)
    private static let numberRegex = try! NSRegularExpression(pattern: #"\A[0-9]{1,10}\z"#)

    static func secretName(in request: ProxyApprovalRequest, authName: String) -> String? {
        let headers = request.headers.map(normalized)
        let auth = headers.filter { $0.name == "authorization" || $0.name == "x-api-key" }
        guard auth.count == 1, auth[0].name == authName else { return nil }
        let credential = authName == "authorization" ? String(auth[0].value.trimmingPrefix("Bearer ")) : auth[0].value
        guard authName != "authorization" || auth[0].value.hasPrefix("Bearer "),
              credential.hasPrefix("{vzm:"), credential.hasSuffix("}") else { return nil }
        let secret = String(credential.dropFirst(5).dropLast())
        guard !secret.isEmpty, secret == secret.trimmingCharacters(in: .whitespacesAndNewlines),
              !secret.contains(where: { "{}\r\n".contains($0) }) else { return nil }
        return secret
    }

    private static func normalized(_ header: ProxyApprovalHeader) -> ProxyApprovalHeader {
        ProxyApprovalHeader(
            name: header.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            value: header.value.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    static func requiringConsent(in request: ProxyApprovalRequest, for protocolKind: LLMEndpoint.ProtocolKind) -> [ProxyApprovalHeader] {
        request.headers.map(normalized).filter { header in
            // User-Agent is deliberately left to the service's existing explicit approval.
            if ApprovalHeaderMasker.isSafe(header, in: request) { return false }
            let value = header.value
            switch header.name {
            case "authorization", "x-api-key":
                return false // Callers validate credentials and scope secret consent separately.
            case "x-stainless-lang":
                return value != "js"
            case "x-stainless-runtime":
                return !["node", "bun", "deno"].contains(value)
            case "x-stainless-os":
                return !["Linux", "MacOS", "Windows", "FreeBSD", "OpenBSD", "Android", "iOS", "Unknown"].contains(value)
            case "x-stainless-arch":
                return !["arm64", "x64", "arm", "x32", "unknown"].contains(value)
            case "x-stainless-package-version", "x-stainless-runtime-version":
                return !test(Self.versionRegex, value)
            case "x-stainless-retry-count":
                return !number(value, atMost: 100)
            case "x-stainless-timeout":
                return !number(value, atMost: 86_400)
            case "content-length":
                return !number(value, atMost: 1_073_741_824)
            case "x-session-id", "session_id", "x-client-request-id", "x-session-affinity":
                // A bounded metadata channel, not an authentication token.
                return !test(Self.sessionRegex, value)
            case "http-referer":
                return value != "https://pi.dev"
            case "x-openrouter-title":
                return value != "pi"
            case "x-openrouter-categories":
                return value != "cli-agent"
            case "anthropic-version" where protocolKind == .anthropicMessages:
                return !test(Self.dateRegex, value)
            case "anthropic-dangerous-direct-browser-access" where protocolKind == .anthropicMessages:
                return value != "true"
            case "anthropic-beta" where protocolKind == .anthropicMessages:
                let features = value.split(separator: ",", omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                return features.count > 16 || !features.allSatisfy {
                    $0.count <= 128 && test(Self.betaRegex, $0)
                }
            default:
                return true
            }
        }
    }

    // Defensive sanity caps, not provider API limits.
    private static func number(_ value: String, atMost maximum: UInt64) -> Bool {
        test(Self.numberRegex, value) && UInt64(value).map { $0 <= maximum } == true
    }

    private static func test(_ regex: NSRegularExpression, _ value: String) -> Bool {
        regex.firstMatch(in: value, range: NSRange(value.startIndex..<value.endIndex, in: value)) != nil
    }
}
