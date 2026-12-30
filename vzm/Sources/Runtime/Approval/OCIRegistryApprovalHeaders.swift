import Foundation

enum OCIRegistryAuthorization: Hashable {
    case none
    case secret(String)
}

/// Shared Basic-auth and header recognition for OCI registry approval engines.
enum OCIRegistryApprovalHeaders {
    private static let secretRegex = try! NSRegularExpression(pattern: #"\{vzm:([^}]+)\}"#)
    private static let contentLengthRegex = try! NSRegularExpression(pattern: #"\A[0-9]{1,12}\z"#)
    private static let contentRangeRegex = try! NSRegularExpression(
        pattern: #"\A(?:bytes )?[0-9]{1,12}-[0-9]{1,12}(?:/[0-9]{1,12})?\z"#
    )

    private static let mediaTypes: Set<String> = [
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.docker.distribution.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v1+prettyjws",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.container.image.v1+json",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
        "application/octet-stream",
        "application/json",
        "*/*",
    ]

    static func authorization(in request: ProxyApprovalRequest) -> OCIRegistryAuthorization? {
        let headers = request.headers.map(normalized)
        let authHeaders = headers.filter { $0.name == "authorization" }
        guard !authHeaders.isEmpty else {
            return request.secrets.isEmpty ? OCIRegistryAuthorization.none : nil
        }
        guard authHeaders.count == 1,
              let decoded = decodeBasicAuth(authHeaders[0].value),
              let text = String(data: decoded, encoding: .utf8) else { return nil }

        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        let names = secretRegex.matches(in: text, range: range).compactMap { match -> String? in
            guard let nameRange = Range(match.range(at: 1), in: text) else { return nil }
            return String(text[nameRange]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard names.count == 1, let secret = names.first, !secret.isEmpty,
              secret == secret.trimmingCharacters(in: .whitespacesAndNewlines),
              !secret.contains(where: { "{}\r\n".contains($0) }),
              request.secrets == [.init(name: secret, location: .authorizationHeader)]
        else { return nil }
        return .secret(secret)
    }

    static func requiringConsent(in request: ProxyApprovalRequest, registry: OCIRegistry) -> [ProxyApprovalHeader] {
        request.headers.map(normalized).filter { header in
            if ApprovalHeaderMasker.isSafe(header, in: request) { return false }
            let value = header.value
            if (header.name == "host" || header.name == ":authority"),
               value == registry.host || value == registry.authority {
                return false
            }
            switch header.name {
            case "authorization":
                return false
            case "accept":
                let types = value.split(separator: ",", omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                return types.isEmpty || !types.allSatisfy { mediaTypes.contains($0) }
            case "content-type":
                return !mediaTypes.contains(value.lowercased())
            case "content-length":
                return !test(Self.contentLengthRegex, value)
            case "content-range":
                return !test(Self.contentRangeRegex, value)
            case "docker-distribution-api-version":
                return value.lowercased() != "registry/2.0"
            case "expect":
                return value.lowercased() != "100-continue"
            default:
                return true
            }
        }
    }

    private static func decodeBasicAuth(_ value: String) -> Data? {
        let fields = value.split(whereSeparator: \.isWhitespace).map(String.init)
        guard fields.count == 2, fields[0].lowercased() == "basic" else { return nil }
        let encoded = fields[1]
        guard encoded.count % 4 != 1 else { return nil }
        let padded = encoded + String(repeating: "=", count: (4 - encoded.count % 4) % 4)
        return Data(base64Encoded: padded)
    }

    private static func normalized(_ header: ProxyApprovalHeader) -> ProxyApprovalHeader {
        ProxyApprovalHeader(
            name: header.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            value: header.value.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    private static func test(_ regex: NSRegularExpression, _ value: String) -> Bool {
        regex.firstMatch(in: value, range: NSRange(value.startIndex..<value.endIndex, in: value)) != nil
    }
}
