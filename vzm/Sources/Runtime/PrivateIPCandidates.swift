import Darwin
import Foundation

/// Host-side preferences for one VM. Only candidates, never active grants, are stored.
struct PrivateIPCandidates {
    let file: URL

    func load() throws -> Set<String> {
        let data: Data
        do {
            data = try Data(contentsOf: file)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return []
        }
        return Set(try JSONDecoder().decode([String].self, from: data).map(PrivateIPAddress.parse))
    }

    func save(_ addresses: Set<String>) throws {
        try JSONEncoder().encode(addresses.sorted()).write(to: file, options: .atomic)
    }
}

enum PrivateIPAddress {
    /// Parse a literal only; no DNS lookups, scopes, or wildcard grants.
    static func parse(_ input: String) throws -> String {
        let ip = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ip.utf8.contains(0), !ip.contains("%") else { throw invalidAddress }

        // Darwin accepts zero-padded octets as decimal; other parsers may read
        // them as octal. Check dotted tails too, without restricting IPv6 hextets.
        if ip.contains("."), let dotted = ip.split(separator: ":").last,
           dotted.split(separator: ".").contains(where: { $0.count > 1 && $0.first == "0" }) {
            throw NSError(domain: "Open", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Remove leading zeros from IPv4 octets, e.g. use 10.0.0.8 instead of 10.0.0.008."
            ])
        }

        var v4 = in_addr()
        if inet_pton(AF_INET, ip, &v4) == 1 {
            return try withUnsafeBytes(of: &v4) { try privateIPv4(Array($0)) }
        }

        var v6 = in6_addr()
        guard inet_pton(AF_INET6, ip, &v6) == 1 else { throw invalidAddress }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        if bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 && bytes[11] == 255 {
            return try privateIPv4(Array(bytes.suffix(4)))
        }
        guard bytes[0] & 0xfe == 0xfc else { throw invalidAddress }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &v6, &buffer, socklen_t(buffer.count)) != nil else { throw invalidAddress }
        return String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// The proxy still sends the exact numeric dial target on the wire. The
    /// port must be valid, but it is not part of the grant lookup.
    static func fromDialTarget(_ target: String) -> String? {
        guard let separator = target.lastIndex(of: ":") else { return nil }
        let port = target[target.index(after: separator)...]
        guard !port.isEmpty, port.utf8.allSatisfy({ (48...57).contains($0) }),
              let number = UInt16(port), number > 0 else { return nil }
        let host = target[..<separator]
        if host.first == "[", host.last == "]", host.contains(":") {
            return try? parse(String(host.dropFirst().dropLast()))
        }
        guard !host.contains(":") else { return nil }
        return try? parse(String(host))
    }

    private static func privateIPv4(_ bytes: [UInt8]) throws -> String {
        guard bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) ||
              (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 100 && (64...127).contains(bytes[1])) else {
            throw invalidAddress
        }
        return bytes.map { String($0) }.joined(separator: ".")
    }

    private static var invalidAddress: NSError {
        NSError(domain: "Open", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Enter a private or CGNAT IP address without a port, such as 10.0.0.2 or fd00::2."
        ])
    }
}
