import Foundation
import Security

struct StoredSecret: Codable {
    let name: String
    let hosts: [String]

    func permits(host: String, requiringExplicitHost: Bool = false) -> Bool {
        let normalized = host.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !normalized.isEmpty else { return false }
        return (hosts.isEmpty && !requiringExplicitHost) || hosts.contains(normalized)
    }
}

final class SecretStore {
    enum Error: LocalizedError {
        case invalidName
        case invalidHost(String)
        case secretNotFound(String)
        case cannotRemoveLastHost(String)
        case keychainError(OSStatus)
        case invalidMetadata(String)

        var errorDescription: String? {
            switch self {
            case .invalidName:
                return "Secret name must not be empty."
            case .invalidHost(let host):
                return "Invalid host: \(host)"
            case .secretNotFound(let name):
                return "Secret does not exist: \(name)"
            case .cannotRemoveLastHost(let name):
                return "Cannot remove the last allowed host from secret '\(name)': an empty host list allows all hosts."
            case .keychainError(let status):
                return SecCopyErrorMessageString(status, nil) as String? ?? "Keychain error: \(status)"
            case .invalidMetadata(let name):
                return "Stored secret metadata is invalid for secret: \(name)"
            }
        }
    }

    private let service: String
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(service: String = "dev.bradenrayhorn.vzm.secret") {
        self.service = service
    }

    func upsertSecret(named name: String, secret: String, hosts: [String]) throws {
        try upsertData(named: name, data: Data(secret.utf8), hosts: hosts)
    }

    func upsertData(named name: String, data: Data, hosts: [String] = []) throws {
        let normalizedName = try normalizeName(name)
        let normalizedHosts = try normalizeHosts(hosts)
        let metadata = StoredSecret(name: normalizedName, hosts: normalizedHosts)
        let metadataData = try encoder.encode(metadata)

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: normalizedName,
        ]

        let attributes: [String: Any] = [
            kSecAttrLabel as String: normalizedName,
            kSecAttrGeneric as String: metadataData,
            kSecValueData as String: data,
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        switch updateStatus {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            var createQuery = query
            attributes.forEach { createQuery[$0.key] = $0.value }
            let createStatus = SecItemAdd(createQuery as CFDictionary, nil)
            guard createStatus == errSecSuccess else {
                throw Error.keychainError(createStatus)
            }
        default:
            throw Error.keychainError(updateStatus)
        }
    }

    func readSecret(named name: String) throws -> String {
        let data = try readData(named: name)
        guard let secret = String(data: data, encoding: .utf8) else {
            throw Error.invalidMetadata(name)
        }
        return secret
    }

    func readData(named name: String) throws -> Data {
        let normalizedName = try normalizeName(name)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: normalizedName,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                throw Error.invalidMetadata(normalizedName)
            }
            return data
        case errSecItemNotFound:
            throw Error.secretNotFound(normalizedName)
        default:
            throw Error.keychainError(status)
        }
    }

    func listSecrets() throws -> [StoredSecret] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw Error.keychainError(status)
        }

        let items = result as? [[String: Any]] ?? []
        return try items.map { attributes in
            guard
                let name = attributes[kSecAttrAccount as String] as? String,
                let metadataData = attributes[kSecAttrGeneric as String] as? Data
            else {
                throw Error.invalidMetadata(attributes[kSecAttrAccount as String] as? String ?? "<unknown>")
            }

            let metadata = try decoder.decode(StoredSecret.self, from: metadataData)
            guard metadata.name == name else {
                throw Error.invalidMetadata(name)
            }
            return metadata
        }
        .sorted { $0.name < $1.name }
    }

    func removeSecret(named name: String) throws {
        let normalizedName = try normalizeName(name)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: normalizedName,
        ]

        let status = SecItemDelete(query as CFDictionary)
        switch status {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            throw Error.secretNotFound(normalizedName)
        default:
            throw Error.keychainError(status)
        }
    }

    func addHost(_ host: String, toSecretNamed name: String) throws {
        let normalizedHost = try normalizeHosts([host])[0]
        try updateHosts(named: name) { hosts in
            hosts + [normalizedHost]
        }
    }

    func removeHost(_ host: String, fromSecretNamed name: String) throws {
        let normalizedHost = try normalizeHosts([host])[0]
        try updateHosts(named: name) { hosts in
            guard hosts.contains(normalizedHost) else {
                return hosts
            }
            guard hosts.count > 1 else {
                throw Error.cannotRemoveLastHost(name)
            }
            return hosts.filter { $0 != normalizedHost }
        }
    }

    private func updateHosts(named name: String, transform: ([String]) throws -> [String]) throws {
        let normalizedName = try normalizeName(name)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: normalizedName,
        ]
        var readQuery = query
        readQuery[kSecReturnAttributes as String] = true
        readQuery[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let readStatus = SecItemCopyMatching(readQuery as CFDictionary, &result)
        switch readStatus {
        case errSecSuccess:
            break
        case errSecItemNotFound:
            throw Error.secretNotFound(normalizedName)
        default:
            throw Error.keychainError(readStatus)
        }

        guard
            let attributes = result as? [String: Any],
            let metadataData = attributes[kSecAttrGeneric as String] as? Data,
            let metadata = try? decoder.decode(StoredSecret.self, from: metadataData),
            metadata.name == normalizedName
        else {
            throw Error.invalidMetadata(normalizedName)
        }

        let hosts = try normalizeHosts(metadata.hosts)
        let updatedHosts = try normalizeHosts(transform(hosts))
        guard updatedHosts != metadata.hosts else {
            return
        }

        let updatedMetadata = StoredSecret(name: normalizedName, hosts: updatedHosts)
        let updateAttributes: [String: Any] = [
            kSecAttrGeneric as String: try encoder.encode(updatedMetadata),
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        switch updateStatus {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            throw Error.secretNotFound(normalizedName)
        default:
            throw Error.keychainError(updateStatus)
        }
    }

    private func normalizeName(_ name: String) throws -> String {
        let normalized = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else {
            throw Error.invalidName
        }
        return normalized
    }

    private func normalizeHosts(_ hosts: [String]) throws -> [String] {
        var normalizedHosts: [String] = []
        var seen = Set<String>()

        for host in hosts {
            let normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !normalizedHost.isEmpty else {
                throw Error.invalidHost(host)
            }
            if seen.insert(normalizedHost).inserted {
                normalizedHosts.append(normalizedHost)
            }
        }

        return normalizedHosts.sorted()
    }
}
