import Foundation

struct VMSecretMount: Codable, Equatable {
    let name: String
    let destination: String?

    init(name: String, destination: String? = nil) {
        self.name = name
        self.destination = destination
    }

    init(argument: String) throws {
        let parts = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        self.init(name: String(parts.first ?? ""), destination: parts.count == 2 ? String(parts[1]) : nil)
        try Self.validate([self])
    }

    static func validateName(_ name: String) throws {
        guard let first = name.utf8.first, isAlphanumeric(first), isPathComponent(name) else {
            throw SecretMountError.invalidName(name)
        }
    }

    static func validate(_ mounts: [Self]) throws {
        guard mounts.count <= FileSecrets.maximumMounts else { throw SecretMountError.tooManyMounts }
        var names = Set<String>()
        var destinations: [String] = []
        for mount in mounts {
            try validateName(mount.name)
            guard names.insert(mount.name).inserted else { throw SecretMountError.duplicateName(mount.name) }
            guard let destination = mount.destination else { continue }
            guard destination.utf8.count > 2, destination.utf8.count <= 512, destination.hasPrefix("~/"),
                  destination.dropFirst(2).split(separator: "/", omittingEmptySubsequences: false)
                    .allSatisfy({ isPathComponent(String($0)) }) else {
                throw SecretMountError.invalidDestination(destination)
            }
            guard !destinations.contains(where: {
                destination == $0 || destination.hasPrefix($0 + "/") || $0.hasPrefix(destination + "/")
            }) else {
                throw SecretMountError.conflictingDestination(destination)
            }
            destinations.append(destination)
        }
    }

    private static func isPathComponent(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 128 && text != "." && text != ".." &&
            text.utf8.allSatisfy { isAlphanumeric($0) || $0 == 46 || $0 == 95 || $0 == 45 }
    }

    private static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
    }
}

enum FileSecrets {
    static let service = "dev.bradenrayhorn.vzm.file-secret"
    static let mountPath = "/secrets"
    static let bootArgument = "vzm.secrets=1"
    static let maximumMounts = 32
    static let maximumFileBytes = 64 * 1024
    static let maximumTotalBytes = 256 * 1024

    // For each file, one NAME<TAB>DESTINATION line and one base64 line; a blank header ends the bundle.
    static func makeFrame(for mounts: [VMSecretMount], read: (String) throws -> Data) throws -> Data {
        try VMSecretMount.validate(mounts)
        var total = 0
        var frame = Data()
        for mount in mounts {
            let data = try read(mount.name)
            try validateFile(data, named: mount.name)
            total += data.count
            guard total <= maximumTotalBytes else { throw SecretMountError.bundleTooLarge }
            frame.append(contentsOf: "\(mount.name)\t\(mount.destination ?? "")\n".utf8)
            frame.append(data.base64EncodedData())
            frame.append(0x0a)
        }
        frame.append(0x0a)
        return frame
    }

    static func validateFile(_ data: Data, named name: String) throws {
        guard !data.isEmpty, data.count <= maximumFileBytes else { throw SecretMountError.invalidSize(name) }
    }

}

enum SecretMountError: LocalizedError {
    case invalidName(String)
    case duplicateName(String)
    case invalidDestination(String)
    case conflictingDestination(String)
    case tooManyMounts
    case invalidSize(String)
    case bundleTooLarge
    case conflictingMountPath(String)
    case transportFailed
    case guestRejected
    case timedOut

    var errorDescription: String? {
        switch self {
        case .invalidName(let name): return "Invalid file secret name '\(name)'. Use 1–128 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit."
        case .duplicateName(let name): return "File secret '\(name)' is mounted more than once."
        case .invalidDestination(let path): return "Invalid secret destination '\(path)'. Use a guest home-relative path such as ~/.talos/config, without empty, '.' or '..' components."
        case .conflictingDestination(let path): return "Conflicting secret destination: \(path)"
        case .tooManyMounts: return "At most \(FileSecrets.maximumMounts) file secrets can be mounted."
        case .invalidSize(let name): return "File secret '\(name)' must contain 1–\(FileSecrets.maximumFileBytes) bytes."
        case .bundleTooLarge: return "The combined secret files exceed the boot bundle size limit."
        case .conflictingMountPath(let path): return "Share or disk mount conflicts with \(FileSecrets.mountPath): \(path)"
        case .transportFailed: return "The secret mount connection closed before the guest confirmed installation."
        case .guestRejected: return "The guest could not install secret mounts. See the guest console for details."
        case .timedOut: return "The guest did not confirm secret mounts before the timeout. Make sure its root bundle supports secret mounts."
        }
    }
}
