import Foundation

/// The allowlist lives on the host. It makes registries eligible for session
/// consent; granting consent never changes the file.
enum OCIRegistryConfig {
    static let filename = "oci-registries.json"
    private static let defaults = FileContents(registries: [])

    private struct FileContents: Codable {
        let registries: [String]
    }

    static var defaultRegistries: Set<OCIRegistry> { [] }

    static func loadOrCreate(at url: URL, fileManager: FileManager = .default) throws -> Set<OCIRegistry> {
        do {
            let data: Data
            do {
                data = try Data(contentsOf: url)
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                try fileManager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
                var initial = try encoder.encode(defaults)
                initial.append(0x0A)
                do {
                    try initial.write(to: url, options: .withoutOverwriting)
                } catch let error as CocoaError where error.code == .fileWriteFileExists {
                    // Another launch created the file first. Load it rather than replacing it.
                }
                data = try Data(contentsOf: url)
            }
            let config = try JSONDecoder().decode(FileContents.self, from: data)
            return try Set(config.registries.enumerated().map { index, value in
                guard let registry = OCIRegistry(value) else {
                    throw ConfigError.invalidRegistry(index + 1)
                }
                return registry
            })
        } catch {
            throw ConfigError.cannotLoad(url, error)
        }
    }

    private enum ConfigError: LocalizedError {
        case invalidRegistry(Int)
        case cannotLoad(URL, Error)

        var errorDescription: String? {
            switch self {
            case .invalidRegistry(let index):
                return "Registry #\(index) must be an exact HTTPS origin such as https://registry.example.com:5000."
            case .cannotLoad(let url, let error):
                return "Couldn't load OCI registry config at \(url.path): \(error.localizedDescription)"
            }
        }
    }
}
