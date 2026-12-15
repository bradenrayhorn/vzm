import Foundation

/// The allowlist lives on the host. It makes routes eligible for session
/// consent; granting consent never changes the file.
enum LLMEndpointConfig {
    static let filename = "llm-endpoints.json"
    private static let defaults = FileContents(endpoints: [
        "https://openrouter.ai/api/v1/chat/completions",
        "https://openrouter.ai/api/v1/messages",
        "https://openrouter.ai/api/v1/messages?beta=true",
        "https://openrouter.ai/api/v1/responses",
        "https://api.deepinfra.com/v1/openai/chat/completions",
        "https://bedrock-mantle.us-east-1.api.aws/v1/responses",
        "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions",
    ])

    private struct FileContents: Codable {
        let endpoints: [String]
    }

    static var defaultEndpoints: Set<LLMEndpoint> {
        Set(defaults.endpoints.compactMap(LLMEndpoint.init))
    }

    static func loadOrCreate(at url: URL, fileManager: FileManager = .default) throws -> Set<LLMEndpoint> {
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
            return try Set(config.endpoints.enumerated().map { index, value in
                guard let endpoint = LLMEndpoint(value) else {
                    throw ConfigError.invalidEndpoint(index + 1)
                }
                return endpoint
            })
        } catch {
            throw ConfigError.cannotLoad(url, error)
        }
    }

    private enum ConfigError: LocalizedError {
        case invalidEndpoint(Int)
        case cannotLoad(URL, Error)

        var errorDescription: String? {
            switch self {
            case .invalidEndpoint(let index):
                return "Endpoint #\(index) must be an exact HTTPS inference URL without an explicit port or fragment. Only Messages routes may use ?beta=true."
            case .cannotLoad(let url, let error):
                return "Couldn't load LLM endpoint config at \(url.path): \(error.localizedDescription)"
            }
        }
    }
}
