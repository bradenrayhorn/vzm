import Foundation

/// Host-authoritative list of extra destinations to intercept as HTTPS.
struct HTTPSIntercepts {
    static let filename = "https-intercepts.json"

    let file: URL

    func load() throws -> Set<String> {
        do {
            let data: Data
            do {
                data = try Data(contentsOf: file)
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                return []
            }
            return Set(try JSONDecoder().decode([String].self, from: data).map(Self.parse))
        } catch {
            throw HTTPSInterceptsError.cannotLoad(file, error)
        }
    }

    func save(_ entries: Set<String>, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(entries.sorted()).write(to: file, options: .atomic)
    }

    static func parse(_ argument: String) throws -> String {
        let input = argument.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = input.lastIndex(of: ":"), colon != input.startIndex else {
            throw HTTPSInterceptsError.invalidEntry(argument)
        }

        let rawHost = String(input[..<colon])
        guard !rawHost.contains(":") else {
            throw HTTPSInterceptsError.invalidEntry(argument)
        }

        let host = DomainName.normalize(rawHost)
        let portText = input[input.index(after: colon)...]
        guard validHostname(host), !portText.isEmpty,
              portText.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = UInt16(portText), port > 0 else {
            throw HTTPSInterceptsError.invalidEntry(argument)
        }
        return "\(host):\(port)"
    }

    private static func validHostname(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= 253 else { return false }
        return host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            guard !label.isEmpty, label.utf8.count <= 63, label.first != "-", label.last != "-" else {
                return false
            }
            return label.utf8.allSatisfy {
                ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 45
            }
        }
    }
}

enum HTTPSInterceptsError: LocalizedError {
    case invalidEntry(String)
    case cannotLoad(URL, Error)

    var errorDescription: String? {
        switch self {
        case .invalidEntry(let entry):
            return "Invalid HTTPS intercept '\(entry)'. Expected domain:port, such as api.example.com:8443."
        case .cannotLoad(let url, let error):
            return "Couldn't load HTTPS intercepts at \(url.path): \(error.localizedDescription)"
        }
    }
}
