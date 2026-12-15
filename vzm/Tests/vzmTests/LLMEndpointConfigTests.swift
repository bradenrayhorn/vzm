import XCTest
@testable import vzm

final class LLMEndpointConfigTests: XCTestCase {
    private func withConfigFile(_ body: (URL) throws -> Void) throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        try body(directory.appendingPathComponent(LLMEndpointConfig.filename))
    }

    func testCreatesDefaultsAndDoesNotOverwriteEdits() throws {
        try withConfigFile { url in
            let defaults = try LLMEndpointConfig.loadOrCreate(at: url)
            XCTAssertEqual(defaults.count, 7)
            XCTAssertEqual(Set(defaults.map(\.host)), [
                "openrouter.ai", "api.deepinfra.com", "bedrock-mantle.us-east-1.api.aws",
                "bedrock-runtime.us-east-1.amazonaws.com",
            ])
            XCTAssertEqual(try LLMEndpointConfig.loadOrCreate(at: url), defaults)

            let custom = Data(#"{"endpoints":["https://router.example.com/v1/messages","https://router.example.com/v1/messages"]}"#.utf8)
            try custom.write(to: url)
            XCTAssertEqual(try LLMEndpointConfig.loadOrCreate(at: url), [LLMEndpoint("https://router.example.com/v1/messages")!])
            XCTAssertEqual(try Data(contentsOf: url), custom)

            try Data(#"{"endpoints":[]}"#.utf8).write(to: url)
            XCTAssertTrue(try LLMEndpointConfig.loadOrCreate(at: url).isEmpty)
        }
    }

    func testMalformedConfigIsNotReplacedByDefaults() throws {
        try withConfigFile { url in
            _ = try LLMEndpointConfig.loadOrCreate(at: url)
            for value in [
                "{",
                #"{"endpoint":[]}"#,
                #"{"endpoints":["https://router.example.com/v1/messages","http://example.com/v1/responses"]}"#,
            ] {
                let data = Data(value.utf8)
                try data.write(to: url)
                XCTAssertThrowsError(try LLMEndpointConfig.loadOrCreate(at: url)) {
                    XCTAssertTrue($0.localizedDescription.contains(url.path))
                    if value.contains("http://") {
                        XCTAssertTrue($0.localizedDescription.contains("Endpoint #2"))
                    }
                }
                XCTAssertEqual(try Data(contentsOf: url), data)
            }
        }
    }
}
