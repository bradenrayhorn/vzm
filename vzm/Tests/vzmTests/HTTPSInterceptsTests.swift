import XCTest
@testable import vzm

final class HTTPSInterceptsTests: XCTestCase {
    private func withFile(_ body: (URL) throws -> Void) throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        try body(directory.appendingPathComponent(HTTPSIntercepts.filename))
    }

    func testParsesNormalizesAndRejectsInvalidDestinations() throws {
        XCTAssertEqual(try HTTPSIntercepts.parse(" Example.COM.:8443 "), "example.com:8443")

        for invalid in [
            "", "example.com", ":8443", "example.com:", "example.com:0",
            "example.com:65536", "example.com:+443", "example.com:44a",
            "http://example.com:8443", "example.com:8443:9443", "bad_host.example:8443",
            "-bad.example:8443", "bad-.example:8443", "bad..example:8443",
        ] {
            XCTAssertThrowsError(try HTTPSIntercepts.parse(invalid), invalid)
        }
    }

    func testMissingFileLoadsEmptyAndSaveRoundTripsSorted() throws {
        try withFile { file in
            let store = HTTPSIntercepts(file: file)
            XCTAssertEqual(try store.load(), [])
            try store.save(["z.example:8443", "a.example:9443"])
            XCTAssertEqual(try store.load(), ["a.example:9443", "z.example:8443"])
        }
    }
}
