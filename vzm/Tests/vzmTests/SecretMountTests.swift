import XCTest
@testable import vzm

final class SecretMountTests: XCTestCase {
    func testRejectsUnsafeNamesAndDestinations() {
        for argument in ["", ".", "..", "a/b", "a b", "=~/.talos/config", "name=", "name=~/",
                         "name=/etc/file", "name=~other/.talos/config", "name=~/../a", "name=~/a//b",
                         "name=~/a/./b", "name=~/a/", "name=~/a\0b"] {
            XCTAssertThrowsError(try VMSecretMount(argument: argument), argument)
        }
    }

    func testRejectsDuplicateNamesAndOverlappingDestinations() throws {
        for args in [["one", "one=~/alias"], ["one=~/a", "two=~/a"], ["one=~/a", "two=~/a/b"]] {
            let mounts = try args.map(VMSecretMount.init(argument:))
            XCTAssertThrowsError(try VMSecretMount.validate(mounts))
        }
        XCTAssertNoThrow(try VMSecretMount.validate([VMSecretMount(argument: "one=~/.config/a"),
                                                     VMSecretMount(argument: "two=~/.config/b")]))
    }

    func testOldManifestAndNewManifestRoundTrip() throws {
        let old = Data(#"{"name":"dev","root":"base","sshPort":2222}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(VMManifest.self, from: old).secretMounts, [])
        let mounts = [try VMSecretMount(argument: "talos=~/.talos/config")]
        let manifest = VMManifest(name: "dev", root: "base", sshPort: 2222, cpuCount: 4, memoryGB: 8,
                                  secretMounts: mounts)
        let encoded = try JSONEncoder().encode(manifest)
        XCTAssertEqual(try JSONDecoder().decode(VMManifest.self, from: encoded).secretMounts, mounts)
    }

    func testManifestRejectsShareOrDiskUnderSecrets() throws {
        let paths = ["/secrets", "/secrets/foo", "/other/../secrets/./foo", "//secrets//foo", "/"]
        for path in paths {
            let share = VMShare(tag: "tag", hostPath: "/private/tmp", mountPath: path)
            let disk = VMDiskMount(name: "disk", mountPath: path)
            for manifest in [
                VMManifest(name: "dev", root: "base", sshPort: 2222, cpuCount: 4, memoryGB: 8,
                           shares: [share], secretMounts: [VMSecretMount(name: "file")]),
                VMManifest(name: "dev", root: "base", sshPort: 2222, cpuCount: 4, memoryGB: 8,
                           disks: [disk], secretMounts: [VMSecretMount(name: "file")]),
            ] {
                let encoded = try JSONEncoder().encode(manifest)
                XCTAssertThrowsError(try JSONDecoder().decode(VMManifest.self, from: encoded), path)
            }
        }
    }

    func testFrameOnlyReadsConfiguredFilesAndPreservesExactBytes() throws {
        let mounts = [try VMSecretMount(argument: "talos=~/.talos/config"), VMSecretMount(name: "kube")]
        let values = ["talos": Data([0x20, 0x00, 0xff, 0x0a]), "kube": Data(" two\n\n".utf8)]
        var reads: [String] = []
        let frame = try FileSecrets.makeFrame(for: mounts) { name in
            reads.append(name)
            return try XCTUnwrap(values[name])
        }
        XCTAssertEqual(reads, ["talos", "kube"])
        XCTAssertEqual(String(decoding: frame, as: UTF8.self), "talos\t~/.talos/config\nIAD/Cg==\nkube\t\nIHR3bwoK\n\n")
    }

    func testFrameFailsOnMissingOrOversizeSecret() {
        let mounts = [VMSecretMount(name: "kube")]
        XCTAssertThrowsError(try FileSecrets.makeFrame(for: mounts) { throw SecretStore.Error.secretNotFound($0) })
        XCTAssertThrowsError(try FileSecrets.makeFrame(for: mounts) { _ in
            Data(repeating: 1, count: FileSecrets.maximumFileBytes + 1)
        })
        let many = (0..<5).map { VMSecretMount(name: "file\($0)") }
        XCTAssertThrowsError(try FileSecrets.makeFrame(for: many) { _ in
            Data(repeating: 1, count: FileSecrets.maximumFileBytes)
        })
    }
}
