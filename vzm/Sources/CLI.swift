import ArgumentParser
import Foundation

struct VZM: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Manage VMs",
        subcommands: [Create.self, CreateDisk.self, Run.self, BuildRoot.self, Intercept.self, Secret.self]
    )
}

struct Intercept: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Manage destinations that should be intercepted as HTTPS on custom ports.",
        subcommands: [InterceptAdd.self, InterceptList.self, InterceptRemove.self],
        defaultSubcommand: InterceptList.self
    )
}

struct InterceptAdd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add")

    @Argument(help: "Destination to intercept, in the form domain:port.") var destination: String

    mutating func run() throws {
        let entry = try HTTPSIntercepts.parse(destination)
        let store = try httpsInterceptStore()
        var entries = try store.load()
        guard entries.insert(entry).inserted else {
            print("Already intercepting '\(entry)'")
            return
        }
        try store.save(entries)
        print("Added HTTPS intercept '\(entry)'")
    }
}

struct InterceptList: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List custom HTTPS intercept destinations.",
        aliases: ["view"]
    )

    mutating func run() throws {
        for entry in try httpsInterceptStore().load().sorted() {
            print(entry)
        }
    }
}

struct InterceptRemove: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "rm", aliases: ["remove"])

    @Argument(help: "Destination to remove, in the form domain:port.") var destination: String

    mutating func run() throws {
        let entry = try HTTPSIntercepts.parse(destination)
        let store = try httpsInterceptStore()
        var entries = try store.load()
        guard entries.remove(entry) != nil else {
            print("Not intercepting '\(entry)'")
            return
        }
        try store.save(entries)
        print("Removed HTTPS intercept '\(entry)'")
    }
}

private func httpsInterceptStore() throws -> HTTPSIntercepts {
    HTTPSIntercepts(file: try StorePaths().vzmDirectoryURL.appendingPathComponent(HTTPSIntercepts.filename))
}

struct Create: ParsableCommand {
    @Argument var name: String
    @Option var root: String
    @Option var sshPort: String
    @Option(name: .long, help: "Repeatable share mapping in the form HOST_PATH:GUEST_MOUNT_PATH")
    var share: [String] = []
    @Option(name: .long, help: "Repeatable disk mapping in the form DISK_NAME:GUEST_MOUNT_PATH")
    var disk: [String] = []
    @Option(name: .long, help: "Repeatable file secret: NAME or 'NAME=~/guest/path'.")
    var secret: [String] = []

    mutating func run() throws {
        guard let parsedSSHPort = UInt16(sshPort) else {
            throw ValidationError("Invalid --ssh-port: \(sshPort)")
        }

        let shares = try share.enumerated().map { index, value in
            try parseShare(value, index: index)
        }
        let disks = try disk.map(parseDisk)
        let secretMounts = try secret.map(VMSecretMount.init(argument:))

        let vmStore = try VMStore()
        let createdURL = try vmStore.createVM(named: name, root: root, sshPort: parsedSSHPort,
                                             shares: shares, disks: disks, secretMounts: secretMounts)
        print("Created VM '\(name)' at \(createdURL.path)")
    }

    private func parseShare(_ value: String, index: Int) throws -> VMShare {
        guard let separatorIndex = value.firstIndex(of: ":") else {
            throw ValidationError("Invalid --share '\(value)'. Expected HOST_PATH:GUEST_MOUNT_PATH")
        }

        let hostPath = String(value[..<separatorIndex])
        let mountPath = String(value[value.index(after: separatorIndex)...])

        guard !hostPath.isEmpty, !mountPath.isEmpty else {
            throw ValidationError("Invalid --share '\(value)'. Expected HOST_PATH:GUEST_MOUNT_PATH")
        }

        let resolvedHostPath = resolveHostPath(hostPath)
        return VMShare(tag: "vzmshare\(index)", hostPath: resolvedHostPath, mountPath: mountPath)
    }

    private func parseDisk(_ value: String) throws -> VMDiskMount {
        guard let separatorIndex = value.firstIndex(of: ":") else {
            throw ValidationError("Invalid --disk '\(value)'. Expected DISK_NAME:GUEST_MOUNT_PATH")
        }

        let diskName = String(value[..<separatorIndex])
        let mountPath = String(value[value.index(after: separatorIndex)...])

        guard !diskName.isEmpty, !mountPath.isEmpty else {
            throw ValidationError("Invalid --disk '\(value)'. Expected DISK_NAME:GUEST_MOUNT_PATH")
        }

        return VMDiskMount(name: diskName, mountPath: mountPath)
    }

    private func resolveHostPath(_ path: String, fileManager: FileManager = .default) -> String {
        let expandedPath = NSString(string: path).expandingTildeInPath
        let url: URL
        if expandedPath.hasPrefix("/") {
            url = URL(fileURLWithPath: expandedPath)
        } else {
            url = URL(fileURLWithPath: fileManager.currentDirectoryPath).appendingPathComponent(expandedPath)
        }
        return url.standardizedFileURL.path
    }
}

struct CreateDisk: ParsableCommand {
    @Argument var name: String
    @Option(name: .long, help: "Disk size in GiB")
    var sizeGB: UInt64

    mutating func run() throws {
        let diskStore = try DiskStore()
        let createdURL = try diskStore.createDisk(named: name, sizeGB: sizeGB)
        print("Created disk '\(name)' at \(createdURL.path)")
    }
}

struct Run: AsyncParsableCommand {
    @Argument var name: String
    @Option(name: .long, help: "Number of virtual CPUs.")
    var cpuCount: Int? = nil
    @Option(name: .long, help: "Memory size in GiB.")
    var memoryGB: UInt64? = nil

    mutating func run() async throws {
        if let cpuCount, cpuCount <= 0 {
            throw ValidationError("Invalid --cpu-count: must be greater than 0")
        }

        if let memoryGB, memoryGB <= 0 {
            throw ValidationError("Invalid --memory-gb: must be greater than 0")
        }

        let vmStore = try VMStore()
        let vm = try vmStore.loadVM(named: name)

        let rootStore = try RootStore()
        let root = try rootStore.loadRoot(named: vm.manifest.root)

        let resources = VMResources(
            cpuCount: cpuCount,
            memorySizeBytes: memoryGB.map { $0 * VMResources.gibibyte }
        )
        let runner = try await Runner(vmBundle: vm, rootBundle: root, resources: resources)
        try await runner.run()
    }
}

struct Secret: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Manage secrets stored in the macOS Keychain.",
        subcommands: [SecretAdd.self, SecretList.self, SecretRemove.self, SecretHost.self,
                      SecretAddFile.self, SecretGetFile.self, SecretListFiles.self, SecretRemoveFile.self],
        defaultSubcommand: SecretList.self
    )
}

struct SecretAdd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add")

    @Argument var name: String
    @Option(name: .long, help: "Repeatable host/domain restriction.")
    var host: [String] = []

    mutating func run() throws {
        let secretData = FileHandle.standardInput.readDataToEndOfFile()
        guard !secretData.isEmpty else {
            throw ValidationError("Secret value must be provided on stdin.")
        }

        let secret = try normalizeSecret(secretData)

        let secretStore = SecretStore()
        try secretStore.upsertSecret(named: name, secret: secret, hosts: host)
        print("Stored secret '\(name)'")
    }

    private func normalizeSecret(_ data: Data) throws -> String {
        guard let secret = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        else {
            throw ValidationError("Secret value on stdin must be valid UTF-8.")
        }

        guard !secret.isEmpty else {
            throw ValidationError("Secret value must not be empty.")
        }

        return secret
    }
}

struct SecretAddFile: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add-file", abstract: "Store or replace a file secret from stdin.")

    @Argument var name: String

    mutating func run() throws {
        try VMSecretMount.validateName(name)
        var data = Data()
        while data.count <= FileSecrets.maximumFileBytes {
            let remaining = FileSecrets.maximumFileBytes + 1 - data.count
            guard let chunk = try FileHandle.standardInput.read(upToCount: min(remaining, 8192)), !chunk.isEmpty else { break }
            data.append(chunk)
        }
        try FileSecrets.validateFile(data, named: name)
        try SecretStore(service: FileSecrets.service).upsertData(named: name, data: data)
        print("Stored file secret '\(name)'")
    }
}

struct SecretGetFile: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "get-file", abstract: "Write a file secret's raw bytes to stdout.")

    @Argument var name: String

    mutating func run() throws {
        try VMSecretMount.validateName(name)
        let data = try SecretStore(service: FileSecrets.service).readData(named: name)
        try FileHandle.standardOutput.write(contentsOf: data)
    }
}

struct SecretListFiles: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list-files", abstract: "List file secret names.")

    mutating func run() throws {
        for item in try SecretStore(service: FileSecrets.service).listSecrets() {
            print(item.name)
        }
    }
}

struct SecretRemoveFile: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "rm-file", abstract: "Delete a file secret.")

    @Argument var name: String

    mutating func run() throws {
        try VMSecretMount.validateName(name)
        try SecretStore(service: FileSecrets.service).removeSecret(named: name)
        print("Removed file secret '\(name)'")
    }
}

struct SecretList: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list")

    mutating func run() throws {
        let secretStore = SecretStore()
        let secrets = try secretStore.listSecrets()

        print("NAME\tDOMAINS")
        for secret in secrets {
            print("\(secret.name)\t\(secret.hosts.joined(separator: ","))")
        }
    }
}

struct SecretRemove: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "rm")

    @Argument var name: String

    mutating func run() throws {
        let secretStore = SecretStore()
        try secretStore.removeSecret(named: name)
        print("Removed secret '\(name)'")
    }
}

struct SecretHost: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "host",
        abstract: "Manage allowed hosts for an existing secret.",
        subcommands: [SecretHostAdd.self, SecretHostRemove.self]
    )
}

struct SecretHostAdd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add")

    @Argument var name: String
    @Argument(help: "Host/domain to allow (exact match).") var domain: String

    mutating func run() throws {
        try SecretStore().addHost(domain, toSecretNamed: name)
        print("Added host '\(domain)' to secret '\(name)'")
    }
}

struct SecretHostRemove: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "rm")

    @Argument var name: String
    @Argument(help: "Host/domain to remove. The last allowed host cannot be removed.") var domain: String

    mutating func run() throws {
        try SecretStore().removeHost(domain, fromSecretNamed: name)
        print("Removed host '\(domain)' from secret '\(name)'")
    }
}

struct BuildRoot: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Build and import a Linux guest root bundle using the separate builder guest VM."
    )

    @Argument(help: "Guest flake/source directory to build.")
    var source: String

    @Argument(help: "Name to import the built root as.")
    var name: String

    mutating func run() async throws {
        let sourceURL = GuestBuilderPaths.url(from: source)
        let builderRootURL = GuestBuilderPaths.builderRootURL()

        GuestBuilderLog.info("Builder root: \(builderRootURL.path)")
        GuestBuilderLog.info("Guest source: \(sourceURL.path)")

        let builder = await GuestBuilder(options: GuestBuilderOptions(
            builderRootURL: builderRootURL,
            sourceURL: sourceURL
        ))
        let builtURL = try await builder.build()
        let workspaceURL = builtURL.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: workspaceURL) }

        let rootStore = try RootStore()
        let storedURL = try rootStore.storeRoot(named: name, from: builtURL)
        print("Built and imported root '\(name)' to \(storedURL.path)")
    }
}
