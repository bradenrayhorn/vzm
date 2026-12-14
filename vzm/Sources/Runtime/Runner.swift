import Darwin
import Dispatch
import Foundation
import Virtualization

enum RunnerError : Error {
    case vsockError(message: String)
}

struct VMResources {
    let cpuCount: Int?
    let memorySizeBytes: UInt64?
}

enum VMRootScratchDisk {
    static let blockDeviceIdentifier = "vzm-root"
    static let imageFileName = "root.raw"
    static let sizeBytes: UInt64 = 64 * 1024 * 1024 * 1024
}

struct TemporaryDiskImage {
    let directoryURL: URL
    let imageURL: URL

    static func create(prefix: String, imageFileName: String, sizeBytes: UInt64, fileManager: FileManager = .default) throws -> TemporaryDiskImage {
        let directoryURL = fileManager.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
            .standardizedFileURL
        let imageURL = directoryURL.appendingPathComponent(imageFileName)

        do {
            try fileManager.createDirectory(at: directoryURL, withIntermediateDirectories: true)
            try SparseDiskImage.create(at: imageURL, sizeBytes: sizeBytes, fileManager: fileManager)
            return TemporaryDiskImage(directoryURL: directoryURL, imageURL: imageURL)
        } catch {
            try? fileManager.removeItem(at: directoryURL)
            throw error
        }
    }

    func remove(fileManager: FileManager = .default) {
        try? fileManager.removeItem(at: directoryURL)
    }
}

@MainActor
class Runner {

    let vmBundle: StoredVM
    let rootBundle: RootBundle
    let diskBundles: [DiskBundle]
    let rootScratchDisk: TemporaryDiskImage
    let vmLease: FileLockLease
    let diskLease: FileLockLease
    let machine: VZVirtualMachine
    let stopDelegate: VMStopDelegate
    let privateNetwork: PrivateNetwork

    private var interruptCount = 0

    init(vmBundle: StoredVM, rootBundle: RootBundle, resources: VMResources) throws {
        self.vmBundle = vmBundle
        self.rootBundle = rootBundle

        let vmStore = try VMStore()
        self.vmLease = try vmStore.acquireLease(for: vmBundle)
        try vmStore.ensureStateDisk(for: vmBundle)

        let diskStore = try DiskStore()
        self.diskBundles = try vmBundle.manifest.disks.map { try diskStore.loadDisk(named: $0.name) }
        self.diskLease = try diskStore.acquireLease(for: diskBundles)

        self.privateNetwork = try PrivateNetwork()

        let createdRootScratchDisk = try TemporaryDiskImage.create(
            prefix: "vzm-root-\(vmBundle.manifest.name)",
            imageFileName: VMRootScratchDisk.imageFileName,
            sizeBytes: VMRootScratchDisk.sizeBytes
        )

        do {
            let configuration = try VZConfiguration().build(
                vmBundle: vmBundle,
                rootBundle: rootBundle,
                rootScratchDiskURL: createdRootScratchDisk.imageURL,
                diskBundles: diskBundles,
                resources: resources,
                network: privateNetwork
            )
            self.rootScratchDisk = createdRootScratchDisk
            machine = VZVirtualMachine(configuration: configuration)
        } catch {
            createdRootScratchDisk.remove()
            throw error
        }

        stopDelegate = VMStopDelegate()
        machine.delegate = stopDelegate
    }

    deinit {
        rootScratchDisk.remove()
    }

    func run() async throws {
        defer { rootScratchDisk.remove() }

        let mounts = vmBundle.manifest.secretMounts
        var secretFrame: Data?
        if !mounts.isEmpty {
            let store = SecretStore(service: FileSecrets.service)
            secretFrame = try FileSecrets.makeFrame(for: mounts, read: store.readData(named:))
        }

        let proxyService = try ProxyService(vmName: vmBundle.manifest.name, network: privateNetwork)
        var portExposureService: PortExposureService?
        var notificationService: NotificationService?
        var secretMountService: SecretMountService?

        func stopRuntimeServices() async {
            VMLifecycleCoordinator.shared.detach()
            EngineActivityOverlayCoordinator.shared.detach()
            PortExposureCoordinator.shared.detach()
            notificationService?.stop()
            secretMountService?.stop()
            await portExposureService?.stop()
            await proxyService.stop()
        }

        do {
            try await proxyService.launch()
            try await machine.start()
            VMLifecycleCoordinator.shared.attach(machine: machine)
            EngineActivityOverlayCoordinator.shared.attach()

            Darwin.signal(SIGINT, SIG_IGN)
            let interruptSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
            interruptSource.setEventHandler { [weak self] in
                Task { @MainActor in
                    guard let self else { return }
                    self.interruptCount += 1
                    await self.stopFromInterrupt(force: self.interruptCount > 1)
                }
            }
            interruptSource.setCancelHandler {
                Darwin.signal(SIGINT, SIG_DFL)
            }
            interruptSource.resume()
            defer { interruptSource.cancel() }

            guard machine.socketDevices.count == 1, let virtioDevice = machine.socketDevices.first as? VZVirtioSocketDevice else {
                throw RunnerError.vsockError(message: "Missing VZVirtioSocketDevice")
            }

            if let frame = secretFrame {
                secretMountService = SecretMountService(device: virtioDevice, frame: frame)
                secretFrame = nil
            }

            try proxyService.attach(to: virtioDevice)

            let exposureService = PortExposureService(virtioDevice: virtioDevice)
            portExposureService = exposureService
            PortExposureCoordinator.shared.attach(service: exposureService)

            notificationService = NotificationService(virtioDevice: virtioDevice)

            let sshListener = TCPVirtioForwardListener(
                hostPort: vmBundle.manifest.sshPort,
                target: .directVsock(port: 22),
                virtioDevice: virtioDevice,
                label: "SSH forwarding"
            )
            let mountStartup = secretMountService
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask { @MainActor in
                    try await withTaskCancellationHandler {
                        try await self.stopDelegate.waitForStop()
                    } onCancel: {
                        Task { @MainActor in
                            self.stopDelegate.cancelWait()
                        }
                    }
                    if let mountStartup, !mountStartup.isReady {
                        throw SecretMountError.transportFailed
                    }
                }

                group.addTask {
                    try await mountStartup?.waitUntilReady()
                    try await sshListener.start()
                }

                defer { group.cancelAll() }

                // wait for first finished task or failed task
                try await group.next()
            }
        } catch {
            await stopRuntimeServices()
            if machine.canStop {
                try? await stopImmediately()
                stopDelegate.hostDidStop()
            }
            throw error
        }

        await stopRuntimeServices()
    }

    private func stopFromInterrupt(force: Bool) async {
        if force {
            fputs("Received Ctrl-C again; forcing VM stop.\n", stderr)
            await forceStop()
            return
        }

        fputs("Received Ctrl-C; requesting VM shutdown. Press Ctrl-C again to force stop.\n", stderr)

        if machine.canRequestStop {
            do {
                try machine.requestStop()
                return
            } catch {
                fputs("Graceful VM shutdown failed: \(error). Forcing stop.\n", stderr)
            }
        }

        await forceStop()
    }

    private func forceStop() async {
        guard machine.canStop else {
            fputs("VM cannot be stopped right now.\n", stderr)
            return
        }

        do {
            try await stopImmediately()
            stopDelegate.hostDidStop()
        } catch {
            stopDelegate.hostStopFailed(error)
        }
    }

    private func stopImmediately() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            machine.stop { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }
}

extension VMResources {
    static let gibibyte: UInt64 = 1024 * 1024 * 1024
    static let `default` = VMResources(
        cpuCount: VZConfiguration.defaultCPUCount,
        memorySizeBytes: VZConfiguration.defaultMemorySizeBytes
    )
}

struct VZConfiguration {
    static let defaultCPUCount = 4
    static let defaultMemorySizeBytes: UInt64 = 8 * VMResources.gibibyte

    func build(vmBundle: StoredVM, rootBundle: RootBundle, rootScratchDiskURL: URL, diskBundles: [DiskBundle], resources: VMResources, network: PrivateNetwork) throws -> VZVirtualMachineConfiguration {
        let configuration = VZVirtualMachineConfiguration()

        let console = VZVirtioConsoleDeviceSerialPortConfiguration()
        console.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: FileHandle.standardError)

        let vsock = VZVirtioSocketDeviceConfiguration()

        configuration.platform = VZGenericPlatformConfiguration()

        let bootLoader = VZLinuxBootLoader(kernelURL: rootBundle.kernelURL)
        bootLoader.initialRamdiskURL = rootBundle.initrdURL
        bootLoader.commandLine = buildKernelCommandLine(vmBundle: vmBundle, rootBundle: rootBundle)
        configuration.bootLoader = bootLoader

        let rootFs = try VZDiskImageStorageDeviceAttachment(url: rootBundle.rootfsURL, readOnly: true)

        configuration.serialPorts = [console]
        var storageDevices = [VZStorageDeviceConfiguration]()
        storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: rootFs))
        storageDevices.append(try writableBlockDevice(url: rootScratchDiskURL, identifier: VMRootScratchDisk.blockDeviceIdentifier))
        storageDevices.append(try writableBlockDevice(url: vmBundle.stateImageURL, identifier: VMStateDisk.blockDeviceIdentifier))

        for diskBundle in diskBundles {
            storageDevices.append(try writableBlockDevice(url: diskBundle.imageURL, identifier: diskBundle.manifest.name))
        }
        configuration.storageDevices = storageDevices
        configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        configuration.cpuCount = vmBundle.manifest.cpuCount.map { Int($0) } ?? resources.cpuCount ?? VZConfiguration.defaultCPUCount
        configuration.memorySize = vmBundle.manifest.memoryGB.map { UInt64($0) * VMResources.gibibyte } ?? resources.memorySizeBytes ?? VZConfiguration.defaultMemorySizeBytes
        configuration.networkDevices = [network.deviceConfiguration()]
        configuration.directorySharingDevices = vmBundle.manifest.shares.map { share in
            let sharedDirectory = VZSharedDirectory(url: URL(fileURLWithPath: share.hostPath), readOnly: false)
            let directoryShare = VZSingleDirectoryShare(directory: sharedDirectory)
            let directorySharingDevice = VZVirtioFileSystemDeviceConfiguration(tag: share.tag)
            directorySharingDevice.share = directoryShare
            return directorySharingDevice
        }
        configuration.socketDevices = [vsock]

        try configuration.validate()
        return configuration
    }

    private func writableBlockDevice(url: URL, identifier: String) throws -> VZVirtioBlockDeviceConfiguration {
        let attachment = try VZDiskImageStorageDeviceAttachment(
            url: url,
            readOnly: false,
            cachingMode: .cached,
            synchronizationMode: .fsync
        )
        let blockDevice = VZVirtioBlockDeviceConfiguration(attachment: attachment)
        blockDevice.blockDeviceIdentifier = identifier
        return blockDevice
    }

    private func buildKernelCommandLine(vmBundle: StoredVM, rootBundle: RootBundle) -> String {
        let shareArguments = vmBundle.manifest.shares.map { share in
            "vzm.share=\(share.tag):\(share.mountPath)"
        }
        let diskArguments = vmBundle.manifest.disks.map { disk in
            "vzm.disk=\(disk.name):ext4:\(disk.mountPath)"
        }

        let secretArguments = vmBundle.manifest.secretMounts.isEmpty ? [] : [FileSecrets.bootArgument]

        // eventually make serial console output optional
        return ([rootBundle.manifest.commandLine, "console=hvc0"] + shareArguments + diskArguments + secretArguments)
            .joined(separator: " ")
    }
}

class VMStopDelegate: NSObject, VZVirtualMachineDelegate {
    private var stopContinuation: CheckedContinuation<Void, Error>?
    private var stopResult: Result<Void, Error>?

    func waitForStop() async throws {
        try Task.checkCancellation()
        if let stopResult { return try stopResult.get() }
        try await withCheckedThrowingContinuation { continuation in
            self.stopContinuation = continuation
        }
    }

    func cancelWait() {
        if let continuation = stopContinuation {
            self.stopContinuation = nil
            continuation.resume(throwing: CancellationError())
        }
    }

    func hostDidStop() {
        finish(.success(()))
    }

    func hostStopFailed(_ error: any Error) {
        finish(.failure(error))
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        finish(.success(()))
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
        finish(.failure(error))
    }

    private func finish(_ result: Result<Void, Error>) {
        stopResult = result
        guard let continuation = stopContinuation else {
            return
        }

        stopContinuation = nil
        continuation.resume(with: result)
    }
}
