import Darwin
import Foundation
import NIOCore
import NIOPosix
import Virtualization

enum ProxyServiceError: LocalizedError {
    case proxyExecutableNotFound(String)
    case proxyExecutableMissing
    case proxyNotReady(String)
    case missingCertificateAuthority

    var errorDescription: String? {
        switch self {
        case .proxyExecutableNotFound(let path):
            return "Proxy executable does not exist or is not executable: \(path)"
        case .proxyExecutableMissing:
            return "Proxy executable not found. Set VZM_PROXY_PATH or keep vzm-proxy next to the vzm binary."
        case .proxyNotReady(let message):
            return "Proxy did not become ready: \(message)"
        case .missingCertificateAuthority:
            return "Proxy certificate authority is missing"
        }
    }
}

final class ProxyService {
    private static let caVsockPort: UInt32 = 3129
    private static let timeVsockPort: UInt32 = 3131
    private static let gitVsockPort: UInt32 = 4022

    private let vmName: String
    private let candidateFile: URL
    private let network: PrivateNetwork
    private let proxyExecutableURL: URL
    private let runDirectoryURL: URL
    private let gitSocketURL: URL
    private let controlSocketURL: URL
    private let caCertificateURL: URL
    private let eventLoopGroup = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    private let activityMonitor = ProxyActivityMonitor()
    private let activityRecorder: ProxyActivityRecorder

    private var process: Process?
    private var controlChannel: Channel?
    private var caPEM: Data?
    private var stopped = false

    private weak var virtioDevice: VZVirtioSocketDevice?
    private var gitListener: VZVirtioSocketListener?
    private var gitListenerDelegate: VsockUnixBridgeDelegate?
    private var caListener: VZVirtioSocketListener?
    private var caListenerDelegate: CAVsockListenerDelegate?
    private var timeListener: VZVirtioSocketListener?
    private var timeListenerDelegate: TimeVsockListenerDelegate?

    init(vm: StoredVM, network: PrivateNetwork) throws {
        self.vmName = vm.manifest.name
        self.candidateFile = vm.privateIPCandidatesURL
        self.network = network
        self.proxyExecutableURL = try Self.locateProxyExecutable()
        self.runDirectoryURL = try Self.createRunDirectory()
        self.gitSocketURL = runDirectoryURL.appendingPathComponent("git.sock")
        self.controlSocketURL = runDirectoryURL.appendingPathComponent("control.sock")
        self.caCertificateURL = runDirectoryURL.appendingPathComponent("ca.pem")
        self.activityRecorder = ProxyActivityRecorder(eventLoop: eventLoopGroup.next(), monitor: activityMonitor)
    }

    func launch() async throws {
        let vzmDirectoryURL = try StorePaths().vzmDirectoryURL
        let configURL = vzmDirectoryURL.appendingPathComponent(LLMEndpointConfig.filename)
        let llmEndpoints = try LLMEndpointConfig.loadOrCreate(at: configURL)
        let ociConfigURL = vzmDirectoryURL.appendingPathComponent(OCIRegistryConfig.filename)
        let ociRegistries = try OCIRegistryConfig.loadOrCreate(at: ociConfigURL)
        let httpsIntercepts = try HTTPSIntercepts(
            file: vzmDirectoryURL.appendingPathComponent(HTTPSIntercepts.filename)
        ).load()
        let approvalService = try await ApprovalService(
            llmEndpoints: llmEndpoints,
            ociRegistries: ociRegistries
        )
        let activityRecorder = self.activityRecorder
        try await activityRecorder.eventLoop.submit { activityRecorder.start() }.get()
        await ProxyActivityCoordinator.shared.attach(monitor: activityMonitor, vmName: vmName)
        controlChannel = try await startApprovalControlSocket(approvalService: approvalService)
        let domains = await approvalService.interceptDomainsInOpen()
        await PolicyStore.shared.configure(
            domains: domains,
            candidateFile: candidateFile,
            httpsIntercepts: httpsIntercepts
        )

        let process = Process()
        process.executableURL = proxyExecutableURL
        process.arguments = [
            "--git-listen-unix", gitSocketURL.path,
            "--ca-cert", caCertificateURL.path,
            "--control-unix", controlSocketURL.path,
            "--parent-pid", String(ProcessInfo.processInfo.processIdentifier),
            "--network-fd", "0",
        ]
        process.currentDirectoryURL = runDirectoryURL
        process.environment = ProcessInfo.processInfo.environment
        process.standardInput = network.proxyHandle
        process.standardOutput = FileHandle.standardError
        process.standardError = FileHandle.standardError

        self.process = process
        try process.run()
        // Foundation duplicates this socket onto the child's fd 0. Retaining
        // a parent copy would hide peer shutdown and leak the transport.
        try network.proxyHandle.close()
        try await waitForReady()
    }

    @MainActor
    func attach(to virtioDevice: VZVirtioSocketDevice) throws {
        guard let caPEM else {
            throw ProxyServiceError.missingCertificateAuthority
        }

        let gitListener = VZVirtioSocketListener()
        let gitListenerDelegate = VsockUnixBridgeDelegate(
            unixSocketPath: gitSocketURL.path,
            activityRecorder: activityRecorder
        )
        gitListener.delegate = gitListenerDelegate
        virtioDevice.setSocketListener(gitListener, forPort: Self.gitVsockPort)

        let caListener = VZVirtioSocketListener()
        let caListenerDelegate = CAVsockListenerDelegate(caPEM: caPEM)
        caListener.delegate = caListenerDelegate
        virtioDevice.setSocketListener(caListener, forPort: Self.caVsockPort)

        let timeListener = VZVirtioSocketListener()
        let timeListenerDelegate = TimeVsockListenerDelegate()
        timeListener.delegate = timeListenerDelegate
        virtioDevice.setSocketListener(timeListener, forPort: Self.timeVsockPort)

        self.virtioDevice = virtioDevice
        self.gitListener = gitListener
        self.gitListenerDelegate = gitListenerDelegate
        self.caListener = caListener
        self.caListenerDelegate = caListenerDelegate
        self.timeListener = timeListener
        self.timeListenerDelegate = timeListenerDelegate

        StandardError.writeLine("Proxy bridge for \(vmName) listening on vsock ports \(Self.caVsockPort), \(Self.timeVsockPort), and \(Self.gitVsockPort)")
    }

    func stop() async {
        guard !stopped else {
            return
        }
        stopped = true
        await PolicyStore.shared.detach()
        await PolicyViewModel.shared.closeWindow()
        let activityRecorder = self.activityRecorder
        try? await activityRecorder.eventLoop.submit { activityRecorder.stop() }.get()
        await ProxyActivityCoordinator.shared.detach()

        await detach()

        if let process, process.isRunning {
            process.terminate()
            try? await Task.sleep(nanoseconds: 200_000_000)
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
        }

        try? await controlChannel?.close().get()
        controlChannel = nil

        try? await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            eventLoopGroup.shutdownGracefully { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }

        try? FileManager.default.removeItem(at: runDirectoryURL)
    }

    @MainActor
    private func detach() {
        virtioDevice?.removeSocketListener(forPort: Self.caVsockPort)
        virtioDevice?.removeSocketListener(forPort: Self.timeVsockPort)
        virtioDevice?.removeSocketListener(forPort: Self.gitVsockPort)
        virtioDevice = nil
        gitListener = nil
        gitListenerDelegate = nil
        caListener = nil
        caListenerDelegate = nil
        timeListener = nil
        timeListenerDelegate = nil
    }

    private func startApprovalControlSocket(approvalService: ApprovalService) async throws -> Channel {
        let activityRecorder = self.activityRecorder
        let settings = PolicyStore.shared
        let channel = try await ServerBootstrap(group: activityRecorder.eventLoop)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    ProxyControlHandler(settings: settings, activityRecorder: activityRecorder) {
                        await approvalService.askForApproval(request: $0)
                    }
                )
            }
            .bind(unixDomainSocketPath: controlSocketURL.path, cleanupExistingSocketFile: true)
            .get()
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: controlSocketURL.path)
        return channel
    }

    private func waitForReady() async throws {
        for _ in 0..<100 {
            if await PolicyStore.shared.isConnected,
               FileManager.default.fileExists(atPath: gitSocketURL.path),
               let data = try? Data(contentsOf: caCertificateURL),
               !data.isEmpty {
                caPEM = data
                return
            }

            try await Task.sleep(nanoseconds: 50_000_000)
        }

        throw ProxyServiceError.proxyNotReady("missing Git listener, CA certificate, or revocation connection")
    }

    private static func locateProxyExecutable() throws -> URL {
        let fileManager = FileManager.default

        if let path = ProcessInfo.processInfo.environment["VZM_PROXY_PATH"], !path.isEmpty {
            let url = URL(fileURLWithPath: path).standardizedFileURL
            guard fileManager.isExecutableFile(atPath: url.path) else {
                throw ProxyServiceError.proxyExecutableNotFound(url.path)
            }
            return url
        }

        if let bundledProxyURL = ExecutableLocator.findExecutableNextToCurrentExecutable(
            named: ["vzm-proxy", "proxy"],
            fileManager: fileManager
        ) {
            return bundledProxyURL
        }

        let currentDirectoryURL = URL(fileURLWithPath: fileManager.currentDirectoryPath, isDirectory: true)
        for candidate in [
            currentDirectoryURL.appendingPathComponent(".build/proxy/vzm-proxy"),
            currentDirectoryURL.appendingPathComponent("../proxy/proxy"),
        ] {
            let url = candidate.standardizedFileURL
            if fileManager.isExecutableFile(atPath: url.path) {
                return url
            }
        }

        throw ProxyServiceError.proxyExecutableMissing
    }

    private static func createRunDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzm-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        return url
    }
}

struct ProxyNetworkActivity: Decodable {
    let type: String
    let uploadBytes: Int
    let downloadBytes: Int
}

struct ProxyApprovalRequest: Codable, Sendable {
    var id: String
    var type: String
    var domain: String
    var method: String
    var url: String
    var headers: [ProxyApprovalHeader]
    var body: ProxyApprovalBody?
    var secrets: [ProxyApprovalSecret]

    var secretNames: [String] { secrets.map(\.name) }
}

struct ProxyApprovalHeader: Codable, Sendable, Hashable {
    var name: String
    var value: String
}

struct ProxyApprovalBody: Codable, Sendable {
    var text: String
    var warning: String
}

private struct ProxyApprovalResponse: Codable, Sendable {
    let id: String
    let approved: Bool
    let substitutions: [String: String]
}

private func proxyApprovalResponse(for request: ProxyApprovalRequest, approved: Bool) -> ProxyApprovalResponse {
    guard approved, !Task.isCancelled else {
        return ProxyApprovalResponse(id: request.id, approved: false, substitutions: [:])
    }

    do {
        let substitutions = try resolveSecretSubstitutions(for: request)
        return ProxyApprovalResponse(id: request.id, approved: true, substitutions: substitutions)
    } catch {
        StandardError.writeLine("Denied proxy request because secrets could not be resolved: \(error)")
        return ProxyApprovalResponse(id: request.id, approved: false, substitutions: [:])
    }
}

private enum ProxySecretResolutionError: LocalizedError {
    case unauthorized(String, String)

    var errorDescription: String? {
        switch self {
        case .unauthorized(let name, let domain):
            return "Secret '\(name)' is not authorized for host: \(domain)"
        }
    }
}

private func resolveSecretSubstitutions(for request: ProxyApprovalRequest) throws -> [String: String] {
    guard !request.secrets.isEmpty else {
        return [:]
    }

    let secretStore = SecretStore()
    let normalizedDomain = request.domain
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
        .trimmingCharacters(in: CharacterSet(charactersIn: "."))

    let metadataByName = try Dictionary(uniqueKeysWithValues: secretStore.listSecrets().map { ($0.name, $0) })

    var substitutions: [String: String] = [:]
    for name in Set(request.secretNames) {
        guard let metadata = metadataByName[name] else {
            StandardError.writeLine("Secret not found: \(name)")
            continue
        }
        guard metadata.permits(host: normalizedDomain) else {
            throw ProxySecretResolutionError.unauthorized(name, normalizedDomain)
        }
        substitutions[name] = try secretStore.readSecret(named: name)
    }
    return substitutions
}

/// Frames and decodes each control message once, then dispatches by type.
final class ProxyControlHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private enum Message: Decodable {
        case subscribe
        case network(ProxyApprovalRequest)
        case activity(ProxyNetworkActivity)
        case approval(ProxyApprovalRequest)

        private enum CodingKeys: String, CodingKey { case type }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            switch try container.decode(String.self, forKey: .type) {
            case "NETWORK_SUBSCRIBE": self = .subscribe
            case "NETWORK_CONNECT", "NETWORK_PRIVATE_ENDPOINT": self = .network(try ProxyApprovalRequest(from: decoder))
            case "NETWORK_ACTIVITY": self = .activity(try ProxyNetworkActivity(from: decoder))
            case "REQUEST", "CONNECT", "GIT", "TCP_CONNECT", "WEBSOCKET":
                self = .approval(try ProxyApprovalRequest(from: decoder))
            default:
                throw DecodingError.dataCorruptedError(forKey: .type, in: container, debugDescription: "Unknown control message type")
            }
        }
    }

    private var buffer: ByteBuffer?
    private var handled = false
    private let settings: PolicyStore
    private let activityRecorder: ProxyActivityRecorder
    private let approve: (ProxyApprovalRequest) async -> Bool
    private var approvalTask: Task<Void, Never>?

    init(
        settings: PolicyStore,
        activityRecorder: ProxyActivityRecorder,
        approve: @escaping (ProxyApprovalRequest) async -> Bool
    ) {
        self.settings = settings
        self.activityRecorder = activityRecorder
        self.approve = approve
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !handled else {
            return
        }

        var chunk = unwrapInboundIn(data)
        var buffer = self.buffer ?? context.channel.allocator.buffer(capacity: chunk.readableBytes)
        buffer.writeBuffer(&chunk)

        guard buffer.readableBytes <= 1 << 20 else {
            context.close(promise: nil)
            return
        }
        guard let newlineIndex = buffer.readableBytesView.firstIndex(of: 10) else {
            self.buffer = buffer
            return
        }
        let bytes = buffer.readBytes(length: newlineIndex - buffer.readerIndex) ?? []
        self.buffer = nil
        handled = true
        guard let message = try? JSONDecoder().decode(Message.self, from: Data(bytes)) else {
            context.close(promise: nil)
            return
        }
        switch message {
        case .subscribe:
            let channel = context.channel
            Task { @ApprovalExecutor in settings.subscribe(channel) }
        case .network(let request):
            handleNetworkQuery(request, context: context)
        case .activity(let activity):
            activityRecorder.recordUpload(bytes: max(0, activity.uploadBytes))
            activityRecorder.recordDownload(bytes: max(0, activity.downloadBytes))
            context.close(promise: nil)
        case .approval(let request):
            handleApproval(request, context: context)
        }
    }

    private func sendResponse<Response: Encodable>(_ response: Response, context: ChannelHandlerContext) {
        guard context.channel.isActive, let data = try? JSONEncoder().encode(response) else {
            context.close(promise: nil)
            return
        }
        var output = context.channel.allocator.buffer(capacity: data.count + 1)
        output.writeBytes(data)
        output.writeInteger(UInt8(10))
        context.writeAndFlush(wrapOutboundOut(output)).whenComplete { _ in context.close(promise: nil) }
    }

    private func handleNetworkQuery(_ request: ProxyApprovalRequest, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: ProxyNetworkDecision.self)
        promise.futureResult.whenSuccess { decision in
            self.sendResponse(decision, context: context)
        }
        Task { @ApprovalExecutor in
            var decision = request.type == "NETWORK_CONNECT"
                ? settings.connectionDecision(host: request.domain, port: request.url)
                : ProxyNetworkDecision(approved: settings.permitsPrivateEndpoint(request.url))
            decision.id = request.id
            promise.succeed(decision)
        }
    }

    private func handleApproval(_ request: ProxyApprovalRequest, context: ChannelHandlerContext) {
        // Count every decoded approval attempt exactly once, before waiting
        // for a decision (including auto-approvals and denials).
        activityRecorder.recordAttempt()

        // The promise hops back to the event loop before inspecting channel
        // state or writing. It always succeeds, including after cancellation.
        let approvalPromise = context.eventLoop.makePromise(of: ProxyApprovalResponse.self)
        approvalPromise.futureResult.whenSuccess { response in
            guard self.approvalTask != nil, context.channel.isActive else { return }
            self.approvalTask = nil
            self.sendResponse(response, context: context)
        }
        approvalTask = Task {
            let approved = await approve(request)
            approvalPromise.succeed(proxyApprovalResponse(for: request, approved: approved))
        }
    }

    private func cancelApproval() {
        approvalTask?.cancel()
        approvalTask = nil
        buffer = nil
    }

    func channelInactive(context: ChannelHandlerContext) {
        cancelApproval()
        context.fireChannelInactive()
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        cancelApproval()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        cancelApproval()
        context.close(promise: nil)
    }
}

private final class CAVsockListenerDelegate: NSObject, VZVirtioSocketListenerDelegate {
    private let caPEM: Data

    init(caPEM: Data) {
        self.caPEM = caPEM
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection, from socketDevice: VZVirtioSocketDevice) -> Bool {
        guard connection.fileDescriptor >= 0 else {
            return false
        }

        Task.detached { [caPEM, connection] in
            FileHandle(fileDescriptor: connection.fileDescriptor, closeOnDealloc: false).write(caPEM)
            connection.close()
        }

        return true
    }
}

private final class TimeVsockListenerDelegate: NSObject, VZVirtioSocketListenerDelegate {
    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection, from socketDevice: VZVirtioSocketDevice) -> Bool {
        guard connection.fileDescriptor >= 0 else {
            return false
        }

        Task.detached { [connection] in
            let epochSeconds = Int(Date().timeIntervalSince1970)
            let payload = Data("\(epochSeconds)\n".utf8)
            FileHandle(fileDescriptor: connection.fileDescriptor, closeOnDealloc: false).write(payload)
            connection.close()
        }

        return true
    }
}

private final class VsockUnixBridgeDelegate: NSObject, VZVirtioSocketListenerDelegate {
    private let unixSocketPath: String
    private let activityRecorder: ProxyActivityRecorder

    init(unixSocketPath: String, activityRecorder: ProxyActivityRecorder) {
        self.unixSocketPath = unixSocketPath
        self.activityRecorder = activityRecorder
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection, from socketDevice: VZVirtioSocketDevice) -> Bool {
        let nioOwnedFD = dup(connection.fileDescriptor)
        guard nioOwnedFD >= 0 else {
            return false
        }

        ClientBootstrap(group: activityRecorder.eventLoop)
            .channelOption(ChannelOptions.autoRead, value: false)
            .withConnectedSocket(nioOwnedFD)
            .flatMap { [unixSocketPath, activityRecorder] vsockChannel in
                ClientBootstrap(group: vsockChannel.eventLoop)
                    .channelOption(ChannelOptions.autoRead, value: false)
                    .connect(unixDomainSocketPath: unixSocketPath)
                    .flatMap { proxyChannel in
                        bridge(
                            vsockChannel,
                            proxyChannel,
                            recordBytesToSecond: { activityRecorder.recordUpload(bytes: $0) },
                            recordBytesToFirst: { activityRecorder.recordDownload(bytes: $0) }
                        )
                    }
                    .flatMapError { error in
                        vsockChannel.close(promise: nil)
                        return vsockChannel.eventLoop.makeFailedFuture(error)
                    }
            }
            .whenComplete { [connection] _ in
                connection.close()
            }

        return true
    }
}
