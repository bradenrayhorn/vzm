import Darwin
import Foundation
import Virtualization

/// One boot snapshot on a dedicated port. The guest cannot select which items to read.
@MainActor
final class SecretMountService: NSObject, VZVirtioSocketListenerDelegate {
    static let port: UInt32 = 3133
    // Linux requires CAP_NET_BIND_SERVICE to bind this guest vsock port.
    private static let installerPort: UInt32 = 953

    private let device: VZVirtioSocketDevice
    private let listener = VZVirtioSocketListener()
    private var frame: Data?
    private var connection: VZVirtioSocketConnection?
    private var result: Result<Void, SecretMountError>?
    private var stopped = false

    init(device: VZVirtioSocketDevice, frame: Data) {
        self.device = device
        self.frame = frame
        super.init()
        listener.delegate = self
        device.setSocketListener(listener, forPort: Self.port)
    }

    var isReady: Bool {
        if case .success? = result { return true }
        return false
    }

    func waitUntilReady() async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(90)
        while !stopped && clock.now < deadline {
            try Task.checkCancellation()
            if let result { return try result.get() }
            try await Task.sleep(for: .milliseconds(100))
        }
        try Task.checkCancellation()
        throw SecretMountError.timedOut
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        frame = nil
        device.removeSocketListener(forPort: Self.port)
        if let connection {
            // Wake up the I/O worker (which owns a duplicate of this socket descriptor).
            _ = shutdown(connection.fileDescriptor, SHUT_RDWR)
            connection.close()
            self.connection = nil
        }
    }

    nonisolated func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        // Runner creates VZVirtualMachine on its default (main) queue, also used for callbacks.
        MainActor.assumeIsolated { accept(connection) }
    }

    private func accept(_ connection: VZVirtioSocketConnection) -> Bool {
        guard connection.sourcePort == Self.installerPort, let frame, !stopped else { return false }
        let fd = dup(connection.fileDescriptor)
        guard fd >= 0 else { return false }
        self.frame = nil
        self.connection = connection

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Self.transfer(frame, over: fd)
            Task { @MainActor [weak self] in
                guard let self, !self.stopped else { return }
                self.connection?.close()
                self.connection = nil
                self.result = result
                self.device.removeSocketListener(forPort: Self.port)
            }
        }
        return true
    }

    nonisolated static func transfer(_ frame: Data, over fd: Int32) -> Result<Void, SecretMountError> {
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        let flags = fcntl(fd, F_GETFL)
        var noSignal: Int32 = 1
        var timeout = timeval(tv_sec: 45, tv_usec: 0)
        let timeoutSize = socklen_t(MemoryLayout<timeval>.size)
        guard flags >= 0, fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size)) == 0,
              setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, timeoutSize) == 0,
              setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, timeoutSize) == 0 else {
            return .failure(.transportFailed)
        }
        do {
            try handle.write(contentsOf: frame)
            switch try handle.read(upToCount: 1)?.first {
            case 1: return .success(())
            case 0: return .failure(.guestRejected)
            default: return .failure(.transportFailed)
            }
        } catch {
            return .failure(.transportFailed)
        }
    }
}
