import Observation
import Virtualization

/// Keeps menu actions on the VM's main queue and reflects framework state changes.
@Observable
@MainActor
final class VMLifecycleCoordinator {
    static let shared = VMLifecycleCoordinator()

    private(set) var state: VZVirtualMachine.State = .stopped
    private(set) var isTransitioning = false
    private(set) var error: String?
    @ObservationIgnored private var machine: VZVirtualMachine?
    @ObservationIgnored private var stateObservation: NSKeyValueObservation?

    var isPaused: Bool { state == .paused || state == .resuming }
    var canTogglePause: Bool {
        machine != nil && !isTransitioning && (state == .running || state == .paused)
    }

    var status: String {
        switch state {
        case .running: return "VM Running"
        case .paused: return "VM Paused"
        case .pausing: return "Pausing VM…"
        case .resuming: return "Resuming VM…"
        case .starting: return "VM Starting…"
        case .stopping: return "VM Stopping…"
        case .saving: return "Saving VM…"
        case .restoring: return "Restoring VM…"
        case .stopped: return "VM Stopped"
        case .error: return "VM Error"
        @unknown default: return "VM is not ready"
        }
    }

    func attach(machine: VZVirtualMachine) {
        detach()
        self.machine = machine
        state = machine.state
        stateObservation = machine.observe(\.state, options: [.new]) { [weak self] machine, _ in
            Task { @MainActor [weak self, weak machine] in
                guard let self, let machine, self.machine === machine else { return }
                self.state = machine.state
            }
        }
    }

    func detach() {
        stateObservation = nil
        machine = nil
        state = .stopped
        isTransitioning = false
        error = nil
    }

    func togglePause() async {
        guard canTogglePause, let machine else { return }
        let resuming = machine.state == .paused
        guard resuming ? machine.canResume : machine.canPause else { return }
        isTransitioning = true
        error = nil
        do {
            if resuming {
                try await machine.resume()
            } else {
                try await machine.pause()
            }
        } catch {
            if self.machine === machine {
                self.error = "Could not \(resuming ? "resume" : "pause") VM: \(error.localizedDescription)"
            }
        }
        guard self.machine === machine else { return }
        state = machine.state
        isTransitioning = false
    }
}
