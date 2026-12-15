import SwiftUI
import ArgumentParser
import AppKit

class MenuBarAppEnvironment {
    static let shared = MenuBarAppEnvironment()
    
    var command: AsyncParsableCommand? 
}

struct VZMMenuBarApp: App {
    init() {
        if var command = MenuBarAppEnvironment.shared.command {
            Task { @MainActor in
                do {
                    try await command.run()
                    exit(EXIT_SUCCESS)
                } catch {
                    print("Background task failed: \(error)")
                    exit(1)
                }
            }
        }
    }

    @State private var lifecycle = VMLifecycleCoordinator.shared
    @State private var approvalPolicy = PolicyViewModel.shared
    @State private var portExposureCoordinator = PortExposureCoordinator.shared
    @State private var overlayCoordinator = EngineActivityOverlayCoordinator.shared

    var body: some Scene {
        MenuBarExtra {
            VStack {
                Text(lifecycle.status)
                Button(lifecycle.isPaused ? "Resume" : "Pause") {
                    Task { await lifecycle.togglePause() }
                }
                .disabled(!lifecycle.canTogglePause)
                if let error = lifecycle.error {
                    Text(error).font(.caption).foregroundStyle(.red)
                }
                Divider()
                ApprovalModeMenuView(policy: approvalPolicy)
                Divider()
                PortExposureMenuView(coordinator: portExposureCoordinator)
                Divider()
                Toggle("Auto overlay", isOn: Binding(
                    get: { overlayCoordinator.isEnabled },
                    set: { overlayCoordinator.setEnabled($0) }
                ))
            }
            .padding(.vertical, 4)
        } label: {
            ProxyActivityStatusLabel()
        }
    }
}

@Observable
@MainActor
class PortExposureCoordinator {
    static let shared = PortExposureCoordinator()

    private(set) var service: PortExposureService?

    func attach(service: PortExposureService) {
        self.service = service
    }

    func detach() {
        service = nil
    }
}

struct PortExposureMenuView: View {
    @Bindable var coordinator: PortExposureCoordinator

    let availablePorts: [UInt16] = [3000, 5173, 7835, 8000, 8080]

    var body: some View {
        Section("Port forwarding") {
            if let service = coordinator.service {
                PortExposureControls(service: service, availablePorts: availablePorts)
            } else {
                Text("VM is not ready")
                    .foregroundStyle(.secondary)
            }
        }
        .frame(minWidth: 280, alignment: .leading)
    }
}

struct PortExposureControls: View {
    @Bindable var service: PortExposureService
    let availablePorts: [UInt16]

    var body: some View {
        ForEach(availablePorts, id: \.self) { port in
            Toggle(isOn: Binding(
                get: { service.isExposed(port: port) },
                set: { isStarting in
                    if isStarting {
                        service.expose(port: port)
                    } else {
                        service.unexpose(port: port)
                    }
                }
            )) {
                Text(":\(port, format: .number.grouping(.never))")
            }
        }
    }
}

struct ApprovalCoordinatorRequest: Codable, Sendable {
    let presentation: ApprovalPromptPresentation
}

typealias ApprovalCoordinatorResult = ApprovalPromptActionType

struct ApprovalModeMenuView: View {
    @Bindable var policy: PolicyViewModel

    var body: some View {
        Section("Approvals") {
            Button {
                policy.select(.auto)
            } label: {
                Label("Auto", systemImage: policy.state.mode == .auto ? "checkmark.circle.fill" : "circle")
            }

            Menu {
                ForEach(TemporaryApprovalDuration.allCases) { duration in
                    Button(duration.label) {
                        policy.select(.approveEverything(until: Date().addingTimeInterval(duration.seconds)))
                    }
                }
            } label: {
                if case let .approveEverything(deadline) = policy.state.mode {
                    Text("Approve Everything · until \(deadline.formatted(date: .omitted, time: .shortened))")
                } else {
                    Text("Approve Everything")
                }
            }

            if case .approveEverything = policy.state.mode {
                Toggle("Allow secrets to permitted hosts", isOn: Binding(
                    get: { policy.state.allowSecrets },
                    set: { policy.setAllowSecrets($0) }
                ))
                Text("Requires explicit allowed hosts; resets when this mode ends.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Button {
                policy.select(.open)
            } label: {
                Label("Open", systemImage: policy.state.mode == .open ? "checkmark.circle.fill" : "circle")
            }
            if policy.state.mode == .open {
                let sessionID = policy.state.openSessionID
                Menu("Private IPs") {
                    ForEach(policy.state.privateIPCandidates, id: \.self) { ip in
                        Toggle(ip, isOn: Binding(
                            get: { policy.state.enabledPrivateIPs.contains(ip) },
                            set: { policy.setPrivateIP(ip, enabled: $0, sessionID: sessionID) }
                        ))
                    }
                    if !policy.state.privateIPCandidates.isEmpty {
                        Divider()
                        Menu("Forget Saved IP") {
                            ForEach(policy.state.privateIPCandidates, id: \.self) { ip in
                                Button(ip) { policy.forgetPrivateIP(ip, sessionID: sessionID) }
                            }
                        }
                    }
                    Button("Add New IP…") { policy.showWindow(sessionID: sessionID) }
                }
            }
            if let error = policy.state.error {
                Text(error).font(.caption).foregroundStyle(.red)
            }

            Button {
                policy.select(.strict)
            } label: {
                Label("Strict", systemImage: policy.state.mode == .strict ? "checkmark.circle.fill" : "circle")
            }
        }
        // These icons show which mode is active, so don't leave them to the menu's automatic label style.
        .labelStyle(.titleAndIcon)
        .frame(minWidth: 280, alignment: .leading)
    }
}

@Observable
@MainActor
class ApprovalCoordinator: NSObject, NSWindowDelegate {
    static let shared = ApprovalCoordinator()

    private struct ActiveApproval {
        let id: UUID
        let request: ApprovalCoordinatorRequest
        let continuation: CheckedContinuation<ApprovalCoordinatorResult, Never>
    }

    // ApprovalService owns queuing and capacity. This coordinator only presents
    // its single active request and completes dismissal before returning.
    private var activeApproval: ActiveApproval?
    private var popupWindow: NSWindow?

    func askForApproval(request: ApprovalCoordinatorRequest) async -> ApprovalCoordinatorResult {
        let id = UUID()
        return await withTaskCancellationHandler {
            guard !Task.isCancelled else { return .deny }
            return await withCheckedContinuation { continuation in
                guard activeApproval == nil else {
                    continuation.resume(returning: .deny)
                    return
                }
                activeApproval = ActiveApproval(id: id, request: request, continuation: continuation)
                showPopupWindow()
            }
        } onCancel: {
            Task { @MainActor in
                self.finishActiveApproval(id: id, result: .deny, closeWindow: true)
            }
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender === popupWindow, let activeApproval {
            finishActiveApproval(id: activeApproval.id, result: .deny, closeWindow: false)
        }
        return true
    }

    private func finishActiveApproval(id: UUID, result: ApprovalCoordinatorResult, closeWindow: Bool) {
        guard let activeApproval, activeApproval.id == id else {
            return
        }

        let continuation = activeApproval.continuation
        let windowToClose = popupWindow
        self.activeApproval = nil
        popupWindow = nil

        if closeWindow {
            windowToClose?.delegate = nil
            windowToClose?.close()
        }

        continuation.resume(returning: result)
    }

    private func showPopupWindow() {
        guard let activeApproval else { return }
        let id = activeApproval.id
        let promptView = ApprovalPromptView(request: activeApproval.request) { [weak self] result in
            self?.finishActiveApproval(id: id, result: result, closeWindow: true)
        }
        
        let hostingController = NSHostingController(rootView: promptView)
        let fittingSize = hostingController.view.fittingSize
        let panelSize = NSSize(
            width: min(max(fittingSize.width, 360), 900),
            height: max(fittingSize.height, 220)
        )

        let panel = NSPanel(
            contentRect: NSRect(origin: .zero, size: panelSize),
            styleMask: [.titled, .closable, .fullSizeContentView, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        
        panel.delegate = self
        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        panel.isMovableByWindowBackground = true
        panel.level = .floating 
        panel.isFloatingPanel = true
        panel.center()
        panel.contentViewController = hostingController
        
        self.popupWindow = panel
        
        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

private extension View {
    @ViewBuilder
    func applyApprovalShortcut(_ shortcut: ApprovalPromptKeyboardShortcut?) -> some View {
        switch shortcut {
        case .cancelAction:
            self.keyboardShortcut(.cancelAction)
        case .defaultAction:
            self.keyboardShortcut(.defaultAction)
        case .optionReturn:
            self.keyboardShortcut(.return, modifiers: [.option])
        case nil:
            self
        }
    }
}

struct ApprovalPromptView: View {
    let request: ApprovalCoordinatorRequest
    let onResolve: (ApprovalCoordinatorResult) -> Void

    var body: some View {
        VStack(spacing: 16) {
            Text(request.presentation.title)
                .font(.headline)

            VStack(spacing: 8) {
                if let subtitle = request.presentation.subtitle {
                    Text(subtitle)
                }

                if !request.presentation.warnings.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(request.presentation.warnings, id: \.self) { warning in
                            Text("⚠️ \(warning)")
                                .foregroundStyle(.orange)
                                .textSelection(.enabled)
                        }
                    }
                }

                ForEach(Array(request.presentation.sections.enumerated()), id: \.offset) { _, section in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(section.title)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        ScrollView {
                            Text(section.text)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 240)
                    }
                }
            }

            HStack(spacing: 20) {
                ForEach(Array(request.presentation.actions.enumerated()), id: \.offset) { _, action in
                    Button(action.label) {
                        onResolve(action.id)
                    }
                    .applyApprovalShortcut(action.keyboardShortcut)
                }
            }
        }
        .padding(24)
        .frame(minWidth: 460, idealWidth: 520, maxWidth: 900)
        .fixedSize(horizontal: false, vertical: true)
    }
}
