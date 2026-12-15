import SwiftUI
import AppKit

/// Read-only projection of the background authority. Commands never edit UI
/// policy locally; only snapshots received from PolicyStore update it.
@Observable
@MainActor
final class PolicyViewModel {
    static let shared = PolicyViewModel()

    private(set) var state = ApprovalPolicy()
    private let store: PolicyStore
    @ObservationIgnored private var observation: Task<Void, Never>?
    private var window: NSWindow?

    init(store: PolicyStore = .shared) {
        self.store = store
        observation = Task { [weak self, store] in
            for await state in await store.updates() {
                guard !Task.isCancelled else { return }
                if state.mode != .open || self?.state.openSessionID != state.openSessionID {
                    self?.closeWindow()
                }
                self?.state = state
            }
        }
    }

    deinit { observation?.cancel() }

    func select(_ mode: ApprovalMode) {
        Task { await store.select(mode) }
    }

    func setAllowSecrets(_ enabled: Bool) {
        Task { await store.setAllowSecrets(enabled) }
    }

    func setPrivateIP(_ ip: String, enabled: Bool, sessionID: String) {
        Task { await store.setPrivateIP(ip, enabled: enabled, sessionID: sessionID) }
    }

    func forgetPrivateIP(_ ip: String, sessionID: String) {
        Task { await store.forgetPrivateIP(ip, sessionID: sessionID) }
    }

    func addPrivateIP(_ input: String, sessionID: String) async throws {
        try await store.addPrivateIP(input, sessionID: sessionID)
    }

    func closeWindow() {
        window?.close()
        window = nil
    }

    func showWindow(sessionID: String) {
        guard state.mode == .open, state.openSessionID == sessionID else { return }
        if window == nil {
            let window = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 420, height: 180),
                styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: false
            )
            window.title = "Open · Add Private IP"
            window.level = .floating
            window.isFloatingPanel = true
            window.becomesKeyOnlyIfNeeded = false
            window.hidesOnDeactivate = false
            window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: AddPrivateIPView(settings: self, sessionID: sessionID))
            window.center()
            self.window = window
        }
        // Wait until menu tracking ends so dismissal cannot steal keyboard focus.
        RunLoop.main.perform(inModes: [.default]) { [weak self] in
            MainActor.assumeIsolated {
                guard let self, self.state.mode == .open, let window = self.window else { return }
                NSApp.activate(ignoringOtherApps: true)
                window.makeKeyAndOrderFront(nil)
            }
        }
    }
}

private struct AddPrivateIPView: View {
    let settings: PolicyViewModel
    let sessionID: String
    @State private var address = ""
    @State private var adding = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Save this IP for this VM and allow any TCP port on it for this Open session.")
                .font(.callout)
            HStack {
                TextField("Private IPv4 or IPv6 address", text: $address)
                    .onSubmit { add() }
                Button("Add") { add() }
                    .disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .disabled(adding)
            if let error { Text(error).foregroundStyle(.red) }
            Text("Changing grants closes current connections.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding()
        .disabled(settings.state.mode != .open)
        .onChange(of: address) { error = nil }
    }

    private func add() {
        let input = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !adding, !input.isEmpty, settings.state.mode == .open else { return }
        adding = true
        error = nil
        Task {
            defer { adding = false }
            do {
                try await settings.addPrivateIP(input, sessionID: sessionID)
                if settings.state.openSessionID == sessionID { settings.closeWindow() }
            } catch { self.error = error.localizedDescription }
        }
    }
}
