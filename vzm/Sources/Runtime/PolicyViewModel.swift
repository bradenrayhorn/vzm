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
                self?.state = state
                if state.mode != .open { self?.closeWindow() }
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

    func remove(_ endpoint: String) {
        Task { await store.remove(endpoint) }
    }

    func add(_ input: String, revision: String) async throws -> Bool {
        let endpoints = try await Task.detached { try PolicyStore.resolve(endpoint: input) }.value
        return await store.add(endpoints, revision: revision)
    }

    func closeWindow() {
        window?.close()
        window = nil
    }

    func showWindow() {
        if window == nil {
            let window = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 510, height: 420),
                styleMask: [.titled, .closable, .resizable, .nonactivatingPanel], backing: .buffered, defer: false
            )
            window.title = "Open · Private endpoints"
            window.level = .floating
            window.isFloatingPanel = true
            window.becomesKeyOnlyIfNeeded = false
            window.hidesOnDeactivate = false
            window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: PrivateEndpointsView(settings: self))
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

private struct PrivateEndpointsView: View {
    @Bindable var settings: PolicyViewModel
    @State private var endpoint = ""
    @State private var adding = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Allow private endpoints for this Open session.")
                .font(.callout)
            HStack {
                TextField("IP:port or hostname:port", text: $endpoint)
                    .onSubmit { add() }
                Button("Add") { add() }
                    .disabled(endpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .disabled(adding)
            if let message = error ?? settings.state.error { Text(message).foregroundStyle(.red) }
            List(settings.state.endpoints, id: \.self) { endpoint in
                HStack {
                    Text(endpoint).font(.system(.body, design: .monospaced))
                    Spacer()
                    Button("Remove") { settings.remove(endpoint) }
                }
            }
            Text("Changing grants closes current connections.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding()
        .disabled(settings.state.mode != .open)
        .onChange(of: endpoint) { error = nil }
    }

    private func add() {
        let input = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !adding, !input.isEmpty, settings.state.mode == .open else { return }
        adding = true
        error = nil
        let revision = settings.state.revision
        Task {
            do {
                if try await settings.add(input, revision: revision) { endpoint = "" }
            } catch { self.error = error.localizedDescription }
            adding = false
        }
    }
}
