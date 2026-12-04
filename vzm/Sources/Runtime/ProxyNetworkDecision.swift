import Foundation

/// A one-shot answer, never a policy snapshot cached by the proxy.
struct ProxyNetworkDecision: Encodable, Sendable {
    var id = ""
    var approved: Bool
    var open = false
    var intercept = false
}
