import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// A Secure Enclave P-256 key whose every use is gated by the Secure Enclave itself,
/// not by an app-side `evaluatePolicy` boolean.
final class BiometricKeys: @unchecked Sendable {
    private let lock = NSLock()
    private var reusedContext: LAContext?

    func create(policy: BioPolicy) throws -> SecureEnclave.P256.Signing.PrivateKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            Self.flags(for: policy),
            &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        return try SecureEnclave.P256.Signing.PrivateKey(
            accessControl: access,
            authenticationContext: context(for: policy, reason: "Create your Sigil key")
        )
    }

    /// Signs `message`. Blocks while the system Face ID sheet is up, so call it off the main thread.
    func sign(_ message: Data, keyData: Data, policy: BioPolicy, reason: String) throws -> Data {
        let key = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: keyData,
            authenticationContext: context(for: policy, reason: reason)
        )
        return try key.signature(for: message).derRepresentation
    }

    func forgetReusedContext() {
        lock.lock(); defer { lock.unlock() }
        reusedContext?.invalidate()
        reusedContext = nil
    }

    private static func flags(for policy: BioPolicy) -> SecAccessControlCreateFlags {
        switch policy {
        case .strict, .reuseContext: [.privateKeyUsage, .biometryCurrentSet]
        case .passcodeFallback: [.privateKeyUsage, .userPresence]
        }
    }

    private func context(for policy: BioPolicy, reason: String) -> LAContext {
        lock.lock(); defer { lock.unlock() }
        if policy == .reuseContext, let reusedContext { return reusedContext }
        let context = LAContext()
        context.localizedReason = reason
        if policy != .passcodeFallback {
            // Hide the "Enter Passcode" button; .biometryCurrentSet would refuse it anyway.
            context.localizedFallbackTitle = ""
        }
        if policy == .reuseContext { reusedContext = context }
        return context
    }
}
