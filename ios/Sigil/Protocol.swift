import CryptoKit
import Foundation

/// Wire-format helpers. Must match docs/PROTOCOL.md exactly.
enum Wire {
    static func b64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// App Attest key IDs come back from iOS as standard base64.
    static func keyIdToB64url(_ keyId: String) -> String {
        guard let raw = Data(base64Encoded: keyId) else { return keyId }
        return b64url(raw)
    }

    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    static func sha256hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func enrollMsg(_ mode: Mode, challenge: String, extra: String) -> Data {
        Data("sigil-v0|\(mode.rawValue)|enroll|\(challenge)|\(extra)".utf8)
    }

    static func postMsg(_ mode: Mode, challenge: String, body: String) -> Data {
        Data("sigil-v0|\(mode.rawValue)|post|\(challenge)|\(sha256hex(Data(body.utf8)))".utf8)
    }
}

enum Mode: String, CaseIterable, Identifiable {
    case A, B, C
    var id: String { rawValue }

    var title: String {
        switch self {
        case .A: "A · trusted key"
        case .B: "B · App Attest"
        case .C: "C · Attest + Face ID"
        }
    }

    var usesBiometricKey: Bool { self != .B }
}

/// How the app configures its biometric key. Only `strict` is the intended design;
/// the others reproduce common mistakes so the spike can test them.
enum BioPolicy: String, CaseIterable, Identifiable {
    /// `.biometryCurrentSet`, fresh LAContext for every signature.
    case strict
    /// `.userPresence`: Face ID, falling back to the device passcode.
    case passcodeFallback = "passcode-fallback"
    /// Strict flags, but one LAContext is reused, so only the first signature prompts.
    case reuseContext = "reuse-context"

    var id: String { rawValue }
}
