import DeviceCheck
import Foundation

struct ServerError: LocalizedError {
    let status: Int
    let body: String
    var errorDescription: String? { "server \(status): \(body)" }
}

struct ClientError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Per-mode enrollment state, persisted in UserDefaults. None of it is secret:
/// a Secure Enclave key's `dataRepresentation` is an encrypted handle that only
/// this device's Secure Enclave can use.
struct Enrollment: Codable {
    var deviceId: String
    var appAttestKeyId: String?
    var bioKeyData: Data?
    var policy: String?
}

final class SigilClient: @unchecked Sendable {
    let serverURL: URL
    let source: String
    /// Optional run phase ("attended", "unattended") appended to labels so the
    /// server log separates the person's actions from the automation's.
    var phase = ""
    private let keys = BiometricKeys()
    private let attest = DCAppAttestService.shared
    private let defaults = UserDefaults.standard

    init(serverURL: URL, source: String) {
        self.serverURL = serverURL
        self.source = source
    }

    // MARK: Local state

    func enrollment(_ mode: Mode) -> Enrollment? {
        guard let data = defaults.data(forKey: "enrollment.\(mode.rawValue)") else { return nil }
        return try? JSONDecoder().decode(Enrollment.self, from: data)
    }

    private func save(_ enrollment: Enrollment, _ mode: Mode) {
        defaults.set(try? JSONEncoder().encode(enrollment), forKey: "enrollment.\(mode.rawValue)")
    }

    func resetLocal() {
        for mode in Mode.allCases { defaults.removeObject(forKey: "enrollment.\(mode.rawValue)") }
        keys.forgetReusedContext()
    }

    // MARK: Enrollment

    func enroll(_ mode: Mode, policy: BioPolicy) async throws -> String {
        let challenge = try await fetchChallenge(mode, purpose: "enroll")
        switch mode {
        case .A:
            let key = try keys.create(policy: policy)
            let pub = key.publicKey.x963Representation
            let msg = Wire.enrollMsg(.A, challenge: challenge, extra: Wire.sha256hex(pub))
            let sig = try await bioSign(msg, keyData: key.dataRepresentation, policy: policy, reason: "Enroll (mode A)")
            let res = try await send("/a/enroll", [
                "challenge": challenge,
                "publicKey": Wire.b64url(pub),
                "signature": Wire.b64url(sig),
                "clientLabel": label(.A, policy: policy),
            ])
            let deviceId = try field(res, "deviceId")
            save(Enrollment(deviceId: deviceId, bioKeyData: key.dataRepresentation, policy: policy.rawValue), .A)
            return deviceId

        case .B:
            try requireAppAttest()
            let keyId = try await attest.generateKey()
            let keyIdWire = Wire.keyIdToB64url(keyId)
            let msg = Wire.enrollMsg(.B, challenge: challenge, extra: keyIdWire)
            let attestation = try await attest.attestKey(keyId, clientDataHash: Wire.sha256(msg))
            let res = try await send("/b/enroll", [
                "challenge": challenge,
                "keyId": keyIdWire,
                "attestation": Wire.b64url(attestation),
                "clientLabel": label(.B, policy: policy),
            ])
            let deviceId = try field(res, "deviceId")
            save(Enrollment(deviceId: deviceId, appAttestKeyId: keyId), .B)
            return deviceId

        case .C:
            try requireAppAttest()
            let keyId = try await attest.generateKey()
            let keyIdWire = Wire.keyIdToB64url(keyId)
            let bioKey = try keys.create(policy: policy)
            let bioPub = bioKey.publicKey.x963Representation
            let msg = Wire.enrollMsg(.C, challenge: challenge, extra: "\(keyIdWire).\(Wire.sha256hex(bioPub))")
            let bioSig = try await bioSign(msg, keyData: bioKey.dataRepresentation, policy: policy, reason: "Enroll (mode C)")
            // App Attest vouches for the biometric public key by signing over a message that contains its hash.
            let attestation = try await attest.attestKey(keyId, clientDataHash: Wire.sha256(msg))
            let res = try await send("/c/enroll", [
                "challenge": challenge,
                "keyId": keyIdWire,
                "attestation": Wire.b64url(attestation),
                "bioPublicKey": Wire.b64url(bioPub),
                "bioSignature": Wire.b64url(bioSig),
                "clientLabel": label(.C, policy: policy),
            ])
            let deviceId = try field(res, "deviceId")
            save(Enrollment(deviceId: deviceId, appAttestKeyId: keyId, bioKeyData: bioKey.dataRepresentation, policy: policy.rawValue), .C)
            return deviceId
        }
    }

    // MARK: Posting

    /// Untrusted tag the server logs so results can be grouped by who drove the app and how.
    func label(_ mode: Mode, policy: BioPolicy) -> String {
        let base = mode == .B ? "\(source)-B" : "\(source)-\(mode.rawValue)-\(policy.rawValue)"
        return phase.isEmpty ? base : "\(base)/\(phase)"
    }

    func post(_ mode: Mode, body: String) async throws {
        guard let enrollment = enrollment(mode) else { throw ClientError(message: "not enrolled in mode \(mode.rawValue)") }
        let policy = enrollment.policy.flatMap(BioPolicy.init(rawValue:)) ?? .strict
        let label = label(mode, policy: policy)
        let challenge = try await fetchChallenge(mode, purpose: "post")
        let msg = Wire.postMsg(mode, challenge: challenge, body: body)
        var payload: [String: String] = [
            "deviceId": enrollment.deviceId,
            "challenge": challenge,
            "body": body,
            "clientLabel": label,
        ]

        switch mode {
        case .A:
            let sig = try await bioSign(msg, keyData: try bioKeyData(enrollment), policy: policy, reason: "Approve post: \(body)")
            payload["signature"] = Wire.b64url(sig)
        case .B:
            let assertion = try await attest.generateAssertion(try attestKeyId(enrollment), clientDataHash: Wire.sha256(msg))
            payload["assertion"] = Wire.b64url(assertion)
        case .C:
            let bioSig = try await bioSign(msg, keyData: try bioKeyData(enrollment), policy: policy, reason: "Approve post: \(body)")
            // The assertion covers the biometric signature, so neither is valid without the other.
            let assertion = try await attest.generateAssertion(try attestKeyId(enrollment), clientDataHash: Wire.sha256(msg + bioSig))
            payload["bioSignature"] = Wire.b64url(bioSig)
            payload["assertion"] = Wire.b64url(assertion)
        }
        _ = try await send("/\(mode.rawValue.lowercased())/post", payload)
    }

    // MARK: Helpers

    private func bioSign(_ msg: Data, keyData: Data, policy: BioPolicy, reason: String) async throws -> Data {
        let keys = self.keys
        return try await Task.detached(priority: .userInitiated) {
            try keys.sign(msg, keyData: keyData, policy: policy, reason: reason)
        }.value
    }

    private func requireAppAttest() throws {
        guard attest.isSupported else { throw ClientError(message: "App Attest unsupported here (simulator?)") }
    }

    private func bioKeyData(_ e: Enrollment) throws -> Data {
        guard let data = e.bioKeyData else { throw ClientError(message: "missing biometric key") }
        return data
    }

    private func attestKeyId(_ e: Enrollment) throws -> String {
        guard let id = e.appAttestKeyId else { throw ClientError(message: "missing App Attest key") }
        return id
    }

    private func field(_ json: [String: Any], _ name: String) throws -> String {
        guard let value = json[name] as? String else { throw ClientError(message: "response missing \(name)") }
        return value
    }

    private func fetchChallenge(_ mode: Mode, purpose: String) async throws -> String {
        try field(try await send("/challenge", ["mode": mode.rawValue, "purpose": purpose]), "challenge")
    }

    private func send(_ path: String, _ payload: [String: String]) async throws -> [String: Any] {
        var request = URLRequest(url: serverURL.appending(path: path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)
        request.timeoutInterval = 15
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ServerError(status: status, body: String(decoding: data, as: UTF8.self))
        }
        return (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }
}
