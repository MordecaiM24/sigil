import SwiftUI

@main
struct SigilApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

@MainActor
final class Model: ObservableObject {
    @Published var mode: Mode
    @Published var policy: BioPolicy
    @Published var serverURL: String {
        didSet { rebuildClient() }
    }
    @Published var body = "hello from sigil"
    @Published var status = "idle"
    @Published var okCount = 0
    @Published var busy = false
    @Published var enrolledModes: Set<Mode> = []
    @Published var phase = ""
    /// Increments per action; status lines start with "#<seq>" so automation can
    /// tell a new result from a stale one.
    private var seq = 0

    /// "human" when a person drives the app, or e.g. "xcuitest" when an automation harness launches it.
    let source: String

    /// One long-lived client, so per-process state (the reused LAContext in the
    /// reuse-context variant) survives across actions, as it would in a real app.
    private var client: SigilClient?

    init() {
        let env = ProcessInfo.processInfo.environment
        mode = env["SIGIL_MODE"].flatMap(Mode.init(rawValue:)) ?? .C
        policy = env["SIGIL_POLICY"].flatMap(BioPolicy.init(rawValue:)) ?? .strict
        serverURL = env["SIGIL_SERVER_URL"]
            ?? UserDefaults.standard.string(forKey: "serverURL")
            ?? (Bundle.main.object(forInfoDictionaryKey: "SigilServerURL") as? String)
            ?? "http://127.0.0.1:8787"
        source = env["SIGIL_SOURCE"] ?? "human"
        rebuildClient()
        if env["SIGIL_FRESH"] == "1" { client?.resetLocal() }
        refreshEnrolled()
    }

    /// The mode and key policy this session will actually use, read from the
    /// enrollment rather than the pickers, so test labels can be checked.
    var activeConfig: String {
        guard let enrollment = client?.enrollment(mode) else { return "\(mode.rawValue)/not-enrolled" }
        return mode == .B ? "B" : "\(mode.rawValue)/\(enrollment.policy ?? "?")"
    }

    private func rebuildClient() {
        client = URL(string: serverURL).map { SigilClient(serverURL: $0, source: source) }
    }

    func refreshEnrolled() {
        enrolledModes = Set(Mode.allCases.filter { client?.enrollment($0) != nil })
    }

    func enroll() { run("enrolled") { client, mode, policy, _ in _ = try await client.enroll(mode, policy: policy) } }

    func post() {
        run("posted") { client, mode, _, body in try await client.post(mode, body: body) } onOK: { $0.okCount += 1 }
    }

    func resetLocal() {
        client?.resetLocal()
        okCount = 0
        status = "local keys cleared"
        refreshEnrolled()
    }

    private func run(
        _ verb: String,
        _ action: @escaping (SigilClient, Mode, BioPolicy, String) async throws -> Void,
        onOK: ((Model) -> Void)? = nil
    ) {
        guard let client, !busy else { return }
        UserDefaults.standard.set(serverURL, forKey: "serverURL")
        busy = true
        seq += 1
        let seq = self.seq
        client.phase = phase
        status = "#\(seq) working…"
        let (mode, policy, body) = (self.mode, self.policy, self.body)
        Task {
            do {
                try await action(client, mode, policy, body)
                status = "#\(seq) ok: \(verb) (\(mode.rawValue))"
                onOK?(self)
            } catch {
                status = "#\(seq) error: \(error.localizedDescription)"
            }
            busy = false
            refreshEnrolled()
        }
    }
}
