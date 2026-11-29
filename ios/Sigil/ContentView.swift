import SwiftUI

struct ContentView: View {
    @StateObject private var model = Model()

    var body: some View {
        NavigationStack {
            Form {
                Section("Mode") {
                    Picker("Mode", selection: $model.mode) {
                        ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .accessibilityIdentifier("mode")
                    Text(model.mode.title).font(.footnote).foregroundStyle(.secondary)
                    Text(model.activeConfig)
                        .accessibilityIdentifier("activeConfig")
                        .font(.footnote.monospaced())

                    if model.mode.usesBiometricKey {
                        Picker("Key policy (set at enroll)", selection: $model.policy) {
                            ForEach(BioPolicy.allCases) { Text($0.rawValue).tag($0) }
                        }
                        .accessibilityIdentifier("policy")
                    }
                }

                Section("Post") {
                    TextField("Post text", text: $model.body)
                        .accessibilityIdentifier("postBody")
                    TextField("Phase label (optional)", text: $model.phase)
                        .textInputAutocapitalization(.never)
                        .accessibilityIdentifier("phase")
                    Button("Enroll") { model.enroll() }
                        .accessibilityIdentifier("enroll")
                        .disabled(model.busy)
                    Button("Post") { model.post() }
                        .accessibilityIdentifier("post")
                        .disabled(model.busy || !model.enrolledModes.contains(model.mode))
                }

                Section("Status") {
                    Text(model.status)
                        .accessibilityIdentifier("status")
                        .font(.callout.monospaced())
                    LabeledContent("Posts accepted", value: "\(model.okCount)")
                        .accessibilityIdentifier("okCount")
                    LabeledContent("Enrolled", value: model.enrolledModes.map(\.rawValue).sorted().joined(separator: " ").ifEmpty("none"))
                    LabeledContent("Source", value: model.source)
                }

                Section("Server") {
                    TextField("http://<mac-ip>:8787", text: $model.serverURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .accessibilityIdentifier("serverURL")
                    Button("Clear local keys", role: .destructive) { model.resetLocal() }
                        .accessibilityIdentifier("reset")
                }
            }
            .navigationTitle("Sigil spike")
        }
    }
}

private extension String {
    func ifEmpty(_ fallback: String) -> String { isEmpty ? fallback : self }
}
