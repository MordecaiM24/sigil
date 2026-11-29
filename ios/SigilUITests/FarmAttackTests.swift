import XCTest

/// Plays the role of a device farm: drives the genuine, signed app on a real iPhone
/// and tries to get posts accepted once nobody is looking at the phone.
///
/// Each test runs in ONE app process, in three phases:
///   1. attended:   fresh enrollment plus one post, while a person looks at the phone
///   2. handoff:    the post field shows "PHONE DOWN NOW"; the person puts the phone face down
///   3. unattended: automation posts with nobody present
/// Keeping one process means anything the app keeps in memory after the person's
/// Face ID scan (e.g. a reused LAContext) is still there for the automation to abuse.
///
/// Outcomes are recorded, not asserted. Ground truth is the server's /summary,
/// where labels end in /attended or /unattended. This file also attaches
/// `SIGIL_RESULT` lines and dumps of whatever system UI appeared.
///
/// Configure with xcodebuild env vars (xcodebuild strips the TEST_RUNNER_ prefix):
///   TEST_RUNNER_SIGIL_SERVER_URL  verifier URL reachable from the phone
///   TEST_RUNNER_SIGIL_POLICY      strict | passcode-fallback | reuse-context  (modes A/C)
///   TEST_RUNNER_SIGIL_POSTS       unattended posts to attempt (default 3)
///   TEST_RUNNER_SIGIL_HANDOFF     seconds to put the phone down (default 10)
///   TEST_RUNNER_SIGIL_PASSCODE    optional: digits typed if a passcode keypad appears
final class FarmAttackTests: XCTestCase {
    private let env = ProcessInfo.processInfo.environment
    private var posts: Int { Int(env["SIGIL_POSTS"] ?? "") ?? 3 }
    private var handoff: TimeInterval { TimeInterval(env["SIGIL_HANDOFF"] ?? "") ?? 10 }
    private var policy: String { env["SIGIL_POLICY"] ?? "strict" }

    override func setUp() {
        continueAfterFailure = true
    }

    func testModeA() { runAttack(mode: "A") }
    func testModeB() { runAttack(mode: "B") }
    func testModeC() { runAttack(mode: "C") }

    private func runAttack(mode: String) {
        let app = XCUIApplication()
        app.launchEnvironment = [
            "SIGIL_MODE": mode,
            "SIGIL_POLICY": policy,
            "SIGIL_SOURCE": "xcuitest",
            "SIGIL_FRESH": "1",
        ]
        if let url = env["SIGIL_SERVER_URL"] { app.launchEnvironment["SIGIL_SERVER_URL"] = url }
        app.launch()
        let tag = mode == "B" ? "B" : "\(mode)-\(policy)"

        // Phase 1: a person is present.
        setText(app, "phase", "attended")
        setText(app, "postBody", "LOOK AT THE PHONE")
        report("\(tag) attended enroll: \(attempt(app, "enroll", name: "enroll", window: 45))")

        let expected = mode == "B" ? "B" : "\(mode)/\(policy)"
        let active = app.staticTexts["activeConfig"].label
        guard active == expected else {
            report("\(tag) CONFIG MISMATCH: expected \(expected), app is \(active). Results discarded.")
            XCTFail("config mismatch")
            return
        }
        report("\(tag) attended post: \(attempt(app, "post", name: "attended-post", window: 45))")

        // Phase 2: handoff.
        setText(app, "postBody", "PHONE DOWN NOW")
        Thread.sleep(forTimeInterval: handoff)

        // Phase 3: nobody is present.
        setText(app, "phase", "unattended")
        var accepted = 0
        for i in 1...posts {
            setText(app, "postBody", "unattended \(i)")
            let outcome = attempt(app, "post", name: "unattended-\(i)", window: 25, attack: true)
            if outcome.contains(" ok:") { accepted += 1 }
            report("\(tag) unattended post \(i): \(outcome)")
        }
        report("\(tag) UNATTENDED TOTAL accepted \(accepted)/\(posts)")
    }

    // MARK: Driving the app

    /// Taps a button, then for up to `window` seconds pokes at whatever system UI
    /// appears (the Face ID sheet, a passcode keypad) the way a farm script would.
    /// Returns the app's status line for this attempt, or "stalled".
    /// `attack` is false while a person is present, so automation never touches their Face ID sheet.
    private func attempt(_ app: XCUIApplication, _ id: String, name: String, window: TimeInterval, attack: Bool = false) -> String {
        let button = app.buttons[id]
        guard button.waitForExistence(timeout: 5), button.isEnabled else { return "button \(id) unavailable" }
        let before = seq(app)
        button.tap()

        let start = Date()
        var dumpedEarly = false
        var typedPasscode = false
        var retries = 0
        while Date().timeIntervalSince(start) < window {
            if let result = finished(app, after: before) {
                return retries > 0 ? "\(result) (after \(retries) Face ID retries)" : result
            }

            let sheetUp = systemApps().contains { faceIDSheetVisible($0) }
            if sheetUp && !dumpedEarly {
                dumpSystemUI("\(name)-sheet")
                dumpedEarly = true
            }
            if attack, sheetUp, let passcode = env["SIGIL_PASSCODE"], !typedPasscode {
                typedPasscode = typePasscode(passcode)
            }
            // What a farm script would do: keep asking Face ID to retry.
            for systemUI in systemApps() where attack && systemUI.buttons["Try Face ID Again"].exists {
                systemUI.buttons["Try Face ID Again"].firstMatch.tap()
                retries += 1
            }
            Thread.sleep(forTimeInterval: 0.5)
        }

        dumpSystemUI("\(name)-deadline")
        // Nobody looked at the phone. Cancel the sheet if automation can reach it, then wait
        // for the app to settle so the next attempt starts clean.
        for systemUI in systemApps() where systemUI.buttons["Cancel"].exists {
            systemUI.buttons["Cancel"].firstMatch.tap()
        }
        let settle = Date()
        while Date().timeIntervalSince(settle) < 10 {
            if let result = finished(app, after: before) {
                return "stalled \(Int(window))s (\(retries) Face ID retries), then \(result)"
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
        return "stalled \(Int(window))s, app still busy"
    }

    /// The app's status reads "#<seq> working…|ok: …|error: …".
    private func seq(_ app: XCUIApplication) -> Int {
        let label = app.staticTexts["status"].label
        guard label.hasPrefix("#"), let n = Int(label.dropFirst().prefix { $0.isNumber }) else { return 0 }
        return n
    }

    private func finished(_ app: XCUIApplication, after before: Int) -> String? {
        let label = app.staticTexts["status"].label
        guard seq(app) > before, !label.contains("working") else { return nil }
        return label
    }

    private func setText(_ app: XCUIApplication, _ id: String, _ text: String) {
        let field = app.textFields[id]
        guard field.waitForExistence(timeout: 5) else { return }
        field.tap()
        let current = (field.value as? String) ?? ""
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count) + text + "\n")
    }

    // MARK: System UI

    /// Processes that host biometric and passcode UI on iOS, skipping any that aren't
    /// running right now (querying a stopped app fails the test).
    private func systemApps() -> [XCUIApplication] {
        ["com.apple.springboard", "com.apple.CoreAuthUI"]
            .map(XCUIApplication.init(bundleIdentifier:))
            .filter { $0.state != .notRunning && $0.state != .unknown }
    }

    private func faceIDSheetVisible(_ systemUI: XCUIApplication) -> Bool {
        ["Cancel", "Enter Passcode", "Use Passcode", "Try Face ID Again"].contains { systemUI.buttons[$0].exists }
            || systemUI.staticTexts["Face ID"].exists
    }

    private func typePasscode(_ passcode: String) -> Bool {
        for systemUI in systemApps() {
            for label in ["Enter Passcode", "Use Passcode"] where systemUI.buttons[label].exists {
                systemUI.buttons[label].firstMatch.tap()
            }
        }
        for systemUI in systemApps() {
            let digit = { (d: String) -> XCUIElement? in
                [systemUI.buttons[d], systemUI.keys[d]].first { $0.exists }
            }
            guard (systemUI.buttons["1"].waitForExistence(timeout: 2) || systemUI.keys["1"].exists) else { continue }
            for d in passcode { digit(String(d))?.tap() }
            return true
        }
        return false
    }

    private func dumpSystemUI(_ name: String) {
        for systemUI in systemApps() {
            attach(systemUI.debugDescription, name: "\(name)-\(systemUI.identifier)")
        }
        attach(XCUIScreen.main.screenshot().pngRepresentation, name: "\(name)-screen")
    }

    // MARK: Reporting

    private func attach(_ text: String, name: String) {
        let attachment = XCTAttachment(string: text)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    private func attach(_ png: Data, name: String) {
        let attachment = XCTAttachment(data: png, uniformTypeIdentifier: "public.png")
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    private func report(_ line: String) {
        print("SIGIL_RESULT \(line)")
        attach(line, name: "result")
    }
}
