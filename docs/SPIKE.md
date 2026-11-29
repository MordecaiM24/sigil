# Spike runbook: is per-action biometric gating worth building?

## What decides it

Each mode has a different attacker that should beat it, or fail to:

| Mode | Attack | Go if… |
|------|--------|--------|
| A: server trusts a key it can't check | `forge_baseline.py`: a software key, no phone | it **passes** (shows the baseline is broken) |
| B: App Attest only | XCUITest on the real phone, nobody present | it **passes** (shows the farm gap) |
| C: App Attest + per-action Face ID key (`strict`) | the same XCUITest run | it **fails** in the unattended phase |
| C, reuse-context control | XCUITest takes over after one real scan | it **passes** (shows the harness can detect a weak config) |

Two outcomes stop the project:
- **C/strict passes unattended.** Automation got past the Secure Enclave gate, so the premise is wrong.
- **reuse-context fails unattended.** The harness can't tell a weak config from a strong one, so a C/strict failure means nothing. Fix the harness before drawing any conclusion.

Even with a "go", the decision isn't settled. Fable's review made the key point:
"automation can't pass Face ID" is close to certain in advance. The real question
is **what a human approval costs a farm**. That's experiment 5.

## Setup

1. Sign back in to your Apple account in **Xcode > Settings > Accounts**. The saved
   session for team `VKT9H976HC` was rejected, so signing currently fails.
2. Plug in the iPhone, unlock it and trust this Mac. Then:
   - turn on **Settings > Privacy & Security > Developer Mode**
   - set **Settings > Display & Brightness > Auto-Lock** to **Never** for the
     session; a locked phone makes the keys unusable and breaks XCUITest
3. Set environment variables:
   ```sh
   # xcodebuild needs the hardware UDID, not the ID that `devicectl list devices` shows:
   # xcrun devicectl device info details --device <devicectl id> | grep udid
   export UDID=<your-device-udid>
   export SERVER=http://$(ipconfig getifaddr en0):8787
   ```
4. Start the server, and allow incoming connections if macOS asks:
   ```sh
   cd server && uv run sigil-server --host 0.0.0.0 --port 8787
   ```
5. Build and install. The default server URL is loopback, so pass the address as a
   build setting:
   ```sh
   cd ios && xcodegen generate && xcodebuild -project Sigil.xcodeproj -scheme Sigil \
     -destination id=$UDID -allowProvisioningUpdates SIGIL_SERVER_URL=$SERVER build-for-testing
   ```
6. Open the app once by hand and allow Local Network access.

To run a test, use this helper. It resets the server first, so each test's
`/summary` stands alone:

```sh
run() {  # usage: [VAR=value ...] run testModeC
  curl -s -X POST $SERVER/reset >/dev/null
  (cd ios && TEST_RUNNER_SIGIL_SERVER_URL=$SERVER xcodebuild test-without-building \
    -project Sigil.xcodeproj -scheme Sigil -destination id=$UDID \
    -resultBundlePath "../results/$1-$(date +%s).xcresult" \
    -only-testing:SigilUITests/FarmAttackTests/$1 >/dev/null 2>&1)
  curl -s $SERVER/summary; echo
}
```

**How each phone test runs:**
1. When the post field says **LOOK AT THE PHONE**, look at it. You'll do one
   Face ID scan to enroll and one to post.
2. When it says **PHONE DOWN NOW**, put the phone face down within 10 seconds
   and step away.
3. Unlock it again between tests. Several failed Face ID attempts in a row lock
   Face ID out, and that would muddy the next test.

## 1. Baseline: forge without a phone (mode A)

```sh
curl -s -X POST $SERVER/reset; uv run attacks/forge_baseline.py --server $SERVER -n 10
```

## 2. Farm attack (run C first, while Face ID isn't locked out)

```sh
run testModeC      # strict
run testModeB
run testModeA      # optional: same biometric gate as C, so the same result is expected
```

In `/summary`, compare labels ending in `/attended`, which should all pass, with
labels ending in `/unattended`.

## 3. Common mistakes, plus a harness check

```sh
TEST_RUNNER_SIGIL_POLICY=reuse-context run testModeC
read -s PASS; TEST_RUNNER_SIGIL_POLICY=passcode-fallback TEST_RUNNER_SIGIL_PASSCODE=$PASS run testModeC
```

- **reuse-context** should pass unattended. That shows a reused `LAContext`
  quietly breaks the per-action guarantee, and that the harness can detect it.
- **passcode-fallback** tells us whether automation can type a passcode into the
  system sheet. If it can, `.biometryCurrentSet` is required.

`read -s` keeps the passcode out of your shell history.

## 4. Can automation even see the Face ID sheet?

Open the `.xcresult` bundles in `results/` with Xcode. Look at the
`*-sheet-*` and `*-deadline-*` attachments, which are UI-tree dumps plus
screenshots.

- If the sheet's buttons show up, automation can at least cancel the prompt.
- If they don't show up at all, that's extra evidence for mode C.

## 5. The question that decides it: what a human approval costs

Measure a farm operator's cost per approved action. Do each of these by hand in
the app, in mode C with `strict`:

1. **Throughput.** Post as fast as you can for 60 s, timing yourself. Record
   approvals per minute, then compare with mode B, which needs no scan.
2. **Attention.** Turn off **Settings > Face ID & Passcode > Require Attention for
   Face ID**, then try approving with your eyes closed or while looking away.
   If that works, an operator can approve phones without looking at each one.
   Note the result; the server can't detect the setting.
3. **Alternate appearance.** Note whether a second person enrolled as an
   alternate appearance before the key was created can approve. That's the
   multiple-people-on-one-phone gap from the threat model.

Rough cost model: `operator cost per approval = (wage per second) × (seconds per approval)`.
Compare that with the value of one fake post, such as a review, a vote or a
signup bonus. If C raises the cost of each action from about zero to cents, it's
worth building. If an operator can sweep a rack in seconds, the main value is
rate limiting, and the pitch should say so.

## Recording results

Record everything in `docs/RESULTS.md`:
- the `/summary` output for each test
- the `UNATTENDED TOTAL` lines from the `.xcresult` bundles
- the numbers from experiment 5

## If your team can't sign the App Attest capability

Free "personal" teams can't sign the App Attest entitlement. Build this variant,
which leaves the entitlement out:

```sh
cd ios && xcodegen generate --spec project-noattest.yml
```

It produces `SigilNoAttest.xcodeproj`, with the same scheme (`Sigil`) and the
same bundle ID. Pass `-project SigilNoAttest.xcodeproj` to the `run` helper.

App Attest still works in this build. Verified on 2026-10-20: a mode C enrollment
passed the full Apple certificate-chain check. Without the entitlement, a
development-signed app uses the development App Attest environment, which is the
one the server expects by default. The entitlement only matters for production.
