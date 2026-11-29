# Spike results

Device: iPhone 14 Pro, iOS 26.6.2. Build: `SigilNoAttest`, a development-signed
build that uses the development App Attest environment.

## Mode C, strict policy: farm attack (2026-10-20)

| Phase | Action | Result |
|---|---|---|
| attended | enroll (App Attest + Face ID key) | accepted |
| attended | post | accepted |
| unattended | post 1–3, with automation tapping "Try Face ID Again" | **0/3 accepted**: each stalled for 25 s on "Face Not Recognized", then the request was cancelled |

The server's `/summary` shows only the two attended operations. No unattended
request reached the server.

What automation could and couldn't do:
- It could see and tap the system Face ID sheet's "Try Face ID Again" and
  "Cancel" buttons (in the springboard UI tree; screenshots are in the
  `.xcresult`).
- None of those buttons lets it skip the scan.

### Repeat run (2026-10-20, 5 unattended posts)

The attended enroll and post were accepted. Unattended: **0/5 accepted**. Every
attempt stalled for 25 s and was then cancelled. Across both runs, C strict
accepted 0 of 8 unattended posts.

## Mode C, reuse-context control (2026-10-20)

Same as mode C strict, except the app keeps one `LAContext` and reuses it for
every signature. That's a common integration mistake.

| Phase | Action | Result |
|---|---|---|
| attended | enroll + post | accepted |
| unattended | post 1–3 | **3/3 accepted**, with no new Face ID scan |

Two conclusions:
1. The harness can detect a weak configuration, so the 0/3 for C strict is
   meaningful.
2. The server can't tell the difference. The App Attest assertion and the
   biometric signature are both valid, but "a fresh scan per action" was never
   enforced. The guarantee rests on the client doing this correctly, so the
   SDK must create a fresh `LAContext` for every signature.

## Mode B, App Attest only: farm attack (2026-10-20)

| Phase | Action | Result |
|---|---|---|
| attended | enroll (App Attest) | accepted |
| attended | post | accepted |
| unattended | post 1–3 | **3/3 accepted**, each with a genuine App Attest assertion and nobody present |

This confirms the farm gap. App Attest alone lets automation of a real device
post freely, and the harness detects that as a pass.

## Baseline: forge without a phone (mode A)

A software P-256 key enrolled, and 5/5 forged posts were accepted. Fabricated
attestations for modes B and C were rejected (`attest_chain`).

## Still to run

- [ ] Mode C, passcode-fallback with the passcode typed by automation
- [ ] Experiment 5: approval throughput, and Require Attention off
