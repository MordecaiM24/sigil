# Sigil spike protocol (v0)

The spike answers one question: can automation on a genuine iPhone get past a
per-action Secure Enclave biometric key? The server exposes three modes so the
same attacks can run against each.

| Mode | What the server trusts | Expected vs. automation on a real device |
|------|------------------------|------------------------------------------|
| A    | A P-256 key the client says is biometric-gated (unverifiable) | Passes, and a script with no app passes too |
| B    | App Attest only | Passes |
| C    | App Attest + a Secure Enclave key, created with biometric access control and vouched for by App Attest | Stalls on the Face ID sheet |

## Constants

- App ID: `VKT9H976HC.dev.mordecai.sigil` (team ID + bundle ID)
- App Attest environment: development (`aaguid` = `appattestdevelop`). The server
  also accepts production (`appattest` followed by seven `0x00` bytes) when
  started with `--production`.
- Encoding: every binary field in JSON is base64url without padding. `sha256hex(x)`
  means lowercase hex.
- Signatures from app keys: ECDSA P-256 over SHA-256, DER-encoded (CryptoKit
  `derRepresentation`). Public keys are X9.63 uncompressed points (65 bytes,
  CryptoKit `x963Representation`).

## Challenges

`POST /challenge` takes `{"mode": "A"|"B"|"C", "purpose": "enroll"|"post"}` and
returns `{"challenge": <b64url 32 random bytes>, "expiresAt": <unix seconds>}`.

Each challenge:
- is single-use, consumed on first presentation whether or not verification passes
- expires 120 s after issue
- is valid only for the mode and purpose it was issued for

## Signed messages

All signed messages are UTF-8 strings:

```
enrollMsg(mode, challenge, extra) = "sigil-v0|" + mode + "|enroll|" + challenge + "|" + extra
postMsg(mode, challenge, body)    = "sigil-v0|" + mode + "|post|"   + challenge + "|" + sha256hex(body)
```

Here `challenge` is the b64url string exactly as issued, and `body` is the post
text as UTF-8 bytes.

## Mode A: baseline (biometrics trusted on the client's word)

This mode stands for the common pattern where the server stores a public key and
assumes the app created it with biometric access control.

- `POST /a/enroll` with `{challenge, publicKey, signature, clientLabel?}`
  - `signature` covers `enrollMsg("A", challenge, sha256hex(publicKey))`.
  - Returns `{"deviceId": <random id>}`.
- `POST /a/post` with `{deviceId, challenge, body, signature, clientLabel?}`
  - `signature` covers `postMsg("A", challenge, body)`.

## Mode B: App Attest only

- `POST /b/enroll` with `{challenge, keyId, attestation, clientLabel?}`
  - `clientDataHash = SHA256(enrollMsg("B", challenge, keyId))`
  - `keyId` is the b64url form of the raw 32-byte key ID. iOS returns it as
    standard base64; the client converts it.
  - Returns `{"deviceId": keyId}`.
- `POST /b/post` with `{deviceId, challenge, body, assertion, clientLabel?}`
  - `clientDataHash = SHA256(postMsg("B", challenge, body))`

## Mode C: App Attest + per-action biometric key

- `POST /c/enroll` with `{challenge, keyId, attestation, bioPublicKey, bioSignature, clientLabel?}`
  - `m = enrollMsg("C", challenge, keyId + "." + sha256hex(bioPublicKey))`
  - `bioSignature` is the biometric key's signature over `m`. That's one Face ID scan.
  - The attestation's `clientDataHash = SHA256(m)`. This is how App Attest vouches
    for the biometric public key.
- `POST /c/post` with `{deviceId, challenge, body, bioSignature, assertion, clientLabel?}`
  - `m = postMsg("C", challenge, body)`
  - `bioSignature` is the biometric key's signature over `m`, which needs a fresh Face ID scan.
  - `clientDataHash = SHA256(m || DER(bioSignature))`. The assertion covers the
    biometric signature, so neither signature is valid alone.

## Verifying an App Attest attestation (enrollment)

This follows Apple's "Validating apps that connect to your server":

1. CBOR-decode `{fmt: "apple-appattest", attStmt: {x5c: [leaf, intermediate], receipt}, authData}`.
2. Verify that `x5c` chains to `server/apple_app_attest_root_ca.pem`.
3. Compute `nonce = SHA256(authData || clientDataHash)`.
4. The leaf certificate's extension `1.2.840.113635.100.8.2` holds DER
   `SEQUENCE { [1] EXPLICIT OCTET STRING }`. Its octets must equal `nonce`.
5. `SHA256(leaf public key as an uncompressed point)` must equal `keyId`.
6. `authData[0:32]` must equal `SHA256(appId)`.
7. The sign count `authData[33:37]`, read as big-endian, must be `0`.
8. The `aaguid` at `authData[37:53]` must match the environment.
9. The credential ID length is `authData[53:55]`, read as big-endian. The
   credential ID that follows must equal `keyId`.

Then store `{keyId, publicKey, counter: 0, receipt}`.

## Verifying an App Attest assertion (post)

1. CBOR-decode `{signature, authenticatorData}`.
2. Compute `nonce = SHA256(authenticatorData || clientDataHash)`.
3. Verify `signature` as ECDSA-SHA256 over the message `nonce`. In other words,
   pass `nonce` to the verifier as the data, and the verifier hashes it again.
4. `authenticatorData[0:32]` must equal `SHA256(appId)`.
5. The counter `authenticatorData[33:37]`, read as big-endian, must be greater
   than the stored counter. On success, store the new value.

## Logging

Every enroll or post attempt, pass or fail, is appended to `server/data/events.jsonl` as:

```json
{"ts", "mode", "op", "ok", "reason", "deviceId", "clientLabel", "remote"}
```

- `GET /events` returns the log.
- `GET /summary` returns pass and fail counts grouped by `(mode, op, clientLabel)`.
- `GET /devices` returns registered devices with `deviceId`, `mode`, `counter`,
  `enrolledAt` (Unix seconds), and the enrollment `clientLabel`.

`clientLabel` is supplied by the client and **untrusted**. It only names which
attack or variant produced the request. This also applies to enrollment labels.
