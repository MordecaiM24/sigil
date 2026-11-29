# Sigil verifier

Requires Python 3.12+ and uv.

```sh
cd server
uv run sigil-server --host 0.0.0.0 --port 8787
```

The default accepts development App Attest (`appattestdevelop`). Add `--production` to accept the production AAGUID. The app ID is `VKT9H976HC.dev.mordecai.sigil`. The bundled Apple root anchors certificate verification. Devices and challenges live in memory; every enrollment and post attempt is appended to `server/data/events.jsonl`. `POST /reset` clears memory and the event log.

`GET /devices` lists current registrations by mode, including device ID, counter, enrollment time, and the enrollment `clientLabel` (an untrusted client value).

On a phone on the same LAN, set the client server URL to `http://<computer-LAN-IP>:8787`. Listen on `0.0.0.0` and allow port 8787 through the computer firewall. iOS may require a development transport exception for local HTTP.

```sh
cd server
uv run pytest
cd ..
uv run --script attacks/forge_baseline.py --server http://127.0.0.1:8787 -n 3
```

The forge script needs no device. It exercises A with a software P-256 key and sends fabricated App Attest objects to B and C.

## Certificate validation

App Attest uses a proprietary certificate profile. The verifier checks certificate validity, issuer names, signatures to the pinned root, CA constraints, intermediate signing usage, and critical extensions explicitly. It verifies the nonce and authenticator data afterward.
