from __future__ import annotations

import argparse
import base64
import hashlib
import secrets
import time
from pathlib import Path

import cbor2
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .appattest import VerifyError, sha256, verify_assertion, verify_attestation, verify_bio
from .store import Store

APP_ID = "VKT9H976HC.dev.mordecai.sigil"
ROOT = Path(__file__).resolve().parents[1] / "apple_app_attest_root_ca.pem"
EVENTS = Path(__file__).resolve().parents[1] / "data" / "events.jsonl"


def b64(value: str, reason: str = "encoding") -> bytes:
    if not isinstance(value, str):
        raise VerifyError(reason)
    try:
        # iOS keyId may retain standard base64 alphabet and padding.
        return base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4), validate=True)
    except (ValueError, base64.binascii.Error):
        raise VerifyError(reason)


def required(payload: dict, name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str):
        raise VerifyError("field_missing")
    return value


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def enroll_msg(mode: str, challenge: str, extra: str) -> bytes:
    return f"sigil-v0|{mode}|enroll|{challenge}|{extra}".encode()


def post_msg(mode: str, challenge: str, body: str) -> bytes:
    return f"sigil-v0|{mode}|post|{challenge}|{digest(body.encode())}".encode()


def create_app(*, root_ca_pem: bytes | None = None, app_id: str = APP_ID,
               production: bool = False, event_path: Path = EVENTS) -> FastAPI:
    app = FastAPI()
    app.state.store = Store(event_path)
    root = root_ca_pem if root_ca_pem is not None else ROOT.read_bytes()
    store = app.state.store

    @app.post("/challenge")
    async def challenge(request: Request):
        try:
            p = await request.json()
            if p.get("mode") not in ("A", "B", "C") or p.get("purpose") not in ("enroll", "post"):
                raise VerifyError("challenge_scope")
            value, expires = store.challenge(p["mode"], p["purpose"])
            return {"challenge": value, "expiresAt": expires}
        except (ValueError, AttributeError):
            return JSONResponse({"reason": "challenge_scope"}, status_code=400)

    def attempt(mode: str, op: str, p: dict, remote: str | None):
        device_id = p.get("deviceId") if isinstance(p.get("deviceId"), str) else None
        label = p.get("clientLabel") if isinstance(p.get("clientLabel"), str) else None
        reason = "ok"
        ok = False
        result = {}
        try:
            challenge_value = required(p, "challenge")
            store.consume(challenge_value, mode, op)
            if op == "enroll":
                if mode == "A":
                    public = b64(required(p, "publicKey"))
                    signature = b64(required(p, "signature"))
                    verify_bio(public, signature, enroll_msg(mode, challenge_value, digest(public)))
                    device_id = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
                    with store.lock:
                        store.devices[device_id] = {"mode": mode, "public": public,
                                                    "counter": 0, "enrolledAt": time.time(), "clientLabel": label}
                else:
                    key_id_text = required(p, "keyId")
                    key_id = b64(key_id_text)
                    if len(key_id) != 32:
                        raise VerifyError("key_id_mismatch")
                    extra = key_id_text
                    bio_public = None
                    if mode == "C":
                        bio_public = b64(required(p, "bioPublicKey"))
                        extra += "." + digest(bio_public)
                    msg = enroll_msg(mode, challenge_value, extra)
                    if mode == "C":
                        verify_bio(bio_public, b64(required(p, "bioSignature")), msg)
                    public, receipt = verify_attestation(b64(required(p, "attestation")), sha256(msg), key_id,
                                                         root_ca_pem=root, app_id=app_id, production=production)
                    device_id = key_id_text
                    with store.lock:
                        store.devices[device_id] = {"mode": mode, "public": public, "counter": 0,
                                                    "receipt": receipt, "bio_public": bio_public,
                                                    "enrolledAt": time.time(), "clientLabel": label}
                result = {"deviceId": device_id}
            else:
                device_id = required(p, "deviceId")
                with store.lock:
                    device = store.devices.get(device_id)
                    if device is None or device["mode"] != mode:
                        raise VerifyError("device_unknown")
                    msg = post_msg(mode, challenge_value, required(p, "body"))
                    if mode == "A":
                        verify_bio(device["public"], b64(required(p, "signature")), msg)
                    else:
                        client_hash = sha256(msg)
                        if mode == "C":
                            bio_sig = b64(required(p, "bioSignature"))
                            verify_bio(device["bio_public"], bio_sig, msg)
                            client_hash = sha256(msg + bio_sig)
                        device["counter"] = verify_assertion(b64(required(p, "assertion")), client_hash,
                                                              device["public"], device["counter"], app_id=app_id)
                result = {"ok": True}
            ok = True
        except VerifyError as exc:
            reason = str(exc)
        store.log({"ts": time.time(), "mode": mode, "op": op, "ok": ok, "reason": reason,
                   "deviceId": device_id, "clientLabel": label, "remote": remote})
        return result if ok else JSONResponse({"reason": reason}, status_code=400)

    for mode in ("A", "B", "C"):
        for op in ("enroll", "post"):
            async def route(request: Request, m=mode, operation=op):
                try:
                    payload = await request.json()
                    if not isinstance(payload, dict):
                        payload = {}
                except ValueError:
                    payload = {}
                return attempt(m, operation, payload, request.client.host if request.client else None)
            app.add_api_route(f"/{mode.lower()}/{op}", route, methods=["POST"])

    @app.get("/events")
    def events():
        with store.lock:
            return list(store.events)

    @app.get("/devices")
    def devices():
        with store.lock:
            return [{"deviceId": device_id, "mode": device["mode"], "counter": device["counter"],
                     "enrolledAt": device["enrolledAt"], "clientLabel": device["clientLabel"]}
                    for device_id, device in store.devices.items()]

    @app.get("/summary")
    def summary():
        with store.lock:
            counts = {}
            for e in store.events:
                key = (e["mode"], e["op"], e["clientLabel"])
                if key not in counts:
                    counts[key] = {"mode": key[0], "op": key[1], "clientLabel": key[2], "pass": 0, "fail": 0}
                counts[key]["pass" if e["ok"] else "fail"] += 1
            return list(counts.values())

    @app.post("/reset")
    def reset():
        store.reset()
        return {"ok": True}

    return app


app = create_app()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--production", action="store_true")
    args = parser.parse_args()
    uvicorn.run(create_app(production=args.production), host=args.host, port=args.port)
