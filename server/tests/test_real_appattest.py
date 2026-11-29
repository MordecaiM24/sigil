"""Regression checks against genuine iOS 14 App Attest samples."""

import base64
from datetime import datetime
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization

from sigil_server.appattest import VerifyError, verify_assertion, verify_attestation


FIXTURES = Path(__file__).parent / "fixtures" / "veehaitch"
ROOT = Path(__file__).parents[1] / "apple_app_attest_root_ca.pem"


def samples():
    for path in sorted(FIXTURES.glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if doc and doc["type"] in ("attestation", "assertion"):
                yield pytest.param(doc, id=f"{path.stem}-{doc['type']}")


@pytest.mark.parametrize("sample", list(samples()))
def test_real_app_attest_sample(sample):
    app_id = f"{sample['teamIdentifier']}.{sample['bundleIdentifier']}"
    client_hash = base64.b64decode(sample["clientDataHashSha256Base64"])
    pem = sample["publicKey"].strip()
    if "-----BEGIN PUBLIC KEY-----" not in pem:
        pem = f"-----BEGIN PUBLIC KEY-----\n{pem}\n-----END PUBLIC KEY-----"
    key = serialization.load_pem_public_key(pem.encode())
    expected = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    if sample["type"] == "attestation":
        public, receipt = verify_attestation(
            base64.b64decode(sample["attestationBase64"]), client_hash,
            base64.b64decode(sample["keyIdBase64"]), root_ca_pem=ROOT.read_bytes(),
            app_id=app_id, production=sample["environment"] == "production",
            at=datetime.fromisoformat(sample["timestamp"].replace("Z", "+00:00")),
        )
        assert public == expected
        assert isinstance(receipt, bytes) and receipt
    else:
        assertion = base64.b64decode(sample["assertionBase64"])
        counter = sample["counter"]
        assert verify_assertion(assertion, client_hash, expected, counter - 1, app_id=app_id) == counter
        with pytest.raises(VerifyError, match="^counter_replay$"):
            verify_assertion(assertion, client_hash, expected, counter, app_id=app_id)
