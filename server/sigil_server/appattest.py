"""Pure App Attest verification. Public inputs are bytes except app_id and environment."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

NONCE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
DEVELOPMENT_AAGUID = b"appattestdevelop"
PRODUCTION_AAGUID = b"appattest" + bytes(7)


class VerifyError(ValueError):
    pass


def _fail(reason: str) -> None:
    raise VerifyError(reason)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _map(blob: bytes, reason: str) -> dict:
    try:
        value = cbor2.loads(blob)
        if isinstance(value, dict):
            return value
    except (ValueError, TypeError, EOFError, cbor2.CBORDecodeError):
        pass
    _fail(reason)


def _bytes(value: object, reason: str) -> bytes:
    if not isinstance(value, bytes):
        _fail(reason)
    return value


def _verify_cert_signature(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    key = issuer.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    else:
        _fail("attest_chain")


def _chain(leaf: x509.Certificate, intermediate: x509.Certificate, root: x509.Certificate,
           *, at: datetime | None = None) -> None:
    now = at if at is not None else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    for cert in (leaf, intermediate, root):
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            _fail("attest_chain")
    if leaf.issuer != intermediate.subject or intermediate.issuer != root.subject:
        _fail("attest_chain")
    try:
        recognized_critical = {
            x509.ExtensionOID.BASIC_CONSTRAINTS,
            x509.ExtensionOID.KEY_USAGE,
            x509.ExtensionOID.EXTENDED_KEY_USAGE,
        }
        for cert in (leaf, intermediate):
            if any(ext.critical and ext.oid not in recognized_critical for ext in cert.extensions):
                _fail("attest_chain")
        constraints = intermediate.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not constraints.ca:
            _fail("attest_chain")
        usage = intermediate.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.key_cert_sign:
            _fail("attest_chain")
        try:
            leaf_constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
            if constraints.path_length is not None and int(leaf_constraints.ca) > constraints.path_length:
                _fail("attest_chain")
            if leaf_constraints.ca:
                _fail("attest_chain")
        except x509.ExtensionNotFound:
            pass
        if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            _fail("attest_chain")
        _verify_cert_signature(leaf, intermediate)
        _verify_cert_signature(intermediate, root)
    except (InvalidSignature, x509.ExtensionNotFound, ValueError, TypeError):
        _fail("attest_chain")


def _der_nonce(extension: bytes) -> bytes:
    # DER SEQUENCE { [1] EXPLICIT OCTET STRING (32 bytes) }.
    if len(extension) != 38 or extension[:4] != b"\x30\x24\xa1\x22" or extension[4:6] != b"\x04\x20":
        _fail("attest_nonce")
    return extension[6:]


def verify_attestation(blob: bytes, client_data_hash: bytes, key_id: bytes, *, root_ca_pem: bytes,
                       app_id: str, production: bool = False, at: datetime | None = None) -> tuple[bytes, bytes]:
    obj = _map(blob, "attest_format")
    try:
        if obj.get("fmt") != "apple-appattest":
            _fail("attest_format")
        stmt = obj["attStmt"]
        chain = stmt["x5c"]
        if not isinstance(chain, list) or len(chain) != 2:
            _fail("attest_chain")
        leaf = x509.load_der_x509_certificate(_bytes(chain[0], "attest_chain"))
        intermediate = x509.load_der_x509_certificate(_bytes(chain[1], "attest_chain"))
        root = x509.load_pem_x509_certificate(root_ca_pem)
        auth = _bytes(obj["authData"], "attest_format")
        receipt = _bytes(stmt["receipt"], "attest_format")
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        if isinstance(exc, VerifyError):
            raise
        _fail("attest_format")
    _chain(leaf, intermediate, root, at=at)
    try:
        extension = leaf.extensions.get_extension_for_oid(NONCE_OID).value
        nonce = _der_nonce(extension.value)
    except (x509.ExtensionNotFound, AttributeError, ValueError):
        _fail("attest_nonce")
    if nonce != sha256(auth + client_data_hash):
        _fail("attest_nonce")
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        _fail("attest_key")
    public_key = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    if sha256(public_key) != key_id:
        _fail("key_id_mismatch")
    if len(auth) < 55:
        _fail("attest_authdata")
    if auth[:32] != sha256(app_id.encode()):
        _fail("app_id")
    if int.from_bytes(auth[33:37], "big") != 0:
        _fail("attest_counter")
    if auth[37:53] != (PRODUCTION_AAGUID if production else DEVELOPMENT_AAGUID):
        _fail("aaguid")
    size = int.from_bytes(auth[53:55], "big")
    if auth[55:55 + size] != key_id or size != len(key_id):
        _fail("credential_id")
    return public_key, receipt


def verify_assertion(blob: bytes, client_data_hash: bytes, public_key: bytes, counter: int, *,
                     app_id: str) -> int:
    obj = _map(blob, "assert_format")
    try:
        signature = _bytes(obj["signature"], "assert_format")
        auth = _bytes(obj["authenticatorData"], "assert_format")
    except (KeyError, TypeError):
        _fail("assert_format")
    if len(auth) < 37:
        _fail("assert_authdata")
    nonce = sha256(auth + client_data_hash)
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        key.verify(signature, nonce, ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature, TypeError):
        _fail("assert_sig")
    if auth[:32] != sha256(app_id.encode()):
        _fail("app_id")
    new_counter = int.from_bytes(auth[33:37], "big")
    if new_counter <= counter:
        _fail("counter_replay")
    return new_counter


def verify_bio(public_key: bytes, signature: bytes, message: bytes) -> None:
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature, TypeError):
        _fail("bio_sig")
