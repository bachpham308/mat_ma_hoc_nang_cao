"""ECC/ECDH, HKDF and AES-256-GCM composition for medical records.

This module is educational. A production system additionally needs a key
management service/HSM, authenticated public keys, access control, audit logs,
key rotation, replay protection and an approved operational security review.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .models import EncryptedEnvelope, PatientRecord

CURVE = ec.SECP256R1()
ALGORITHM = "ECDH-P256/HKDF-SHA256/AES-256-GCM"
HKDF_INFO = b"hybrid-health-crypto/v1/aes-session-key"
SALT_LENGTH = 32
NONCE_LENGTH = 12
AES_KEY_LENGTH = 32
GCM_TAG_LENGTH = 16


class AuthenticationError(ValueError):
    """Raised when ciphertext, tag, nonce or authenticated metadata was altered."""


def generate_ecc_key_pair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Generate a fresh NIST P-256 private/public key pair."""
    private_key = ec.generate_private_key(CURVE)
    return private_key, private_key.public_key()


def serialize_public_key(public_key: ec.EllipticCurvePublicKey) -> str:
    """Serialize a public key as PEM for display or transport."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def public_key_fingerprint(public_key: ec.EllipticCurvePublicKey) -> str:
    """Return a readable SHA-256 fingerprint for out-of-band verification."""
    encoded = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(encoded)
    raw = digest.finalize().hex()
    return ":".join(raw[index : index + 2] for index in range(0, len(raw), 2))


def derive_session_key(
    own_private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey,
    salt: bytes,
) -> tuple[bytes, bytes]:
    """Derive a 256-bit AES key and also return ECDH's raw shared secret.

    The raw ECDH output must not be used directly as an AES key. HKDF performs
    extract-and-expand with a per-message random salt and protocol-specific info.
    """
    if len(salt) != SALT_LENGTH:
        raise ValueError(f"HKDF salt must be {SALT_LENGTH} bytes")
    if own_private_key.curve.name != CURVE.name or peer_public_key.curve.name != CURVE.name:
        raise ValueError("Both ECDH keys must use NIST P-256")

    shared_secret = own_private_key.exchange(ec.ECDH(), peer_public_key)
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_LENGTH,
        salt=salt,
        info=HKDF_INFO,
    ).derive(shared_secret)
    return session_key, shared_secret


def encrypt_patient_record(
    record: PatientRecord,
    sender_private_key: ec.EllipticCurvePrivateKey,
    recipient_public_key: ec.EllipticCurvePublicKey,
    *,
    aad: bytes | None = None,
) -> tuple[EncryptedEnvelope, bytes, bytes]:
    """Encrypt a record for a recipient and return envelope, session key, secret.

    Returning derived material is useful only for the classroom demonstration.
    Production APIs should never expose either value.
    """
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    authenticated_data = aad or (
        f"record-type=patient;patient-id={record.patient_id};version=1".encode("utf-8")
    )
    session_key, shared_secret = derive_session_key(
        sender_private_key, recipient_public_key, salt
    )
    ciphertext = AESGCM(session_key).encrypt(
        nonce, record.to_bytes(), authenticated_data
    )
    envelope = EncryptedEnvelope(
        version=1,
        algorithm=ALGORITHM,
        salt=salt,
        nonce=nonce,
        aad=authenticated_data,
        ciphertext=ciphertext,
    )
    return envelope, session_key, shared_secret


def decrypt_patient_record(
    envelope: EncryptedEnvelope,
    recipient_private_key: ec.EllipticCurvePrivateKey,
    sender_public_key: ec.EllipticCurvePublicKey,
) -> tuple[PatientRecord, bytes, bytes]:
    """Authenticate, decrypt and deserialize a received record."""
    if envelope.version != 1 or envelope.algorithm != ALGORITHM:
        raise ValueError("Unsupported envelope version or algorithm")
    if len(envelope.nonce) != NONCE_LENGTH:
        raise ValueError(f"AES-GCM nonce must be {NONCE_LENGTH} bytes")
    if len(envelope.ciphertext) < GCM_TAG_LENGTH:
        raise ValueError("Ciphertext is shorter than the GCM authentication tag")

    session_key, shared_secret = derive_session_key(
        recipient_private_key, sender_public_key, envelope.salt
    )
    try:
        plaintext = AESGCM(session_key).decrypt(
            envelope.nonce, envelope.ciphertext, envelope.aad
        )
    except InvalidTag as exc:
        raise AuthenticationError(
            "AES-GCM authentication failed: data, tag, nonce, AAD or key is invalid"
        ) from exc
    return PatientRecord.from_bytes(plaintext), session_key, shared_secret

