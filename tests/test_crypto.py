from __future__ import annotations

from dataclasses import replace
import unittest

from hybrid_health_crypto.crypto import (
    AES_KEY_LENGTH,
    GCM_TAG_LENGTH,
    NONCE_LENGTH,
    AuthenticationError,
    decrypt_patient_record,
    derive_session_key,
    encrypt_patient_record,
    generate_ecc_key_pair,
)
from hybrid_health_crypto.demo import build_sample_patient
from hybrid_health_crypto.models import EncryptedEnvelope


def _encrypted_fixture():
    alice_private, alice_public = generate_ecc_key_pair()
    bob_private, bob_public = generate_ecc_key_pair()
    record = build_sample_patient()
    envelope, alice_key, alice_secret = encrypt_patient_record(
        record, alice_private, bob_public
    )
    return (
        record,
        envelope,
        alice_key,
        alice_secret,
        alice_public,
        bob_private,
    )


class HybridCryptoTests(unittest.TestCase):
    def test_ecdh_hkdf_is_symmetric_and_256_bit(self) -> None:
        alice_private, alice_public = generate_ecc_key_pair()
        bob_private, bob_public = generate_ecc_key_pair()
        salt = bytes(range(32))

        alice_key, alice_secret = derive_session_key(alice_private, bob_public, salt)
        bob_key, bob_secret = derive_session_key(bob_private, alice_public, salt)

        self.assertEqual(alice_secret, bob_secret)
        self.assertEqual(alice_key, bob_key)
        self.assertEqual(len(alice_key), AES_KEY_LENGTH)

    def test_encrypt_decrypt_round_trip(self) -> None:
        record, envelope, alice_key, alice_secret, alice_public, bob_private = (
            _encrypted_fixture()
        )
        recovered, bob_key, bob_secret = decrypt_patient_record(
            envelope, bob_private, alice_public
        )

        self.assertEqual(recovered, record)
        self.assertEqual(bob_key, alice_key)
        self.assertEqual(bob_secret, alice_secret)
        self.assertEqual(len(envelope.nonce), NONCE_LENGTH)
        self.assertGreaterEqual(len(envelope.ciphertext), GCM_TAG_LENGTH)

    def test_json_transport_round_trip(self) -> None:
        _, envelope, *_ = _encrypted_fixture()
        restored = EncryptedEnvelope.from_json(envelope.to_json())
        self.assertEqual(restored, envelope)

    def test_tampering_is_detected(self) -> None:
        for field in ("ciphertext", "aad", "nonce"):
            with self.subTest(field=field):
                _, envelope, _, _, alice_public, bob_private = _encrypted_fixture()
                original = getattr(envelope, field)
                changed = bytes([original[0] ^ 1]) + original[1:]
                tampered = replace(envelope, **{field: changed})

                with self.assertRaisesRegex(AuthenticationError, "authentication failed"):
                    decrypt_patient_record(tampered, bob_private, alice_public)

    def test_wrong_recipient_private_key_cannot_decrypt(self) -> None:
        _, envelope, _, _, alice_public, _ = _encrypted_fixture()
        mallory_private, _ = generate_ecc_key_pair()

        with self.assertRaises(AuthenticationError):
            decrypt_patient_record(envelope, mallory_private, alice_public)

    def test_random_nonce_and_salt_make_ciphertexts_different(self) -> None:
        alice_private, _ = generate_ecc_key_pair()
        _, bob_public = generate_ecc_key_pair()
        record = build_sample_patient()

        first, *_ = encrypt_patient_record(record, alice_private, bob_public)
        second, *_ = encrypt_patient_record(record, alice_private, bob_public)

        self.assertNotEqual(first.salt, second.salt)
        self.assertNotEqual(first.nonce, second.nonce)
        self.assertNotEqual(first.ciphertext, second.ciphertext)


if __name__ == "__main__":
    unittest.main()
