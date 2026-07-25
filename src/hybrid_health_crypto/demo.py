"""Command-line demonstration covering all ten requested project steps."""

from __future__ import annotations

import argparse
from dataclasses import replace

from .crypto import (
    GCM_TAG_LENGTH,
    AuthenticationError,
    decrypt_patient_record,
    encrypt_patient_record,
    generate_ecc_key_pair,
    public_key_fingerprint,
)
from .models import PatientRecord


def _short_hex(value: bytes, visible_bytes: int = 8) -> str:
    return f"{value[:visible_bytes].hex()}... ({len(value)} bytes)"


def build_sample_patient() -> PatientRecord:
    return PatientRecord(
        patient_id="BN-2026-0001",
        full_name="Nguyễn Văn An",
        date_of_birth="1990-05-21",
        diagnosis="Tăng huyết áp độ 1",
        medication=["Amlodipine 5 mg/ngày"],
        blood_type="O+",
    )


def run_demo(*, show_secrets: bool = False) -> bool:
    print("\n=== HYBRID CRYPTOGRAPHY: ECC + AES-256-GCM ===\n")

    patient = build_sample_patient()
    print("[1] Tạo dữ liệu bệnh nhân")
    print(patient.to_bytes().decode("utf-8"), "\n")

    alice_private, alice_public = generate_ecc_key_pair()
    print("[2] Alice tạo ECC key pair (NIST P-256)")
    print("    Public-key fingerprint:", public_key_fingerprint(alice_public), "\n")

    bob_private, bob_public = generate_ecc_key_pair()
    print("[3] Bob tạo ECC key pair (NIST P-256)")
    print("    Public-key fingerprint:", public_key_fingerprint(bob_public), "\n")

    envelope, alice_session_key, alice_secret = encrypt_patient_record(
        patient, alice_private, bob_public
    )
    print("[4] Alice chạy ECDH với public key của Bob")
    print("    Shared secret:", _short_hex(alice_secret) if show_secrets else "[đã ẩn]")
    print("[5] HKDF-SHA256 sinh khóa phiên AES-256")
    print("    AES session key:", _short_hex(alice_session_key) if show_secrets else "[đã ẩn]")
    print("[6] AES-256-GCM mã hóa dữ liệu")
    print("    Nonce:", envelope.nonce.hex())
    print("    Authentication tag:", envelope.ciphertext[-GCM_TAG_LENGTH:].hex(), "\n")

    print("[7] Gửi encrypted envelope (JSON/Base64)")
    wire_json = envelope.to_json()
    print(wire_json, "\n")

    received_envelope = type(envelope).from_json(wire_json)
    recovered, bob_session_key, bob_secret = decrypt_patient_record(
        received_envelope, bob_private, alice_public
    )
    print("[8] Bob ECDH + HKDF và giải mã thành công")
    print("    ECDH secrets giống nhau:", alice_secret == bob_secret)
    print("    AES keys giống nhau:", alice_session_key == bob_session_key)
    print("    Dữ liệu khôi phục:", recovered.to_bytes().decode("utf-8"), "\n")

    changed = bytearray(received_envelope.ciphertext)
    changed[0] ^= 0b00000001
    tampered = replace(received_envelope, ciphertext=bytes(changed))
    print("[9] Kẻ tấn công lật 1 bit đầu tiên của ciphertext")
    print("    Ciphertext đã bị thay đổi trước khi đến Bob.")
    print("[10] Authentication tag kiểm tra tính toàn vẹn")
    try:
        decrypt_patient_record(tampered, bob_private, alice_public)
    except AuthenticationError as exc:
        print("    PHÁT HIỆN THÀNH CÔNG:", exc)
        print("\n=== KẾT LUẬN: DEMO HOÀN TẤT ===")
        return True

    print("    LỖI: dữ liệu bị sửa nhưng không bị phát hiện!")
    return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Demo ECDH + HKDF-SHA256 + AES-256-GCM cho dữ liệu y tế"
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="Hiện một phần khóa/secret chỉ để thuyết trình (không dùng production)",
    )
    args = parser.parse_args()
    raise SystemExit(0 if run_demo(show_secrets=args.show_secrets) else 1)


if __name__ == "__main__":
    main()

