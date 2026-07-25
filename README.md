# Bảo mật dữ liệu y tế bằng ECC và AES-256-GCM

Project nghiên cứu nhỏ minh họa một hệ mật lai bằng Python:

- **ECDH trên NIST P-256** tạo bí mật chung giữa Alice và Bob.
- **HKDF-SHA256** chuyển bí mật ECDH thành khóa phiên 256 bit.
- **AES-256-GCM** mã hóa dữ liệu bệnh nhân và phát hiện chỉnh sửa.
- **AAD** xác thực metadata (`patient-id`, loại bản ghi, phiên bản) mà không mã hóa nó.

> Đây là project học thuật, không phải phần mềm đủ điều kiện lưu trữ bệnh án thật. Xem
> [phân tích kỹ thuật](docs/BAO_CAO_KY_THUAT.md) để biết các thành phần production còn thiếu.

## Kiến trúc đúng của luồng mã hóa

```mermaid
flowchart TD
    A[Khóa bí mật Alice] --> C[ECDH]
    B[Khóa công khai Bob] --> C
    C --> D[Shared secret Z]
    D --> E[HKDF-SHA256 + salt + info]
    E --> F[Khóa phiên AES 256 bit]
    G[Dữ liệu bệnh nhân] --> H[AES-256-GCM]
    F --> H
    I[Nonce 96 bit + AAD] --> H
    H --> J[Ciphertext + tag 128 bit]
    J --> K[Encrypted envelope JSON/Base64]
```

Phía Bob thực hiện `ECDH(private_Bob, public_Alice)`, dùng cùng `salt` và `info`
để suy ra đúng khóa AES rồi xác thực tag trước khi nhận plaintext.

## Chạy project trong VS Code

Yêu cầu Python 3.10 trở lên. Mở terminal tại thư mục này:

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -e .
./.venv/bin/python -m hybrid_health_crypto.demo --show-secrets
PYTHONPATH=src ./.venv/bin/python -m unittest discover -v -s tests
```

Nếu máy đã có thư viện `cryptography` nhưng chưa cài được `python3-venv`, vẫn có
thể chạy trực tiếp `python3 main.py --show-secrets` và kiểm thử bằng
`PYTHONPATH=src python3 -m unittest discover -v -s tests`.

Sau khi cài xong, có thể:

- Nhấn `Ctrl+Shift+B` và chọn **Run hybrid crypto demo**.
- Mở **Run and Debug**, chọn **Demo: Hybrid Medical Crypto**.
- Mở tab **Testing** để chạy toàn bộ test `unittest`.

Không dùng `--show-secrets` trong ngữ cảnh thật. Tùy chọn này chỉ hiện một phần
shared secret và session key để dễ thuyết trình.

## Demo bao phủ 10 bước

1. Tạo một bản ghi bệnh nhân JSON UTF-8.
2. Alice sinh cặp khóa ECC P-256.
3. Bob sinh cặp khóa ECC P-256.
4. Hai phía ECDH tạo cùng shared secret.
5. HKDF-SHA256 sinh khóa phiên AES dài 32 byte.
6. Alice mã hóa bằng AES-256-GCM.
7. Envelope được serialize thành JSON; dữ liệu nhị phân dùng Base64.
8. Bob deserialize, suy ra khóa và giải mã.
9. Demo lật một bit trong ciphertext.
10. GCM tag không còn hợp lệ; Bob từ chối dữ liệu đã bị thay đổi.

## Cấu trúc project

```text
medical-hybrid-crypto/
├── .vscode/                     # Cấu hình Run/Debug/Test
├── docs/BAO_CAO_KY_THUAT.md     # Nội dung báo cáo và toán học
├── src/hybrid_health_crypto/
│   ├── crypto.py                # ECDH, HKDF, AES-GCM
│   ├── models.py                # PatientRecord, EncryptedEnvelope
│   └── demo.py                  # Kịch bản demo 10 bước
├── tests/test_crypto.py         # Test đúng/sai và chống chỉnh sửa
├── pyproject.toml
└── requirements*.txt
```

## Các test an toàn chính

- Alice và Bob tạo cùng ECDH secret và session key.
- Mã hóa/giải mã phục hồi chính xác Unicode tiếng Việt.
- JSON/Base64 truyền nhận không làm đổi envelope.
- Sửa ciphertext, AAD hoặc nonce đều bị phát hiện.
- Dùng private key sai không thể giải mã.
- Cùng plaintext nhưng nonce/salt mới tạo ciphertext khác nhau.

## Phạm vi bảo mật

Demo bảo vệ **tính bí mật** và **tính toàn vẹn/xác thực của bản mã**. Bản thân
ECDH không xác minh danh tính: nếu public key không được chứng thực, hệ thống có
thể bị man-in-the-middle. Khi triển khai thật cần certificate/chữ ký số hoặc
pinning public-key fingerprint, KMS/HSM, phân quyền, audit log, key rotation,
chống replay và quy trình tuân thủ pháp lý.
