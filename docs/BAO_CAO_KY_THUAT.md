# Báo cáo kỹ thuật: Hệ thống bảo mật dữ liệu y tế kết hợp ECC và AES-GCM

## 1. Bài toán và mục tiêu

Dữ liệu y tế chứa thông tin định danh và chẩn đoán có mức nhạy cảm cao. Mục tiêu
của đề tài là xây dựng một proof of concept bảo đảm:

1. **Confidentiality:** người không có khóa của Bob không đọc được bệnh án.
2. **Integrity:** mọi thay đổi ciphertext, nonce hoặc metadata đều bị phát hiện.
3. **Peer key agreement:** Alice và Bob suy ra cùng khóa phiên mà không truyền
   trực tiếp khóa AES trên kênh liên lạc.
4. **Usability:** gói mã hóa có thể truyền dưới dạng JSON/Base64 và demo được
   toàn bộ quá trình bằng một lệnh.

Đề tài không khẳng định đạt chuẩn sản phẩm y tế. Nó cô lập phần mật mã cốt lõi để
phân tích và thử nghiệm.

## 2. Kiến trúc hệ mật lai

Hệ lai dùng mật mã bất đối xứng cho **thỏa thuận khóa** và mật mã đối xứng cho
**mã hóa dữ liệu**:

```text
Alice: private_A + public_B  --ECDH--> Z
Z + random salt + context    --HKDF--> K_AES (256 bit)
patient JSON + AAD + nonce   --AES-GCM(K_AES)--> ciphertext || tag

Bob:   private_B + public_A  --ECDH--> cùng Z
cùng Z + salt + context      --HKDF--> cùng K_AES
ciphertext + tag + AAD       --AES-GCM verify/decrypt--> patient JSON
```

Gói tin truyền đi gồm:

| Trường | Bí mật? | Kích thước/vai trò |
|---|---:|---|
| `version`, `algorithm` | Không | Algorithm agility và kiểm tra protocol |
| `salt` | Không | 32 byte ngẫu nhiên cho HKDF |
| `nonce` | Không | 12 byte; phải duy nhất cho mỗi khóa GCM |
| `aad` | Không | Metadata được xác thực nhưng không mã hóa |
| `ciphertext` | Có | Bản mã nối với tag GCM 16 byte |

Salt và nonce không cần giữ bí mật. Public key được trao đổi ngoài envelope trong
demo để nhấn mạnh rằng ứng dụng phải có cơ chế chứng thực khóa riêng.

## 3. Nền tảng toán học

### 3.1 Elliptic Curve Cryptography và ECDH

Trên trường hữu hạn số nguyên tố, đường cong elliptic có dạng:

\[
E: y^2 \equiv x^3 + ax + b \pmod p
\]

với điều kiện không suy biến:

\[
4a^3 + 27b^2 \not\equiv 0 \pmod p.
\]

Project dùng NIST P-256 (`secp256r1`). Gọi \(G\) là điểm sinh có bậc lớn \(n\):

- Alice chọn số bí mật \(d_A \in [1,n-1]\), public key \(Q_A=d_AG\).
- Bob chọn số bí mật \(d_B \in [1,n-1]\), public key \(Q_B=d_BG\).
- Alice tính \(S_A=d_AQ_B=d_Ad_BG\).
- Bob tính \(S_B=d_BQ_A=d_Bd_AG\).

Do phép nhân vô hướng có tính kết hợp, \(S_A=S_B\). Thư viện chuẩn hóa tọa độ
của điểm chung thành shared secret \(Z\). Độ an toàn dựa trên độ khó của bài toán
logarithm rời rạc trên đường cong elliptic (ECDLP): biết \(G,Q=dG\) nhưng khó tìm
\(d\).

### 3.2 Vì sao không dùng trực tiếp shared secret?

Đầu ra ECDH chưa phải một khóa đối xứng được phân bố đều theo định dạng cần dùng.
Project dùng HKDF với SHA-256 theo hai pha ý niệm:

\[
PRK=\operatorname{HMAC}_{salt}(Z)
\]

\[
K=\operatorname{HKDF\text{-}Expand}(PRK,info,32).
\]

`salt` ngẫu nhiên dài 32 byte giúp quá trình extract vững hơn và tách khóa giữa
các bản mã. `info = hybrid-health-crypto/v1/aes-session-key` ràng buộc khóa với
ngữ cảnh giao thức, tránh dùng nhầm cùng secret cho mục đích khác. Kết quả dài
32 byte tương ứng AES-256.

### 3.3 AES-256-GCM

AES là block cipher có block 128 bit; AES-256 dùng khóa 256 bit và 14 vòng. GCM
kết hợp:

- CTR mode để tạo keystream và mã hóa: \(C=P\oplus KS\).
- Hàm băm phổ dụng GHASH trên trường \(GF(2^{128})\) để tạo tag xác thực.

Ở mức khái quát:

\[
T=\operatorname{MSB}_{128}\left(\operatorname{GHASH}_H(A,C)
\oplus E_K(J_0)\right)
\]

trong đó \(A\) là AAD, \(C\) là ciphertext và \(J_0\) được tạo từ nonce. Bob
chỉ trả plaintext khi tag tính lại khớp tag nhận được. API `AESGCM.decrypt` kiểm
tra tag trước khi ứng dụng sử dụng dữ liệu.

Nonce 96 bit là kích thước khuyến nghị cho GCM. **Tuyệt đối không tái sử dụng
cùng nonce với cùng AES key**, vì có thể làm lộ quan hệ giữa các plaintext và
phá tính xác thực. Project dùng RNG của hệ điều hành và đồng thời dùng salt mới,
vì vậy mỗi bản ghi có khóa phiên và nonce mới.

## 4. Luồng demo và ánh xạ mã nguồn

| Bước | Thực hiện | Vị trí |
|---:|---|---|
| 1 | Tạo `PatientRecord`, serialize JSON xác định | `models.py`, `demo.py` |
| 2–3 | Sinh cặp khóa Alice/Bob trên P-256 | `generate_ecc_key_pair` |
| 4 | Hai phía ECDH | `derive_session_key` |
| 5 | HKDF-SHA256 tạo khóa 32 byte | `derive_session_key` |
| 6 | AESGCM encrypt với nonce và AAD | `encrypt_patient_record` |
| 7 | Serialize envelope JSON/Base64 | `EncryptedEnvelope.to_json` |
| 8 | Bob derive, verify, decrypt | `decrypt_patient_record` |
| 9 | Lật một bit ciphertext | `run_demo` |
| 10 | Bắt `InvalidTag`, từ chối bản mã | `AuthenticationError` |

Authentication tag được thư viện nối vào 16 byte cuối của `ciphertext`. Khi demo
lật một bit, ciphertext mới không còn khớp với tag cũ. Xác suất giả mạo ngẫu nhiên
vượt qua một tag đầy đủ 128 bit xấp xỉ \(2^{-128}\), nhưng giới hạn sử dụng khóa
và các giả định của GCM vẫn phải được tuân thủ.

## 5. Mô hình đe dọa

### Đối thủ có thể

- Nghe lén và lưu lại toàn bộ encrypted envelope.
- Sửa ciphertext, tag, nonce, salt hoặc AAD trên đường truyền.
- Gửi bản mã tới người không giữ private key tương ứng.

### Demo bảo vệ được

- Ciphertext không thể giải mã nếu thiếu shared secret/khóa phiên.
- Sửa ciphertext, AAD hoặc nonce làm kiểm tra GCM thất bại.
- Private key của người khác tạo khóa phiên khác và tag không hợp lệ.
- Salt và nonce mới làm cùng plaintext tạo ciphertext khác nhau.

### Demo chưa bảo vệ được

1. **Man-in-the-middle:** ECDH thuần túy không chứng thực danh tính. Đối thủ có
   thể thay public key nếu Alice/Bob chưa pin fingerprint hoặc dùng certificate.
2. **Private-key compromise:** khóa dài hạn bị lộ cho phép suy ra khóa của các
   envelope đã lưu nếu dùng static-static ECDH. Dùng ephemeral ECDH đã ký để có
   forward secrecy.
3. **Replay:** envelope hợp lệ cũ có thể được gửi lại. Cần message ID, timestamp,
   sequence number và kho theo dõi replay; đưa các trường này vào AAD.
4. **Endpoint compromise:** mã hóa không giúp khi máy Alice/Bob đã bị chiếm quyền.
5. **Traffic analysis:** kích thước/thời điểm gửi và AAD không được che giấu.
6. **Vận hành:** chưa có KMS/HSM, rotation, revocation, RBAC/ABAC, audit log,
   backup, retention/deletion và giám sát.

## 6. Đề xuất kiến trúc production

- Dùng TLS 1.3 cho kênh truyền và coi message-level encryption là lớp bảo vệ bổ sung.
- Chứng thực public key bằng PKI/chứng thư số hoặc chữ ký Ed25519/ECDSA; xác minh
  fingerprint qua kênh độc lập khi phù hợp.
- Sinh ephemeral key cho mỗi phiên/bản ghi và ký ephemeral public key để kết hợp
  authentication với forward secrecy.
- Lưu private key trong KMS/HSM; không ghi khóa, shared secret hoặc plaintext vào log.
- Thêm `message_id`, `sender_id`, `recipient_id`, timestamp, purpose và policy
  version vào AAD; kiểm tra replay và quyền truy cập trước khi giải mã.
- Quy định cryptoperiod, rotation/revocation, quota theo khóa và cơ chế xóa an toàn.
- Thực hiện threat modeling, code review, dependency scanning, pentest và kiểm tra
  yêu cầu pháp lý của tổ chức/quốc gia trước khi xử lý dữ liệu thật.

## 7. Lựa chọn thuật toán và giới hạn lượng tử

AES-GCM phù hợp với dữ liệu lớn vì nhanh và được tăng tốc phần cứng. ECC tạo cùng
mức an toàn cổ điển với public key nhỏ hơn RSA, nên giảm băng thông và chi phí
trao đổi khóa.

Tuy nhiên, máy tính lượng tử đủ mạnh chạy **Shor** có thể giải ECDLP và phá ECDH
P-256. AES không bị Shor phá trực tiếp; **Grover** làm giảm bậc độ phức tạp vét
cạn, nên AES-256 vẫn tạo biên an toàn lượng tử đáng kể. Hướng mở rộng nghiên cứu
là thay/ghép ECDH bằng KEM hậu lượng tử (ví dụ ML-KEM) trong một hybrid key
establishment để chống chiến lược “harvest now, decrypt later”. Việc này không
nên tự thiết kế giao thức; cần bám tiêu chuẩn và thư viện đã được đánh giá.

## 8. Kết quả kiểm thử cần trình bày

Chạy:

```bash
PYTHONPATH=src ./.venv/bin/python -m unittest discover -v -s tests
```

Bộ test xác nhận round-trip, ECDH symmetry, độ dài AES key, JSON transport,
randomization và các ca âm: sửa ciphertext/AAD/nonce, dùng sai private key. Khi
thuyết trình nên vừa chạy demo vừa chạy test để phân biệt “happy path” và các
thuộc tính an toàn được kiểm chứng.

## 9. Kế hoạch hoàn thành trong 5 ngày

| Ngày | Sản phẩm |
|---:|---|
| 1 | Chốt phạm vi, threat model, kiến trúc và đọc ECC/ECDH/HKDF/GCM |
| 2 | Giải thích toán học, hoàn thiện module crypto và data model |
| 3 | Test trường hợp đúng/sai, thử nghiệm tamper và hoàn thiện CLI demo |
| 4 | Viết báo cáo, sơ đồ, phân tích giới hạn và hướng production/PQC |
| 5 | Chạy lại trên máy trình chiếu, chụp kết quả, làm slide và tập thuyết trình |

## 10. Kịch bản thuyết trình ngắn

1. Nêu vấn đề: AES nhanh nhưng cần chia sẻ khóa; ECC giải quyết thỏa thuận khóa.
2. Trình bày công thức \(d_AQ_B=d_BQ_A\), sau đó giải thích vì sao cần HKDF.
3. Mô tả GCM tạo cả ciphertext và tag; AAD được xác thực nhưng nhìn thấy được.
4. Chạy demo, chỉ ra Alice/Bob có secret/key giống nhau mà khóa không được gửi đi.
5. Lật một bit và nhấn mạnh Bob không nhận plaintext khi tag sai.
6. Kết thúc bằng threat model: bảo mật bản mã không đồng nghĩa với một hệ thống
   y tế production; phải giải quyết chứng thực khóa, KMS, replay và kiểm soát truy cập.

## 11. Tài liệu tham khảo chính

1. NIST, [SP 800-56A Rev. 3 — Pair-Wise Key-Establishment Schemes Using
   Discrete Logarithm Cryptography](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final),
   2018. Đây là tài liệu về các biến thể DH/ECDH và key establishment; NIST đã
   thông báo đang chuẩn bị cập nhật ấn phẩm này trong năm 2026.
2. H. Krawczyk, P. Eronen, [RFC 5869 — HMAC-based Extract-and-Expand Key
   Derivation Function](https://www.rfc-editor.org/info/rfc5869/), IETF, 2010.
3. NIST, [SP 800-38D — Galois/Counter Mode (GCM) and
   GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final), 2007.
4. NIST, [FIPS 197 — Advanced Encryption Standard
   (AES)](https://csrc.nist.gov/pubs/fips/197/final), updated 2023.
5. NIST, [FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism
   Standard](https://csrc.nist.gov/pubs/fips/203/final), 2024. Đây là nguồn cho
   hướng mở rộng ML-KEM hậu lượng tử, không phải thuật toán đã dùng trong demo.

Các nguồn trên là đặc tả/tiêu chuẩn gốc. Khi nộp báo cáo, cần ghi ngày truy cập
theo mẫu trích dẫn mà giảng viên yêu cầu.
