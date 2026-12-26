# Kiểm thử cài đặt AES-GCM với NIST ACVP và Phát hiện Nonce trùng (DT004)

Dự án xây dựng khung thực nghiệm cục bộ gồm **hai trục đánh giá tách biệt** nhằm kiểm chứng khoảng cách giữa mô hình mật mã lý thuyết và hệ thống triển khai thực tế:

1. **Trục 1 — Kiểm thử cài đặt AES-GCM (Implementation Testing):** Đối chiếu hai thư viện Python (`cryptography 50.0.2` và `PyCryptodome 4.7.0`) trên **60 vector chính thức** của NIST ACVP (`ACVP-AES-GCM-1.0`, commit `975de31eb83d87039ec88934fdc47d8c312b892d`) kết hợp **88 ca kiểm thử đột biến (mutation)** làm sai lệch từng phần tử xác thực (`key`, `iv`, `aad`, `tag`, `ciphertext`).
2. **Trục 2 — Phát hiện tái sử dụng Nonce & Lớp bảo vệ `GuardedAESGCM`:** Cài đặt và so sánh **6 họ bộ phát hiện (`B0`–`V4`)** trên luồng dữ liệu mô phỏng có kiểm soát (3 hạt giống `42, 1337, 2026`; 3 tỷ lệ lỗi `0.001, 0.01, 0.05`), tích hợp lớp chặn trước mã hóa `GuardedAESGCM` và kịch bản minh họa hậu quả rò rỉ XOR khi AES-256-GCM dùng trùng nonce.

> **Lưu ý khoa học:** Dữ liệu NIST ACVP chỉ đóng vai trò oracle kiểm thử tính đúng đắn của thư viện AES-GCM và không chứa nhãn `nonce_reuse`. Các thí nghiệm đánh giá detector và guard sử dụng luồng sự kiện mô phỏng có nhãn trong môi trường cục bộ, không quét mạng ngoài hay tấn công hệ thống thật. Xem thêm phân tích đối chiếu với bài báo nền (*The adversary: the philosophy of cryptography*, Halpin 2025, DOI: `10.1093/cybsec/tyaf006`) tại [`docs/replication_profile.md`](docs/replication_profile.md).

---

## 1. Cấu trúc thư mục chính

- `configs/exp.json`: Tham số ma trận thực nghiệm (`seeds`, `reuse_rates`, `window_sizes`, `bloom_bits_per_item`, `bootstrap_resamples`).
- `data/raw/ACVP-Server/`: Snapshot cục bộ từ [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d).
- `data/processed/`: Dữ liệu đã chuẩn hóa (`acvp_pairs.csv`, `data_stats.json`, `manifest.json`, `acvp_gcm_validation.json`).
- `src/`: Mã nguồn kiểm thử, detector, bộ sinh dữ liệu, tính chỉ số, vẽ biểu đồ và demo:
  - `prepare_data.py`: Trích xuất và kiểm tra 60 cặp `(key, iv)` từ `ACVP-AES-GCM-1.0`.
  - `verify_acvp_gcm.py`: Đối chiếu trực tiếp 60 vector ACVP với `expectedResults.json`.
  - `aead_backends.py` & `run_implementation_tests.py`: Kiểm thử so sánh `cryptography` và `PyCryptodome` trên ACVP + 88 ca mutation.
  - `detectors.py`, `nonce_guard.py`, `run_nonce_misuse_tests.py`: 6 họ detector (`B0_nonce_only`, `B1_exact_pair`, `V1_norm_pair`, `V2_sqlite_unique`, `V3_bloom`, `V4_window`) và lớp bảo vệ `GuardedAESGCM`.
  - `generator.py`, `metrics.py`, `alerts.py`, `run_experiments.py`: Sinh log mô phỏng 4 kịch bản (`reuse_near`, `reuse_far`, `case_variant`, `cross_key`), đo Precision/Recall/F1/FAR, Bootstrap CI 95%, tốc độ và bộ nhớ Python (`tracemalloc`).
  - `plot.py`: Sinh các biểu đồ kết quả và biểu đồ phân tích lỗi.
  - `demo_consequence.py`: Minh họa hậu quả rò rỉ XOR bản rõ khi AES-256-GCM lặp nonce.
- `docs/figures/`: Các sơ đồ khối (`draw_diagrams.py`) và biểu đồ chất lượng 300 DPI (`restyle_charts.py`), ánh xạ chi tiết trong [`docs/BANG_HINH.md`](docs/BANG_HINH.md).
- `tests/`: 3 bộ kiểm thử tự động (`test_acvp_gcm.py`, `test_detectors.py`, `test_nonce_guard.py` — tổng 33 test cases).
- `scripts/`: Script PowerShell tải dữ liệu (`download_acvp.ps1`) và chạy lại toàn bộ pipeline (`run_reproduction.ps1`).

---

## 2. Yêu cầu hệ thống & Cài đặt

- **Hệ điều hành:** Windows 10/11 (PowerShell).
- **Python:** Python `3.13.x` (môi trường kiểm chứng dùng Python `3.13.1`).
- Các gói thư viện phụ thuộc đã được khóa phiên bản trong [`requirements-lock.txt`](requirements-lock.txt) (`cryptography==50.0.2`, `pycryptodome==4.7.0`, `matplotlib==3.11.2`, `pytest==9.1.1`).

### Bước chuẩn bị môi trường (chỉ cần làm lần đầu)

Mở PowerShell tại thư mục gốc của dự án và chạy:

```powershell
# 1. Tạo môi trường ảo Python 3.13
py -3.13 -m venv .venv

# 2. Cài đặt đúng các thư viện đã khóa phiên bản
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt

# 3. (Chỉ chạy nếu thư mục data\raw\ACVP-Server chưa có sẵn)
.\scripts\download_acvp.ps1
```

---

## 3. Hướng dẫn chạy toàn bộ thực nghiệm

### Cách 1: Chạy tự động toàn bộ quy trình bằng 1 lệnh

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_reproduction.ps1
```

Script trên sẽ tự động kiểm tra thư viện và chạy tuần tự từ bước tiền xử lý dữ liệu, kiểm định ACVP, so sánh hai thư viện AES-GCM, đánh giá `GuardedAESGCM`, chạy ma trận 10 cấu hình detector, vẽ toàn bộ biểu đồ/sơ đồ 300 DPI, chạy demo XOR cho đến kiểm thử `pytest`.

### Cách 2: Chạy thủ công từng bước

```powershell
# 1. Chuẩn bị và kiểm tra checksum dữ liệu ACVP AES-GCM
.\.venv\Scripts\python.exe src\prepare_data.py

# 2. Kiểm định 60 vector ACVP chính thức (encrypt, decrypt, invalid-tag)
.\.venv\Scripts\python.exe src\verify_acvp_gcm.py

# 3. So sánh cryptography vs PyCryptodome (60 vector ACVP + 88 ca mutation)
.\.venv\Scripts\python.exe src\run_implementation_tests.py

# 4. Đánh giá GuardedAESGCM (chặn nonce trùng trước khi gọi hàm mã hóa)
.\.venv\Scripts\python.exe src\run_nonce_misuse_tests.py

# 5. Chạy ma trận thực nghiệm 3 seed x 3 reuse rate x 10 cấu hình detector
.\.venv\Scripts\python.exe src\run_experiments.py

# 6. Sinh toàn bộ biểu đồ và sơ đồ (300 DPI, full-color)
.\.venv\Scripts\python.exe src\plot.py
.\.venv\Scripts\python.exe src\plot.py --gcm-acvp
.\.venv\Scripts\python.exe src\plot.py --class-imbalance
.\.venv\Scripts\python.exe src\plot.py --error-by-scenario
.\.venv\Scripts\python.exe docs\figures\draw_diagrams.py
.\.venv\Scripts\python.exe docs\figures\restyle_charts.py

# 7. Chạy demo minh họa hậu quả AES-256-GCM dùng trùng nonce
.\.venv\Scripts\python.exe src\demo_consequence.py

# 8. Chạy toàn bộ 33 unit test kiểm chứng
.\.venv\Scripts\python.exe -m pytest -q
```

---

## 4. Tệp đầu ra và kết quả kiểm chứng

Sau khi chạy xong, toàn bộ kết quả được lưu cục bộ trong các thư mục sau:

- **Dữ liệu đã xử lý (`data/processed/`):** `acvp_pairs.csv`, `data_stats.json`, `manifest.json`, `acvp_gcm_validation.json` (60/60 vector ACVP đạt, 10 ca invalid-tag bị từ chối đúng).
- **So sánh 2 cài đặt AES-GCM (`results/implementation/`):** `comparison_summary.json`, `comparison_raw_runs.csv`, `backend_differences.csv` (cả `cryptography` và `PyCryptodome` đều đạt 60/60 vector ACVP và từ chối 88/88 ca mutation, 0 sai khác đầu ra).
- **Đánh giá `GuardedAESGCM` (`results/nonce_misuse/`):** `report.json`, `summary.csv`, `raw_events.csv` (`B1` và `V1` đạt Precision/Recall = 1.0, FAR = 0.0; chặn 30/30 reuse và 0 chặn nhầm).
- **Ma trận 10 cấu hình detector (`results/`):** `summary.csv`, `raw/results.csv`, `raw/errors_by_scenario.csv`, `alerts_sample.jsonl`, `config_used.json`, `env.json`, `run.log` và 9 tệp log SQLite trong `results/logs/`.
- **Biểu đồ & sơ đồ (`results/` và `docs/figures/`):** `fig_quality.png`, `fig_false_alarm.png`, `fig_speed.png`, `fig_memory.png` cùng bộ hình `hinh_2_2_gcm_subset.png`, `hinh_2_3_class_imbalance.png`, `hinh_3_1.png`–`hinh_3_7.png`, `hinh_4_1.png`–`hinh_4_5.png`.
- **Kiểm thử tự động:** `pytest -q` đạt `33 passed`.

> *(Thông lượng xử lý `tests/s` hoặc `events/s` phụ thuộc vào tải CPU tại thời điểm chạy trên máy cục bộ và được ghi nhận trực tiếp trong các tệp JSON/CSV kết quả sau mỗi lần chạy).*

---

## 5. An toàn và giới hạn sử dụng

- Toàn bộ khóa, nonce và bản rõ trong thí nghiệm đều là vector công khai hoặc dữ liệu giả lập dùng một lần; không dùng khóa thật, không lưu khóa thô vào log (chỉ lưu `key_id` dạng băm SHA-256), không gửi lưu lượng ra mạng ngoài.
- Kết quả thực nghiệm chỉ có giá trị kiểm chứng trong phạm vi 60 vector AES-GCM, 88 ca mutation và tập kịch bản mô phỏng đã thiết lập; không thay thế cho chứng nhận NIST chính thức hoặc kiểm thử môi trường production.
