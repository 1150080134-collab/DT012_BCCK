# DT012 — Framework Functional Anatomy và STRIDE

Framework Python chạy cục bộ để phân tích chức năng và đánh giá mối đe dọa bảo mật
cho thiết bị đầu đọc kiểm soát truy cập. Project **không dùng giao diện web**,
database SQL hoặc dịch vụ cloud.

## 1. Kiến trúc

GitHub tự hiển thị sơ đồ Mermaid và bảng Markdown bên dưới; không cần chèn ảnh chụp
màn hình riêng để các sơ đồ này xuất hiện.

```mermaid
flowchart TD
    A[Workbook Excel: 16 thiết bị và evidence] --> B[Data Loader]
    B --> C[Functional Anatomy và Data Flow]
    C --> D[STRIDE Candidates có truy vết evidence]
    D --> E[Risk Assessment có điều kiện]
    E --> F[Mitigation]
    F --> G[Báo cáo Markdown và CSV]
```

## 2. Functional Anatomy tổng quát

Các nhóm công nghệ là tùy chọn; workbook chỉ đưa vào mô hình những tính năng được
ghi cho từng thiết bị. Khối xử lý là mô hình chức năng tổng quát, không xác nhận
linh kiện nội bộ của một model cụ thể.

```mermaid
flowchart LR
    C[Credential vật lý hoặc mobile] --> EI[External Inputs<br/>125 kHz / Smart Contactless / Mobile / Other]
    EI --> MCU[Computer / Microcontroller<br/>khối chức năng tổng quát]
    II[Internal Inputs<br/>Keypad / Biometric / Tamper / Other] --> MCU
    MCU --> IO[Internal Outputs<br/>Text Display / LEDs / Buzzer / Other]
    MCU --> EO[External Outputs<br/>Wiegand / Clock & Data / OSDP / SSCP / Other]
    EO --> ACU[Access Control Unit]
```

## 3. Quy trình phân tích

```mermaid
flowchart LR
    A[Đọc workbook và nguồn] --> B[Phân rã chức năng]
    B --> C[Lập luồng và bề mặt tấn công]
    C --> D[Tạo STRIDE candidates có điều kiện]
    D --> E[Chấm L/I khi đủ evidence và rationale]
    E --> F[Đề xuất biện pháp và xuất báo cáo]
```

## 4. STRIDE và Risk Assessment

| Nhóm | Mối đe dọa | Thuộc tính bảo mật liên quan |
|---|---|---|
| Spoofing | Giả mạo danh tính hoặc credential | Xác thực |
| Tampering | Can thiệp dữ liệu hoặc cấu hình | Toàn vẹn |
| Repudiation | Chối bỏ hành động | Khả năng truy vết |
| Information Disclosure | Tiết lộ thông tin | Bí mật |
| Denial of Service | Làm gián đoạn dịch vụ | Sẵn sàng |
| Elevation of Privilege | Leo thang đặc quyền | Phân quyền |

Điểm rủi ro dùng `Risk = Likelihood × Impact`, với L/I từ 1–5:

| Điểm | Mức |
|---:|---|
| 1–4 | Thấp |
| 5–9 | Trung bình |
| 10–16 | Cao |
| 17–25 | Rất cao |

Đây là rubric đề xuất để ưu tiên phân tích, chưa được hiệu chỉnh thực nghiệm. Chỉ
chấm kịch bản có căn cứ và ghi rationale; candidate thiếu căn cứ được giữ ở trạng
thái chưa chấm. Điểm số không phải xác suất khai thác đo được hay kết luận thiết bị
có lỗ hổng.

## 5. Kết quả batch hiện tại

- Nạp và xử lý **16 thiết bị**, tạo **64 STRIDE candidates** từ workbook.
- Có **44 candidate được chấm baseline có điều kiện** trên 14 thiết bị; **20 candidate**
  được giữ chưa chấm do thiếu bằng chứng/cấu hình.
- Trong các candidate được chấm: 34 mức trung bình và 10 mức thấp theo rubric đề xuất.
- Đây là phân tích desk-based từ workbook và tài liệu; **không phải kiểm thử xâm nhập**
  hay xác minh cấu hình reader/ACU thực tế. Không có điểm cao không đồng nghĩa thiết bị
  an toàn.

Báo cáo tổng hợp:

- [Báo cáo Markdown](outputs/assessment_16_devices.md)
- [Risk register CSV](outputs/assessment_16_devices.csv)

## 6. Cài đặt và chạy trên Windows

Yêu cầu Python 3.10 trở lên. Tại thư mục project, tạo môi trường và cài dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Chạy đánh giá đủ 16 thiết bị và tạo lại báo cáo:

```powershell
.\.venv\Scripts\python.exe generate_16_device_assessment.py
```

Workbook đầu vào mặc định:
`dataset/STRIDE_16_Readers_Datasheets_Evidence_UPDATED_Like_Screenshot.xlsx`.
Kết quả được ghi vào thư mục `outputs/`.

## 7. Kiểm thử

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## 8. Cấu trúc project

```text
.
├── .gitignore
├── README.md
├── dataset/
│   └── STRIDE_16_Readers_Datasheets_Evidence_UPDATED_Like_Screenshot.xlsx
├── generate_16_device_assessment.py
├── outputs/
│   ├── assessment_16_devices.csv
│   └── assessment_16_devices.md
├── requirements.txt
├── src/
│   ├── data_loader.py
│   ├── functional_anatomy/
│   ├── threat_identification/
│   ├── stride_engine/
│   ├── risk_assessment/
│   ├── mitigation.py
│   ├── protocol_review.py
│   └── reporting/
└── tests/
```

`.venv/` và cache Python được loại khỏi Git; mỗi máy tạo lại môi trường từ
`requirements.txt`.

## 9. Tài liệu tham khảo

- Jones, Williams & Anthi (2026), *The anatomy of an access control reader: a
  cybersecurity perspective*, [DOI 10.1093/cybsec/tyag008](https://doi.org/10.1093/cybsec/tyag008).
- Adam Shostack, *Experiences Threat Modeling at Microsoft* (tài liệu tham khảo
  cho STRIDE-per-element và giới hạn của risk scoring).
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)
- [NIST SP 800-30 Rev. 1 — Guide for Conducting Risk Assessments](https://doi.org/10.6028/NIST.SP.800-30r1)
- [Security Industry Association — OSDP](https://www.securityindustry.org/industry-standards/open-supervised-device-protocol/)

> Prototype phục vụ nghiên cứu. Không đưa mật khẩu, API key hoặc dữ liệu bí mật lên GitHub.
