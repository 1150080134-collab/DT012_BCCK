"""Create a portable report bundle for one evaluated reader."""

from __future__ import annotations

import csv
from io import BytesIO, StringIO
from zipfile import ZIP_DEFLATED, ZipFile

from src.models import Device


def _csv_text(rows: list[dict[str, object]]) -> str:
    if not rows:
        return ""
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def _markdown_table(rows: list[dict[str, object]]) -> str:
    if not rows:
        return "_Không có dữ liệu._"
    columns = list(rows[0].keys())

    def clean(value: object) -> str:
        return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")

    lines = [
        "| " + " | ".join(columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    lines.extend(
        "| " + " | ".join(clean(row.get(column, "")) for column in columns) + " |"
        for row in rows
    )
    return "\n".join(lines)


def build_report_markdown(
    device: Device,
    anatomy: list[dict[str, str]],
    flows: list[dict[str, str]],
    threat_rows: list[dict[str, object]],
    protocol_rows: list[dict[str, str]],
) -> str:
    return "\n".join(
        [
            f"# Threat assessment — {device.device_id} {device.model}",
            "",
            "> Đây là đánh giá desk-based từ workbook; không phải xác nhận thiết bị bị khai thác hay báo cáo kiểm thử xâm nhập.",
            "",
            "## Phạm vi và trạng thái nguồn",
            "",
            f"- Nhà sản xuất: {device.manufacturer}",
            f"- Trạng thái xác minh trong workbook: {device.verification_status}",
            f"- Nguồn kỹ thuật: {device.source}",
            f"- Giới hạn: {device.limitations}",
            "",
            "## Functional Anatomy",
            "",
            _markdown_table(anatomy),
            "",
            "## Data Flow và Trust Boundary",
            "",
            _markdown_table(flows),
            "",
            "## STRIDE và Risk Assessment",
            "",
            _markdown_table(threat_rows),
            "",
            "## Wiegand / OSDP Secure Channel — checklist desk-based",
            "",
            _markdown_table(protocol_rows),
            "",
            "## Giới hạn diễn giải",
            "",
            "- Mapping STRIDE là ứng viên từ workbook; category-specific prompt yêu cầu analyst xác minh.",
            "- Điểm L × I chỉ xuất hiện khi người đánh giá cung cấp điểm và rationale.",
            "- Độ tin cậy bằng chứng được giữ riêng với điểm rủi ro.",
            "- Hỗ trợ OSDP hoặc OSDP Secure Channel không chứng minh kênh đã được cấu hình/đàm phán.",
            "- Biện pháp trong báo cáo là đề xuất, không phải kiểm soát đã triển khai.",
            "",
        ]
    )


def build_report_bundle(
    device: Device,
    anatomy: list[dict[str, str]],
    flows: list[dict[str, str]],
    threat_rows: list[dict[str, object]],
    protocol_rows: list[dict[str, str]],
) -> bytes:
    report = build_report_markdown(device, anatomy, flows, threat_rows, protocol_rows)
    output = BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("assessment_report.md", report)
        archive.writestr("functional_anatomy.csv", _csv_text(anatomy))
        archive.writestr("data_flows_and_trust_boundaries.csv", _csv_text(flows))
        archive.writestr("threat_risk_mitigations.csv", _csv_text(threat_rows))
        archive.writestr("protocol_review_checklist.csv", _csv_text(protocol_rows))
    return output.getvalue()
