"""Map documented device features to the generic Functional Anatomy."""

from __future__ import annotations

import re

from src.models import Device


def _tokens(value: str) -> list[str]:
    return [token.strip() for token in (value or "").split(";") if token.strip()]


def verification_bucket(status: str) -> str:
    normalized = (status or "").strip().lower()
    if "partial" in normalized or "partially" in normalized:
        return "Xác minh một phần"
    if normalized == "verified":
        return "Đã xác minh (không ghi chú thêm)"
    if normalized.startswith("verified"):
        return "Có ghi chú/điều kiện xác minh"
    return "Chưa xác định"


def build_functional_anatomy(device: Device) -> list[dict[str, str]]:
    """Use workbook-listed features; do not infer device internals."""
    credentials = _tokens(device.credentials)
    ui_features = _tokens(device.user_interface)
    transmissions = _tokens(device.transmission)
    internal_inputs = [
        feature
        for feature in credentials + ui_features
        if re.search(r"keypad|fingerprint|biometric|tamper", feature, re.IGNORECASE)
    ]
    internal_outputs = [
        feature
        for feature in ui_features
        if re.search(r"led|buzzer|beeper|display", feature, re.IGNORECASE)
    ]

    def listed_status(values: list[str]) -> str:
        return "Được liệt kê trong workbook" if values else "Không được ghi trong Table 1"

    return [
        {
            "Nhóm chức năng": "External Inputs",
            "Thành phần/tính năng": "; ".join(credentials) or "Không được ghi trong Table 1",
            "Trạng thái": listed_status(credentials),
            "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}; {device.source}",
            "Giới hạn": device.verification_status,
        },
        {
            "Nhóm chức năng": "Internal Inputs",
            "Thành phần/tính năng": "; ".join(internal_inputs) or "Không được ghi trong Table 1",
            "Trạng thái": listed_status(internal_inputs),
            "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}; {device.source}",
            "Giới hạn": "Không được ghi không đồng nghĩa với đã xác minh là không hỗ trợ.",
        },
        {
            "Nhóm chức năng": "Microcontroller",
            "Thành phần/tính năng": "Khối xử lý trong Functional Anatomy tổng quát",
            "Trạng thái": "Thành phần mô hình tổng quát; chưa xác minh cấu trúc nội bộ của model",
            "Nguồn": "Mô hình Functional Anatomy trong tài liệu nền tảng",
            "Giới hạn": "Không suy ra loại chip, kiến trúc hoặc cơ chế bảo vệ nội bộ.",
        },
        {
            "Nhóm chức năng": "Internal Outputs",
            "Thành phần/tính năng": "; ".join(internal_outputs) or "Không được ghi trong Table 1",
            "Trạng thái": listed_status(internal_outputs),
            "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}; {device.source}",
            "Giới hạn": device.verification_status,
        },
        {
            "Nhóm chức năng": "External Outputs",
            "Thành phần/tính năng": "; ".join(transmissions) or "Không được ghi trong Table 1",
            "Trạng thái": listed_status(transmissions),
            "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}; {device.source}",
            "Giới hạn": "Giao thức được hỗ trợ không chứng minh giao thức đang bật hoặc đã cấu hình an toàn.",
        },
    ]


def component_options(device: Device) -> list[dict[str, str]]:
    """Return analyst-selectable anatomy elements, including the generic processor."""
    anatomy = [
        row
        for row in build_functional_anatomy(device)
        if row["Nhóm chức năng"] == "Microcontroller"
        or row["Thành phần/tính năng"] != "Không được ghi trong Table 1"
    ]
    return [
        {
            "id": row["Nhóm chức năng"],
            "label": f'{row["Nhóm chức năng"]} — {row["Thành phần/tính năng"]}',
        }
        for row in anatomy
    ]


def build_data_flows(device: Device) -> list[dict[str, str]]:
    """Build generic functional flows from listed features."""
    credentials = _tokens(device.credentials)
    transmission = _tokens(device.transmission)
    ui_features = _tokens(device.user_interface)
    flows = []
    if credentials:
        flows.append(
            {
                "Luồng": "Credential → xử lý đầu đọc",
                "Dữ liệu/giao thức": "; ".join(credentials),
                "Trust boundary": "TB1 — Credential/môi trường bên ngoài → đầu đọc",
                "Trạng thái": "Luồng chức năng tổng quát; cần xác minh triển khai thực tế",
                "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}",
            }
        )
    if transmission:
        flows.append(
            {
                "Luồng": "Đầu đọc → ACU/bộ điều khiển",
                "Dữ liệu/giao thức": "; ".join(transmission),
                "Trust boundary": "TB2 — Đầu đọc → ACU/bộ điều khiển",
                "Trạng thái": "Có giao diện trong Table 1; cấu hình thực tế chưa được xác nhận",
                "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}",
            }
        )
    ui_inputs = [
        feature
        for feature in credentials + ui_features
        if re.search(r"keypad|fingerprint|biometric|tamper", feature, re.IGNORECASE)
    ]
    if ui_inputs:
        flows.append(
            {
                "Luồng": "Keypad/biometric/tamper → xử lý đầu đọc",
                "Dữ liệu/giao thức": "; ".join(dict.fromkeys(ui_inputs)),
                "Trust boundary": "TB3 — Người dùng/cảm biến ngoại vi → xử lý đầu đọc",
                "Trạng thái": "Luồng chức năng tổng quát nếu tính năng tương ứng được xác nhận",
                "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}",
            }
        )
    ui_outputs = [
        feature
        for feature in ui_features
        if re.search(r"led|buzzer|beeper|display", feature, re.IGNORECASE)
    ]
    if ui_outputs:
        flows.append(
            {
                "Luồng": "Xử lý đầu đọc → chỉ báo người dùng",
                "Dữ liệu/giao thức": "; ".join(ui_outputs),
                "Trust boundary": "TB4 — Trạng thái nội bộ → người dùng tại đầu đọc",
                "Trạng thái": "Đầu ra UI được liệt kê; nội dung/timing thực tế chưa mô hình hóa",
                "Nguồn": f"Datasheet_16_devices, dòng {device.source_row}",
            }
        )
    return flows
