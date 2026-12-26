"""Read the existing evidence workbook without altering its conclusions."""

from __future__ import annotations

from io import BytesIO
from typing import Iterable

from openpyxl import load_workbook

from src.models import (
    Device,
    FrameworkDataset,
    ThreatEvidence,
    WorkbookValidationError,
)


DEVICE_COLUMNS = (
    "Device_ID",
    "Manufacturer",
    "Model (Table 1)",
    "Credential features (Table 1)",
    "Transmission (Table 1)",
    "UI (Table 1)",
    "Datasheet / technical source",
    "Source type",
    "Verification status",
    "Notes / limitations",
)
THREAT_COLUMNS = (
    "Device_ID",
    "Model",
    "Evidence / attack surface",
    "STRIDE mapping (candidate)",
    "Evidence source",
    "What the source supports",
    "Device-specific conclusion limit",
)


def _cell_text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _read_sheet_rows(workbook, sheet_name: str, required_columns: Iterable[str]):
    if sheet_name not in workbook.sheetnames:
        raise WorkbookValidationError(
            f"Thiếu sheet bắt buộc '{sheet_name}'. Các sheet hiện có: "
            f"{', '.join(workbook.sheetnames)}"
        )

    rows = workbook[sheet_name].iter_rows(values_only=True)
    header_values = next(rows, None)
    if not header_values:
        raise WorkbookValidationError(f"Sheet '{sheet_name}' không có dòng tiêu đề.")

    headers = [_cell_text(value) for value in header_values]
    missing = [column for column in required_columns if column not in headers]
    if missing:
        raise WorkbookValidationError(
            f"Sheet '{sheet_name}' thiếu cột bắt buộc: {', '.join(missing)}"
        )

    records = []
    for row_number, values in enumerate(rows, start=2):
        record = {
            header: _cell_text(values[index] if index < len(values) else None)
            for index, header in enumerate(headers)
            if header
        }
        if any(record.values()):
            record["_source_row"] = str(row_number)
            records.append(record)
    return records


def _optional_sheet_rows(workbook, sheet_name: str, columns: tuple[str, ...]):
    if sheet_name not in workbook.sheetnames:
        return []
    return _read_sheet_rows(workbook, sheet_name, columns)


def load_framework_dataset(workbook_bytes: bytes) -> FrameworkDataset:
    """Load required data and preserve optional method notes and caveats."""
    if not workbook_bytes:
        raise WorkbookValidationError("Workbook rỗng.")

    try:
        workbook = load_workbook(
            BytesIO(workbook_bytes), data_only=True, read_only=True
        )
    except (OSError, ValueError, KeyError) as exc:
        raise WorkbookValidationError(f"Không đọc được workbook: {exc}") from exc

    try:
        device_rows = _read_sheet_rows(
            workbook, "Datasheet_16_devices", DEVICE_COLUMNS
        )
        threat_rows = _read_sheet_rows(
            workbook, "Threat_Evidence_by_Device", THREAT_COLUMNS
        )
        devices = tuple(
            Device(
                device_id=row["Device_ID"],
                manufacturer=row["Manufacturer"],
                model=row["Model (Table 1)"],
                credentials=row["Credential features (Table 1)"],
                transmission=row["Transmission (Table 1)"],
                user_interface=row["UI (Table 1)"],
                source=row["Datasheet / technical source"],
                source_type=row["Source type"],
                verification_status=row["Verification status"],
                limitations=row["Notes / limitations"],
                source_row=int(row["_source_row"]),
            )
            for row in device_rows
            if row["Device_ID"]
        )
        if not devices:
            raise WorkbookValidationError("Không tìm thấy thiết bị có Device_ID.")

        threats = tuple(
            ThreatEvidence(
                device_id=row["Device_ID"],
                model=row["Model"],
                attack_surface=row["Evidence / attack surface"],
                stride_mapping=row["STRIDE mapping (candidate)"],
                evidence_source=row["Evidence source"],
                source_support=row["What the source supports"],
                conclusion_limit=row["Device-specific conclusion limit"],
                source_row=int(row["_source_row"]),
            )
            for row in threat_rows
            if row["Device_ID"]
        )
        method_notes = _optional_sheet_rows(
            workbook, "Method_Notes", ("Topic", "Guidance for this project")
        )
        model_name_checks = _optional_sheet_rows(
            workbook,
            "Model_Name_Check",
            ("Field", "Current finding", "Action / reporting rule"),
        )
        return FrameworkDataset(
            devices=devices,
            threat_evidence=threats,
            method_notes=tuple(method_notes),
            model_name_checks=tuple(model_name_checks),
        )
    finally:
        workbook.close()
