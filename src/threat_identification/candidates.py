"""Create reviewable STRIDE candidates from workbook evidence."""

from __future__ import annotations

import re
from typing import Iterable

from src.models import Device, ThreatEvidence
from src.stride_engine.stride import (
    STRIDE_LABELS,
    STRIDE_RULES,
    STRIDE_SCENARIO_PROMPTS,
)


def parse_stride_candidates(mapping: str) -> tuple[str, ...]:
    """Parse only explicit leading STRIDE codes from a candidate mapping."""
    categories = []
    for segment in re.split(r"[;,]", mapping or ""):
        match = re.match(r"\s*([STRIDE])(?:\b|$)", segment, flags=re.IGNORECASE)
        if match:
            code = match.group(1).upper()
            if code not in categories:
                categories.append(code)
    return tuple(categories)


def build_threat_candidates(
    device: Device, evidence_rows: Iterable[ThreatEvidence]
) -> list[dict[str, str]]:
    """Expand workbook candidate mappings and retain their evidence limits."""
    candidates = []
    for evidence in evidence_rows:
        if evidence.device_id != device.device_id:
            continue
        for code in parse_stride_candidates(evidence.stride_mapping):
            candidates.append(
                {
                    "Threat ID": f"{device.device_id}-{code}-R{evidence.source_row}",
                    "Device ID": device.device_id,
                    "Model": device.model,
                    "STRIDE": code,
                    "Nhóm đe dọa": STRIDE_LABELS[code],
                    "Kịch bản cần xác minh": STRIDE_SCENARIO_PROMPTS[code],
                    "Thuộc tính bảo mật": STRIDE_RULES[code]["property"],
                    "Điều kiện xem xét": STRIDE_RULES[code]["consider"],
                    "Điều kiện loại trừ": STRIDE_RULES[code]["guard"],
                    "Bề mặt trích từ workbook": evidence.attack_surface,
                    "Nguồn bằng chứng": evidence.evidence_source,
                    "Nguồn hỗ trợ điều gì": evidence.source_support,
                    "Giới hạn kết luận": evidence.conclusion_limit,
                    "Phạm vi": "Ứng viên cấp công nghệ/cấu hình; cần rà soát",
                    "Trạng thái": "Chưa xác minh là lỗ hổng của model",
                }
            )
    return candidates
