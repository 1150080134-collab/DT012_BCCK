"""Shared data models for the framework."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Device:
    device_id: str
    manufacturer: str
    model: str
    credentials: str
    transmission: str
    user_interface: str
    source: str
    source_type: str
    verification_status: str
    limitations: str
    source_row: int


@dataclass(frozen=True)
class ThreatEvidence:
    device_id: str
    model: str
    attack_surface: str
    stride_mapping: str
    evidence_source: str
    source_support: str
    conclusion_limit: str
    source_row: int


@dataclass(frozen=True)
class FrameworkDataset:
    devices: tuple[Device, ...]
    threat_evidence: tuple[ThreatEvidence, ...]
    method_notes: tuple[dict[str, str], ...]
    model_name_checks: tuple[dict[str, str], ...]


class WorkbookValidationError(ValueError):
    """Raised when an input workbook does not match the expected schema."""
