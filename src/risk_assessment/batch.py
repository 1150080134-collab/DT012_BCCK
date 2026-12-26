"""Evidence-gated, conditional baseline ratings for the 16-reader workbook."""

from __future__ import annotations

import re
from typing import Iterable

from src.models import Device, ThreatEvidence
from src.risk_assessment.scoring import assess_risk
from src.threat_identification.candidates import build_threat_candidates


BASELINE_ASSUMPTIONS = (
    "Desk-based baseline: assume one reader controls one access point; no site "
    "topology, active configuration, installed controls, or fail-safe behavior "
    "has been verified. Scores are conditional technology-level prioritization, "
    "not measured likelihood or a model vulnerability finding."
)

_CRED_CLONE_CONDITION = (
    "Only if this reader accepts a legacy 125 kHz credential without effective "
    "cryptographic authentication; exact credential family and site controls "
    "remain unverified."
)
_WIEGAND_CONDITION = (
    "Only if Wiegand or Clock & Data is the active reader-to-ACU path and an "
    "attacker can reach that wiring; workbook support does not establish the "
    "installed mode or cable access."
)
_RF_DISRUPTION_CONDITION = (
    "Only for a 125 kHz reading mode and a nearby interference condition; "
    "the paper discusses technology-level disruption, not a test of this model."
)


def _rating_for(
    code: str,
    device: Device,
    evidence: ThreatEvidence,
) -> dict[str, object]:
    identity_text = (
        f"{device.verification_status} {device.limitations}".casefold()
    )
    identity_unresolved = "naming inconsistency" in identity_text
    has_125khz = bool(re.search(r"125\s*kHz", device.credentials, re.IGNORECASE))
    has_panel_legacy = bool(
        re.search(r"wiegand|clock\s*&\s*data", device.transmission, re.IGNORECASE)
    )
    scenario = ""
    condition = ""
    likelihood = None
    impact = None
    likelihood_rationale = ""
    impact_rationale = ""
    mitigation = ""
    exclusion_reason = ""

    if identity_unresolved:
        exclusion_reason = (
            "Model identity is explicitly unresolved in the workbook; do not "
            "attach technology-level scores to a possibly mismatched product."
        )
    elif code == "S" and has_125khz:
        scenario = (
            "Credential spoofing using a potentially cloneable legacy 125 kHz "
            "credential"
        )
        condition = _CRED_CLONE_CONDITION
        likelihood, impact = 2, 3
        likelihood_rationale = (
            "L=2 (Không chắc): the supplied review documents technology-level "
            "125 kHz cloning concerns, but exact card family, cryptographic "
            "mode, attacker access, and deployed controls are unknown."
        )
        impact_rationale = (
            "I=3 (Vừa): baseline assumes misuse of one credential can affect "
            "one reader-controlled access point; facility criticality and "
            "additional authorization controls are unknown."
        )
        mitigation = (
            "Verify the accepted credential family and authentication mode; "
            "prefer cryptographically authenticated credentials and validate "
            "any additional factors in the installed system."
        )
    elif code in {"I", "T"} and has_panel_legacy and not identity_unresolved:
        if code == "I":
            scenario = (
                "Disclosure of credential identifiers on a Wiegand/Clock & Data path"
            )
            likelihood_rationale = (
                "L=2 (Không chắc): the paper describes unprotected panel traffic "
                "in its Wiegand scenario, but active mode, wiring accessibility, "
                "and deployed protections are not verified."
            )
            impact_rationale = (
                "I=3 (Vừa): baseline assumes limited credential-data exposure "
                "associated with one access point; the data's scope and "
                "downstream reuse are not established."
            )
        else:
            scenario = (
                "Integrity compromise of a Wiegand/Clock & Data access decision"
            )
            likelihood_rationale = (
                "L=2 (Không chắc): the paper reasons about replay/injection from "
                "legacy protocol properties, but active mode and physical access "
                "to the reader-to-ACU path are unverified."
            )
            impact_rationale = (
                "I=3 (Vừa): baseline assumes a manipulated access decision could "
                "affect one reader-controlled door; no site-specific consequence "
                "or compensating control is known."
            )
        likelihood, impact = 2, 3
        condition = _WIEGAND_CONDITION
        mitigation = (
            "If both endpoints support it, evaluate migration to OSDP Secure "
            "Channel and verify it is negotiated; protect and monitor the "
            "reader-to-ACU wiring. Do not assume either control is enabled."
        )
    elif code == "D" and has_125khz:
        scenario = "Temporary loss of 125 kHz credential reads"
        condition = _RF_DISRUPTION_CONDITION
        likelihood, impact = 2, 2
        likelihood_rationale = (
            "L=2 (Không chắc): the source identifies technology-level field "
            "disruption, while proximity, installation, and environmental "
            "conditions for this device are unknown."
        )
        impact_rationale = (
            "I=2 (Thấp): baseline limits the outcome to temporary loss of one "
            "reader's credential-reading function; actual lock behavior and "
            "operational impact are unverified."
        )
        mitigation = (
            "Verify reader tamper/interference monitoring, alerting, recovery, "
            "and the approved fail-safe/fail-secure policy with the system owner."
        )
    else:
        exclusion_reason = {
            "S": (
                "The candidate concerns a credential family or attack path for "
                "which this workbook does not establish a sufficiently specific "
                "model-level basis (for example, mobile, biometric, or smart-card "
                "implementation details)."
            ),
            "T": (
                "No sufficiently evidenced active legacy panel path is recorded "
                "for this model; OSDP or an unlisted interface is not presumed "
                "to be insecure."
            ),
            "I": (
                "No sufficiently evidenced active legacy panel path or "
                "model-specific disclosure path is recorded."
            ),
            "D": (
                "No device-specific disruption condition with sufficient "
                "evidence is established by the current workbook entry."
            ),
            "R": (
                "The workbook does not establish the relevant audit events, "
                "logging path, or accountability requirement for this model."
            ),
            "E": (
                "No privilege boundary or evidenced path to a privileged "
                "reader function is established."
            ),
        }.get(code, "Insufficient evidence for a defensible rating.")

    score, band = assess_risk(likelihood, impact)
    confidence = (
        "Thấp"
        if "partially verified" in identity_text or identity_unresolved
        else "Vừa"
    )
    return {
        "Device ID": device.device_id,
        "Model": device.model,
        "Threat ID": f'{device.device_id}-{code}-R{evidence.source_row}',
        "STRIDE": code,
        "Scenario": scenario or "Chưa đủ căn cứ để chấm kịch bản này",
        "Attack surface": evidence.attack_surface,
        "Condition / scope": condition,
        "Assessment status": (
            "Provisional — conditional desk-based"
            if score is not None
            else "Not scored — evidence/configuration gap"
        ),
        "Likelihood (L)": likelihood if likelihood is not None else "",
        "Likelihood rationale": likelihood_rationale,
        "Impact (I)": impact if impact is not None else "",
        "Impact rationale": impact_rationale,
        "Risk score": score if score is not None else "",
        "Risk band": band,
        "Evidence confidence": confidence,
        "Evidence workbook row": (
            f"Threat_Evidence_by_Device!{evidence.source_row}"
        ),
        "Evidence source": evidence.evidence_source,
        "Evidence supports": evidence.source_support,
        "Device-specific limit": evidence.conclusion_limit,
        "Not-scored reason": exclusion_reason,
        "Mitigation proposal": mitigation,
        "Baseline assumptions": BASELINE_ASSUMPTIONS,
    }


def build_batch_assessment(
    devices: Iterable[Device],
    evidence_rows: Iterable[ThreatEvidence],
) -> list[dict[str, object]]:
    """Return one traceable scored-or-unscored row per workbook STRIDE candidate."""
    evidence_rows = tuple(evidence_rows)
    rows = []
    for device in devices:
        device_evidence = [
            row for row in evidence_rows if row.device_id == device.device_id
        ]
        candidates = build_threat_candidates(device, device_evidence)
        evidence_by_row = {row.source_row: row for row in device_evidence}
        for candidate in candidates:
            evidence = evidence_by_row[int(candidate["Threat ID"].rsplit("R", 1)[1])]
            rows.append(_rating_for(candidate["STRIDE"], device, evidence))
    return rows
