from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from src.data_loader import load_framework_dataset
from src.risk_assessment.batch import build_batch_assessment


ROOT = Path(__file__).resolve().parent
WORKBOOK = (
    ROOT
    / "dataset"
    / "STRIDE_16_Readers_Datasheets_Evidence_UPDATED_Like_Screenshot.xlsx"
)
OUTPUT_DIRECTORY = ROOT / "outputs"


def _csv_content(rows: list[dict[str, object]]) -> str:
    if not rows:
        return ""
    from io import StringIO

    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def _markdown_report(rows: list[dict[str, object]], device_count: int) -> str:
    scored = [row for row in rows if row["Risk score"] != ""]
    unscored = [row for row in rows if row["Risk score"] == ""]
    stride_counts = Counter(str(row["STRIDE"]) for row in rows)
    band_counts = Counter(str(row["Risk band"]) for row in scored)
    scored_by_stride = Counter(str(row["STRIDE"]) for row in scored)
    devices_with_scores = sorted(
        {str(row["Device ID"]) for row in scored}
    )
    unscored_reasons = Counter(str(row["Not-scored reason"]) for row in unscored)

    lines = [
        "# Risk Assessment — 16 access-control readers",
        "",
        "> Desk-based, conditional baseline only. This is not a penetration-test "
        "report, a finding that a product is vulnerable, or a score for an installed "
        "reader/controller configuration.",
        "",
        "## Scope and reproducibility",
        "",
        f"- Input: `{WORKBOOK.relative_to(ROOT).as_posix()}`",
        f"- Devices processed: {device_count}",
        f"- Workbook STRIDE candidates assessed: {len(rows)}",
        f"- Scored conditionally: {len(scored)}",
        f"- Not scored because evidence/configuration is insufficient: {len(unscored)}",
        f"- Devices with at least one conditional score: {len(devices_with_scores)}",
        "- Each result is linked to its device, workbook evidence row, STRIDE candidate, "
        "source support, and model-specific limitation.",
        "",
        "## Baseline scoring assumptions",
        "",
        "- L=2 is used only for evidence-supported technology scenarios with "
        "unverified configuration or physical-access prerequisites; it is not an "
        "observed frequency.",
        "- I=3 assumes one reader controls one access point. I=2 for the RF "
        "availability scenario assumes temporary interruption of one reader only.",
        "- No unverified mitigation or site control is credited. Actual site "
        "criticality, door behavior, wiring accessibility, and active mode are unknown.",
        "- Risk bands are the project's proposed rubric: 1–4 low; 5–9 medium; "
        "10–16 high; 17–25 very high. The rubric is not empirically calibrated.",
        "- Evidence confidence is separate from L×I. A low-confidence score remains "
        "conditional and must not be interpreted as a model vulnerability finding.",
        "",
        "## Batch result",
        "",
        f"- STRIDE candidate counts: {dict(sorted(stride_counts.items()))}",
        f"- Scored candidate counts by STRIDE: {dict(sorted(scored_by_stride.items()))}",
        f"- Risk-band counts among scored rows: {dict(sorted(band_counts.items()))}",
        "- No Elevation of Privilege candidate was in the workbook mapping. "
        "Repudiation remains unscored because model-specific logging evidence is absent.",
        "- No high/very-high score does not mean the devices are secure; the "
        "scored scenarios are narrow, conditional baselines and many scenarios remain unscored.",
        "",
        "## Scored scenarios",
        "",
        "| Device | STRIDE | Scenario | L | I | Score | Band | Confidence |",
        "|---|---|---|---:|---:|---:|---|---|",
    ]
    for row in scored:
        lines.append(
            f"| {row['Device ID']} {row['Model']} | {row['STRIDE']} | "
            f"{row['Scenario']} | {row['Likelihood (L)']} | "
            f"{row['Impact (I)']} | {row['Risk score']} | "
            f"{row['Risk band']} | {row['Evidence confidence']} |"
        )
    lines.extend(
        [
            "",
            "## Why remaining candidates were not scored",
            "",
            "| Reason | Candidate count |",
            "|---|---:|",
        ]
    )
    for reason, count in sorted(unscored_reasons.items()):
        lines.append(f"| {reason} | {count} |")
    lines.extend(
        [
            "",
            "## Interpretation and limitations",
            "",
            "- The 125 kHz scenarios apply only where the workbook lists 125 kHz and "
            "the evidence row supports the corresponding technology-level question. "
            "Exact credential type/authentication is not verified.",
            "- Wiegand/Clock & Data disclosure and integrity scenarios apply only "
            "where the workbook lists that interface. Active mode and cable access "
            "are still unverified.",
            "- The reader paper reasons from protocol properties and does not report "
            "a test of these deployed models. OSDP Secure Channel is not assumed active.",
            "- DEV13 has an unresolved ARC16/BT versus ARC1S/BT naming inconsistency; "
            "its candidates are not given numeric scores.",
            "- Smart-card, mobile, biometric, repudiation, and privilege-escalation "
            "candidates remain unscored where exact implementation, logging, or "
            "privilege-boundary evidence is missing.",
            "- No device was physically tested. Validate exact SKU/firmware, active "
            "reader/ACU configuration, site impact, controls, and authorized test "
            "evidence before treating these as final organizational risks.",
            "",
            "## Outputs",
            "",
            "- `assessment_16_devices.csv`: one row for every workbook STRIDE candidate, "
            "including scores or explicit not-scored reasons, rationales, confidence, "
            "evidence, limitations, and conditional mitigation.",
            "- This report summarizes the same CSV; regenerate both with "
            "`python generate_16_device_assessment.py`.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    dataset = load_framework_dataset(WORKBOOK.read_bytes())
    if len(dataset.devices) != 16:
        raise ValueError(f"Expected 16 devices; found {len(dataset.devices)}.")
    rows = build_batch_assessment(dataset.devices, dataset.threat_evidence)
    OUTPUT_DIRECTORY.mkdir(exist_ok=True)
    csv_path = OUTPUT_DIRECTORY / "assessment_16_devices.csv"
    report_path = OUTPUT_DIRECTORY / "assessment_16_devices.md"
    csv_path.write_text(_csv_content(rows), encoding="utf-8-sig")
    report_path.write_text(
        _markdown_report(rows, len(dataset.devices)),
        encoding="utf-8",
    )
    scored_count = sum(row["Risk score"] != "" for row in rows)
    print(f"Processed {len(dataset.devices)} devices; {len(rows)} candidates.")
    print(f"Scored {scored_count}; left {len(rows) - scored_count} unscored.")
    print(f"Saved {csv_path}")
    print(f"Saved {report_path}")


if __name__ == "__main__":
    main()
