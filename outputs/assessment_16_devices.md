# Risk Assessment — 16 access-control readers

> Desk-based, conditional baseline only. This is not a penetration-test report, a finding that a product is vulnerable, or a score for an installed reader/controller configuration.

## Scope and reproducibility

- Input: `dataset/STRIDE_16_Readers_Datasheets_Evidence_UPDATED_Like_Screenshot.xlsx`
- Devices processed: 16
- Workbook STRIDE candidates assessed: 64
- Scored conditionally: 44
- Not scored because evidence/configuration is insufficient: 20
- Devices with at least one conditional score: 14
- Each result is linked to its device, workbook evidence row, STRIDE candidate, source support, and model-specific limitation.

## Baseline scoring assumptions

- L=2 is used only for evidence-supported technology scenarios with unverified configuration or physical-access prerequisites; it is not an observed frequency.
- I=3 assumes one reader controls one access point. I=2 for the RF availability scenario assumes temporary interruption of one reader only.
- No unverified mitigation or site control is credited. Actual site criticality, door behavior, wiring accessibility, and active mode are unknown.
- Risk bands are the project's proposed rubric: 1–4 low; 5–9 medium; 10–16 high; 17–25 very high. The rubric is not empirically calibrated.
- Evidence confidence is separate from L×I. A low-confidence score remains conditional and must not be interpreted as a model vulnerability finding.

## Batch result

- STRIDE candidate counts: {'D': 15, 'I': 16, 'R': 1, 'S': 16, 'T': 16}
- Scored candidate counts by STRIDE: {'D': 10, 'I': 12, 'S': 10, 'T': 12}
- Risk-band counts among scored rows: {'Thấp': 10, 'Trung bình': 34}
- No Elevation of Privilege candidate was in the workbook mapping. Repudiation remains unscored because model-specific logging evidence is absent.
- No high/very-high score does not mean the devices are secure; the scored scenarios are narrow, conditional baselines and many scenarios remain unscored.

## Scored scenarios

| Device | STRIDE | Scenario | L | I | Score | Band | Confidence |
|---|---|---|---:|---:|---:|---|---|
| DEV01 Mini Prox | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV01 Mini Prox | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV01 Mini Prox | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV01 Mini Prox | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV02 iCLASS SE R10 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV02 iCLASS SE R10 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV03 iCLASS SE RMK40 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV03 iCLASS SE RMK40 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV05 Signo 20K | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV05 Signo 20K | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV06 Signo Biometric 25B | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV06 Signo Biometric 25B | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV07 3MIL-R11330 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV07 3MIL-R11330 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV07 3MIL-R11330 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV07 3MIL-R11330 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV08 3MIL-R11325 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV08 3MIL-R11325 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV08 3MIL-R11325 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV08 3MIL-R11325 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV09 MTB11 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV09 MTB11 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV09 MTB11 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV09 MTB11 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV10 MTKB15 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV10 MTKB15 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV10 MTKB15 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV10 MTKB15 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV11 P500 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV11 P500 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV11 P500 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV11 P500 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV12 CSR-6.4L | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Thấp |
| DEV12 CSR-6.4L | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Thấp |
| DEV14 ARCS-B/BT Easyline | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV14 ARCS-B/BT Easyline | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV15 ET-10 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV15 ET-10 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV15 ET-10 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV15 ET-10 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |
| DEV16 ET-25 | S | Credential spoofing using a potentially cloneable legacy 125 kHz credential | 2 | 3 | 6 | Trung bình | Vừa |
| DEV16 ET-25 | I | Disclosure of credential identifiers on a Wiegand/Clock & Data path | 2 | 3 | 6 | Trung bình | Vừa |
| DEV16 ET-25 | T | Integrity compromise of a Wiegand/Clock & Data access decision | 2 | 3 | 6 | Trung bình | Vừa |
| DEV16 ET-25 | D | Temporary loss of 125 kHz credential reads | 2 | 2 | 4 | Thấp | Vừa |

## Why remaining candidates were not scored

| Reason | Candidate count |
|---|---:|
| Model identity is explicitly unresolved in the workbook; do not attach technology-level scores to a possibly mismatched product. | 4 |
| No device-specific disruption condition with sufficient evidence is established by the current workbook entry. | 4 |
| No sufficiently evidenced active legacy panel path is recorded for this model; OSDP or an unlisted interface is not presumed to be insecure. | 3 |
| No sufficiently evidenced active legacy panel path or model-specific disclosure path is recorded. | 3 |
| The candidate concerns a credential family or attack path for which this workbook does not establish a sufficiently specific model-level basis (for example, mobile, biometric, or smart-card implementation details). | 5 |
| The workbook does not establish the relevant audit events, logging path, or accountability requirement for this model. | 1 |

## Interpretation and limitations

- The 125 kHz scenarios apply only where the workbook lists 125 kHz and the evidence row supports the corresponding technology-level question. Exact credential type/authentication is not verified.
- Wiegand/Clock & Data disclosure and integrity scenarios apply only where the workbook lists that interface. Active mode and cable access are still unverified.
- The reader paper reasons from protocol properties and does not report a test of these deployed models. OSDP Secure Channel is not assumed active.
- DEV13 has an unresolved ARC16/BT versus ARC1S/BT naming inconsistency; its candidates are not given numeric scores.
- Smart-card, mobile, biometric, repudiation, and privilege-escalation candidates remain unscored where exact implementation, logging, or privilege-boundary evidence is missing.
- No device was physically tested. Validate exact SKU/firmware, active reader/ACU configuration, site impact, controls, and authorized test evidence before treating these as final organizational risks.

## Outputs

- `assessment_16_devices.csv`: one row for every workbook STRIDE candidate, including scores or explicit not-scored reasons, rationales, confidence, evidence, limitations, and conditional mitigation.
- This report summarizes the same CSV; regenerate both with `python generate_16_device_assessment.py`.
