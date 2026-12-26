from __future__ import annotations

from collections import Counter
from io import BytesIO
from pathlib import Path
import unittest
from zipfile import ZipFile

from openpyxl import Workbook

from src.data_loader import load_framework_dataset
from src.attacker_model import ATTACKER_MODEL_QUESTIONS
from src.functional_anatomy.anatomy import (
    component_options,
    build_functional_anatomy,
    build_data_flows,
    verification_bucket,
)
from src.mitigation import mitigation_suggestions
from src.protocol_review import build_protocol_review
from src.reporting.report_bundle import build_report_bundle
from src.models import (
    Device,
    WorkbookValidationError,
)
from src.risk_assessment.scoring import assess_risk
from src.risk_assessment.scoring import RISK_BANDS
from src.risk_assessment.batch import build_batch_assessment
from src.stride_engine.stride import STRIDE_PER_DFD_ELEMENT
from src.threat_identification.candidates import (
    build_threat_candidates,
    parse_stride_candidates,
)


def sample_workbook() -> bytes:
    workbook = Workbook()
    devices = workbook.active
    devices.title = "Datasheet_16_devices"
    devices.append(
        [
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
        ]
    )
    devices.append(
        [
            "DEV01",
            "Example",
            "Reader A",
            "125 kHz",
            "Wiegand; OSDP",
            "LED; Keypad",
            "https://example.invalid/spec",
            "Manufacturer spec",
            "Verified",
            "Configuration not verified",
        ]
    )
    threats = workbook.create_sheet("Threat_Evidence_by_Device")
    threats.append(
        [
            "Device_ID",
            "Model",
            "Evidence / attack surface",
            "STRIDE mapping (candidate)",
            "Evidence source",
            "What the source supports",
            "Device-specific conclusion limit",
        ]
    )
    threats.append(
        [
            "DEV01",
            "Reader A",
            "Credential and output path",
            "S; I; T; D (conditional)",
            "Research paper",
            "Technology-level risks",
            "Not proof of a model vulnerability",
        ]
    )
    output = BytesIO()
    workbook.save(output)
    return output.getvalue()


class FrameworkCoreTests(unittest.TestCase):
    def test_stride_mapping_reads_only_explicit_categories(self):
        self.assertEqual(
            parse_stride_candidates("S; I; T; D (conditional on interface)"),
            ("S", "I", "T", "D"),
        )
        self.assertEqual(parse_stride_candidates("No category established"), ())

    def test_risk_requires_both_explicit_inputs_and_uses_proposed_bands(self):
        self.assertEqual(assess_risk(None, 4), (None, "Chưa xác định"))
        for likelihood in range(1, 6):
            for impact in range(1, 6):
                score, band = assess_risk(likelihood, impact)
                self.assertEqual(score, likelihood * impact)
                self.assertEqual(
                    band,
                    next(
                        label
                        for maximum, label in RISK_BANDS
                        if likelihood * impact <= maximum
                    ),
                )
        with self.assertRaises(ValueError):
            assess_risk(0, 4)

    def test_mitigations_are_conditional_and_interface_aware(self):
        device = Device(
            "DEV01",
            "Example",
            "Reader A",
            "125 kHz",
            "Wiegand",
            "LED",
            "source",
            "datasheet",
            "Verified",
            "",
            2,
        )
        suggestions = mitigation_suggestions("S", device)
        self.assertTrue(any("chỉ khi" in item for item in suggestions))
        self.assertTrue(any("Chưa xác minh OSDP" in item for item in suggestions))

    def test_import_preserves_device_source_and_candidate_limits(self):
        dataset = load_framework_dataset(sample_workbook())
        self.assertEqual(len(dataset.devices), 1)
        device = dataset.devices[0]
        self.assertEqual(device.verification_status, "Verified")
        candidates = build_threat_candidates(device, dataset.threat_evidence)
        self.assertEqual([row["STRIDE"] for row in candidates], ["S", "I", "T", "D"])
        self.assertTrue(
            all("Not proof" in row["Giới hạn kết luận"] for row in candidates)
        )
        self.assertTrue(
            all(row["Kịch bản cần xác minh"] for row in candidates)
        )
        self.assertIn(
            "Credential",
            next(
                row["Bề mặt trích từ workbook"]
                for row in candidates
                if row["STRIDE"] == "S"
            ),
        )

    def test_anatomy_marks_generic_microcontroller_as_unverified(self):
        device = Device(
            "DEV01",
            "Example",
            "Reader A",
            "125 kHz",
            "Wiegand",
            "LED; Keypad",
            "source",
            "datasheet",
            "Verified",
            "",
            2,
        )
        anatomy = build_functional_anatomy(device)
        microcontroller = next(
            row for row in anatomy if row["Nhóm chức năng"] == "Microcontroller"
        )
        self.assertIn("chưa xác minh", microcontroller["Trạng thái"])
        internal_inputs = next(
            row for row in anatomy if row["Nhóm chức năng"] == "Internal Inputs"
        )
        self.assertEqual(internal_inputs["Thành phần/tính năng"], "Keypad")
        self.assertTrue(
            any(flow["Trust boundary"].startswith("TB2") for flow in build_data_flows(device))
        )
        no_internal_input_device = Device(
            "DEV02",
            "Example",
            "Reader B",
            "Smart Contactless",
            "Wiegand",
            "LED; Buzzer",
            "source",
            "datasheet",
            "Verified",
            "",
            3,
        )
        self.assertNotIn(
            "Internal Inputs",
            [item["id"] for item in component_options(no_internal_input_device)],
        )

    def test_verification_qualifiers_are_not_counted_as_fully_verified(self):
        self.assertEqual(
            verification_bucket("Verified"),
            "Đã xác minh (không ghi chú thêm)",
        )
        self.assertEqual(
            verification_bucket("Verified (family/model suffix may vary)"),
            "Có ghi chú/điều kiện xác minh",
        )
        self.assertEqual(
            verification_bucket("Partially verified"),
            "Xác minh một phần",
        )

    def test_missing_required_sheet_is_reported(self):
        workbook = Workbook()
        workbook.active.title = "Wrong"
        output = BytesIO()
        workbook.save(output)
        with self.assertRaises(WorkbookValidationError):
            load_framework_dataset(output.getvalue())

    def test_project_workbook_has_16_devices_and_protocol_checks(self):
        workbook_path = (
            Path(__file__).resolve().parents[1]
            / "dataset"
            / "STRIDE_16_Readers_Datasheets_Evidence_UPDATED_Like_Screenshot.xlsx"
        )
        dataset = load_framework_dataset(workbook_path.read_bytes())
        self.assertEqual(len(dataset.devices), 16)
        self.assertTrue(
            all(
                build_threat_candidates(device, dataset.threat_evidence)
                for device in dataset.devices
            )
        )
        dev01 = next(device for device in dataset.devices if device.device_id == "DEV01")
        dev01_categories = {
            row["STRIDE"]
            for row in build_threat_candidates(dev01, dataset.threat_evidence)
        }
        self.assertLess(len(dev01_categories), 6)
        protocol_matrix = [
            row
            for device in dataset.devices
            for row in build_protocol_review(device, dataset.threat_evidence)
        ]
        self.assertEqual(len(protocol_matrix), 32)
        by_id = {device.device_id: device for device in dataset.devices}
        legacy = build_protocol_review(by_id["DEV01"], dataset.threat_evidence)
        wiegand = next(row for row in legacy if row["Giao diện/kịch bản"].startswith("Wiegand"))
        self.assertIn("Table 1 liệt kê Wiegand", wiegand["Tình trạng theo workbook"])

        osdp_sc_device = build_protocol_review(by_id["DEV07"], dataset.threat_evidence)
        secure_channel = next(
            row for row in osdp_sc_device
            if row["Giao diện/kịch bản"].startswith("OSDP Secure Channel")
        )
        self.assertIn("chưa xác minh reader/ACU đã bật", secure_channel["Tình trạng theo workbook"])
        self.assertIn("Secure Channel mode is used", secure_channel["Bài báo nền tảng ghi nhận"])
        self.assertIn("physical bus access", secure_channel["Bài báo nền tảng ghi nhận"])
        self.assertNotEqual(
            secure_channel["Tình trạng theo workbook"],
            "OSDP Secure Channel đã được cấu hình và kiểm thử.",
        )
        self.assertEqual(len(ATTACKER_MODEL_QUESTIONS), 7)
        risk_rows = build_batch_assessment(dataset.devices, dataset.threat_evidence)
        scored_rows = [row for row in risk_rows if row["Risk score"] != ""]
        self.assertEqual(len(risk_rows), 64)
        self.assertEqual(len(scored_rows), 44)
        self.assertEqual(
            Counter(row["STRIDE"] for row in scored_rows),
            {"S": 10, "I": 12, "T": 12, "D": 10},
        )
        self.assertTrue(
            all(
                row["Risk score"] == ""
                for row in risk_rows
                if row["Device ID"] == "DEV13"
            )
        )
        self.assertTrue(
            all(
                row["Likelihood rationale"] and row["Impact rationale"]
                for row in scored_rows
            )
        )
        self.assertTrue(
            all(row["Evidence workbook row"] for row in scored_rows)
        )
        self.assertEqual(
            [
                (row["DFD element"], *(row[code] for code in "STRIDE"))
                for row in STRIDE_PER_DFD_ELEMENT
            ],
            [
                ("External entity", "X", "", "X", "", "", ""),
                ("Process", "X", "X", "X", "X", "X", "X"),
                ("Data store", "", "X", "?", "X", "X", ""),
                ("Data flow", "", "X", "", "X", "X", ""),
            ],
        )

    def test_report_bundle_contains_report_and_review_tables(self):
        dataset = load_framework_dataset(sample_workbook())
        device = dataset.devices[0]
        bundle = build_report_bundle(
            device,
            build_functional_anatomy(device),
            build_data_flows(device),
            build_threat_candidates(device, dataset.threat_evidence),
            build_protocol_review(device, dataset.threat_evidence),
        )
        with ZipFile(BytesIO(bundle)) as archive:
            self.assertIn("assessment_report.md", archive.namelist())
            self.assertIn("threat_risk_mitigations.csv", archive.namelist())
            report = archive.read("assessment_report.md").decode("utf-8")
            self.assertIn("Trust Boundary", report)
            self.assertIn("desk-based", report)


if __name__ == "__main__":
    unittest.main()
