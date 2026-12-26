from __future__ import annotations

from pathlib import Path
from zipfile import BadZipFile

import streamlit as st
from openpyxl.utils.exceptions import InvalidFileException

from src.data_loader import load_framework_dataset
from src.attacker_model import ATTACKER_MODEL_QUESTIONS
from src.functional_anatomy.anatomy import (
    build_data_flows,
    build_functional_anatomy,
    component_options,
    verification_bucket,
)
from src.mitigation import mitigation_suggestions
from src.models import WorkbookValidationError
from src.reporting.csv_export import csv_bytes
from src.reporting.report_bundle import build_report_bundle
from src.risk_assessment.scoring import (
    EVIDENCE_CONFIDENCE,
    IMPACT_SCALE,
    LIKELIHOOD_SCALE,
    assess_risk,
)
from src.protocol_review import build_protocol_review
from src.stride_engine.stride import STRIDE_LABELS, STRIDE_PER_DFD_ELEMENT
from src.threat_identification.candidates import build_threat_candidates


WORKBOOK_PATH = (
    Path(__file__).resolve().parent
    / "dataset"
    / "STRIDE_16_Readers_Datasheets_Evidence_UPDATED_Like_Screenshot.xlsx"
)


@st.cache_data(show_spinner=False)
def cached_dataset(workbook_bytes: bytes):
    return load_framework_dataset(workbook_bytes)


def main() -> None:
    st.set_page_config(
        page_title="Access Reader Threat Assessment",
        page_icon="🔐",
        layout="wide",
    )
    st.title("Framework đánh giá mối đe dọa đầu đọc kiểm soát truy cập")
    st.caption(
        "Functional Anatomy → attack surface/data flow → STRIDE → risk → mitigation"
    )

    st.sidebar.header("Nguồn dữ liệu")
    uploaded = st.sidebar.file_uploader(
        "Workbook 16 thiết bị (.xlsx)",
        type=["xlsx"],
        help="Mặc định dùng workbook hiện có trong thư mục dự án.",
    )

    if uploaded is not None:
        workbook_bytes = uploaded.getvalue()
        workbook_name = uploaded.name
    elif WORKBOOK_PATH.is_file():
        workbook_bytes = WORKBOOK_PATH.read_bytes()
        workbook_name = WORKBOOK_PATH.name
    else:
        st.error(
            "Không tìm thấy workbook mặc định. Hãy tải lên workbook có hai sheet "
            "Datasheet_16_devices và Threat_Evidence_by_Device."
        )
        st.stop()

    try:
        dataset = cached_dataset(workbook_bytes)
    except (
        WorkbookValidationError,
        InvalidFileException,
        BadZipFile,
        OSError,
    ) as exc:
        st.error(f"Không thể nạp dữ liệu: {exc}")
        st.stop()

    st.sidebar.caption(f"Nguồn đang dùng: {workbook_name}")
    selected_device_id = st.sidebar.selectbox(
        "Thiết bị đang đánh giá",
        options=[device.device_id for device in dataset.devices],
        format_func=lambda device_id: next(
            f"{device_id} — {device.model}"
            for device in dataset.devices
            if device.device_id == device_id
        ),
    )
    device = next(
        item for item in dataset.devices if item.device_id == selected_device_id
    )

    all_candidates = [
        candidate
        for item in dataset.devices
        for candidate in build_threat_candidates(item, dataset.threat_evidence)
    ]
    all_protocol_reviews = [
        {
            "Device ID": item.device_id,
            "Model": item.model,
            **review,
        }
        for item in dataset.devices
        for review in build_protocol_review(item, dataset.threat_evidence)
    ]
    tabs = st.tabs(
        [
            "Tổng quan",
            "Functional Anatomy & Data Flow",
            "STRIDE & Risk",
            "Attacker Model",
            "Wiegand / OSDP-SC",
            "Phương pháp",
        ]
    )

    with tabs[0]:
        _render_dashboard(dataset.devices, all_candidates)

    with tabs[1]:
        _render_anatomy(device)

    with tabs[2]:
        _render_threat_assessment(
            device,
            dataset.threat_evidence,
            build_protocol_review(device, dataset.threat_evidence),
        )

    with tabs[3]:
        _render_attacker_model()

    with tabs[4]:
        _render_protocol_review(device, all_protocol_reviews)

    with tabs[5]:
        _render_method_notes(dataset.method_notes, dataset.model_name_checks)

    st.divider()
    st.warning(
        "Các STRIDE trong workbook là ứng viên phân tích. Điểm rủi ro do người đánh giá "
        "nhập theo rubric đề xuất; framework không tự khẳng định lỗ hổng của model."
    )


def _render_dashboard(devices, all_candidates: list[dict[str, str]]) -> None:
    st.subheader("Tổng quan bộ dữ liệu")
    exact_verified = sum(
        verification_bucket(device.verification_status)
        == "Đã xác minh (không ghi chú thêm)"
        for device in devices
    )
    qualified = sum(
        verification_bucket(device.verification_status)
        == "Có ghi chú/điều kiện xác minh"
        for device in devices
    )
    partial = sum(
        verification_bucket(device.verification_status) == "Xác minh một phần"
        for device in devices
    )
    first, second, third, fourth = st.columns(4)
    first.metric("Thiết bị trong workbook", len(devices))
    second.metric("Trạng thái “Verified”", exact_verified)
    third.metric("Verified có điều kiện", qualified)
    fourth.metric("STRIDE ứng viên", len(all_candidates))
    st.caption(
        f"{partial} thiết bị được ghi xác minh một phần; trạng thái workbook không "
        "phải là kết luận rủi ro."
    )

    counts = {code: 0 for code in STRIDE_LABELS}
    for candidate in all_candidates:
        counts[candidate["STRIDE"]] += 1
    st.markdown("**Số mapping STRIDE ứng viên trong workbook**")
    st.bar_chart(
        {
            "STRIDE": list(counts.keys()),
            "Số ứng viên": list(counts.values()),
        },
        x="STRIDE",
        y="Số ứng viên",
    )

    st.markdown("**Độ bao phủ ứng viên theo thiết bị (không phải xếp hạng rủi ro)**")
    categories_by_device = {}
    for candidate in all_candidates:
        categories_by_device.setdefault(candidate["Device ID"], set()).add(
            candidate["STRIDE"]
        )
    st.dataframe(
        [
            {
                "Device ID": device.device_id,
                "Model": device.model,
                "STRIDE ứng viên từ workbook": ", ".join(
                    code
                    for code in STRIDE_LABELS
                    if code in categories_by_device.get(device.device_id, set())
                )
                or "Chưa có mapping",
                "Số nhóm có mapping": len(
                    categories_by_device.get(device.device_id, set())
                ),
                "Trạng thái xác minh": device.verification_status,
            }
            for device in devices
        ],
        width="stretch",
        hide_index=True,
    )

    st.markdown("**Danh mục thiết bị**")
    st.dataframe(
        [
            {
                "Device ID": device.device_id,
                "Nhà sản xuất": device.manufacturer,
                "Model": device.model,
                "Credential": device.credentials,
                "Transmission": device.transmission,
                "UI": device.user_interface,
                "Trạng thái nguồn": device.verification_status,
            }
            for device in devices
        ],
        width="stretch",
        hide_index=True,
    )

    st.download_button(
        "Tải danh sách STRIDE ứng viên (CSV)",
        data=csv_bytes(all_candidates),
        file_name="stride_candidate_register.csv",
        mime="text/csv",
        disabled=not all_candidates,
    )


def _render_anatomy(device) -> None:
    st.subheader(f"{device.device_id} — {device.model}")
    st.markdown("#### Functional Anatomy")
    st.dataframe(
        build_functional_anatomy(device),
        width="stretch",
        hide_index=True,
    )
    st.markdown("#### Sơ đồ thành phần và ranh giới tin cậy")
    st.code(
        """flowchart LR
    USER[Credential vật lý/mobile] --> TB1{{TB1}}
    subgraph EI[External Inputs — optional]
      EI1[125 kHz]
      EI2[Smart Contactless]
      EI3[Mobile Credential / Other]
    end
    TB1 --> EI --> MCU[Computer / Microcontroller\\nkhối chức năng; internals chưa xác minh]
    subgraph II[Internal Inputs — optional]
      II1[Keypad]
      II2[Biometric]
      II3[Tamper / Other]
    end
    II --> TB3{{TB3}} --> MCU
    MCU --> IO[Internal Outputs\\nText Display / LEDs / Buzzer / Other]
    MCU --> TB2{{TB2}}
    subgraph EO[External Outputs — optional]
      EO1[Wiegand]
      EO2[Clock / Data]
      EO3[OSDP / SSCP / Other]
    end
    TB2 --> EO --> ACU[Access Control Unit]
    classDef optional stroke-dasharray:5 5;
    classDef boundary fill:#fff3cd,stroke:#b08900,stroke-dasharray:2 3;
    class EI1,EI2,EI3,II1,II2,II3,EO1,EO2,EO3 optional;
    class TB1,TB2,TB3 boundary;
    """,
        language="mermaid",
    )
    st.caption(
        "Diễn giải lại Hình 24 của Jones et al. (2026, pp. 17–18); các nét đứt đánh dấu "
        "công nghệ tùy chọn. Trust boundary là phần mở rộng phân tích của framework, "
        "không phải ranh giới được vẽ trong hình gốc."
    )
    st.info(
        "Microcontroller là phần tử của mô hình chức năng tổng quát; bảng này không "
        "xác minh linh kiện hoặc kiến trúc nội bộ của model."
    )

    st.markdown("#### Luồng dữ liệu chức năng")
    flows = build_data_flows(device)
    if flows:
        st.dataframe(flows, width="stretch", hide_index=True)
    else:
        st.info(
            "Workbook không ghi đủ giao diện để dựng luồng cho model này. "
            "Không suy diễn luồng từ model cùng họ."
        )

    st.markdown("#### Nguồn và giới hạn của model")
    st.write(f"**Trạng thái:** {device.verification_status or 'Chưa ghi'}")
    st.write(f"**Loại nguồn:** {device.source_type or 'Chưa ghi'}")
    st.write(f"**Nguồn kỹ thuật:** {device.source or 'Chưa ghi'}")
    st.write(f"**Ghi chú/giới hạn:** {device.limitations or 'Chưa ghi'}")


def _render_threat_assessment(device, evidence_rows, protocol_rows) -> None:
    st.subheader(f"STRIDE candidates — {device.device_id} / {device.model}")
    candidates = build_threat_candidates(device, evidence_rows)
    if not candidates:
        st.info(
            "Chưa có mapping STRIDE trong workbook cho thiết bị này. "
            "Không tạo threat tự động khi thiếu evidence."
        )
        return

    st.caption(
        "Chấm L/I chỉ khi có căn cứ và ghi lý do. Nếu thiếu dữ liệu, để “Chưa chấm”; "
        "độ tin cậy bằng chứng được ghi riêng, không cộng vào điểm."
    )
    with st.expander("Rubric Likelihood, Impact và độ tin cậy"):
        st.markdown("**Likelihood (1–5)**")
        st.dataframe(
            [{"Điểm": score, "Tiêu chí": description} for score, description in LIKELIHOOD_SCALE.items()],
            width="stretch",
            hide_index=True,
        )
        st.markdown("**Impact (1–5)**")
        st.dataframe(
            [{"Điểm": score, "Tiêu chí": description} for score, description in IMPACT_SCALE.items()],
            width="stretch",
            hide_index=True,
        )
        st.markdown("**Độ tin cậy evidence**")
        st.dataframe(
            [{"Mức": level, "Tiêu chí": description} for level, description in EVIDENCE_CONFIDENCE.items()],
            width="stretch",
            hide_index=True,
        )
        st.caption(
            "Rubric đề xuất để ưu tiên phân tích, chưa được kiểm định thực nghiệm. "
            "Nếu chưa có căn cứ cho L hoặc I, không tính điểm."
        )

    components = component_options(device)
    component_labels = {item["id"]: item["label"] for item in components}
    flows = build_data_flows(device)
    flow_labels = ["Chưa gắn luồng"] + [
        f'{flow["Luồng"]} — {flow["Trust boundary"]}' for flow in flows
    ]
    flow_by_label = {
        f'{flow["Luồng"]} — {flow["Trust boundary"]}': flow for flow in flows
    }
    exported_rows = []
    for index, candidate in enumerate(candidates):
        with st.expander(
            f"{candidate['STRIDE']} — {candidate['Nhóm đe dọa']} "
            f"({candidate['Threat ID']})",
            expanded=index == 0,
        ):
            st.write(f"**Kịch bản cần xác minh:** {candidate['Kịch bản cần xác minh']}")
            st.write(f"**Bề mặt trích từ workbook:** {candidate['Bề mặt trích từ workbook']}")
            st.write(f"**Nguồn:** {candidate['Nguồn bằng chứng']}")
            st.write(f"**Nguồn hỗ trợ:** {candidate['Nguồn hỗ trợ điều gì']}")
            st.write(f"**Giới hạn:** {candidate['Giới hạn kết luận']}")
            st.write(f"**Thuộc tính STRIDE:** {candidate['Thuộc tính bảo mật']}")
            st.write(f"**Điều kiện xem xét:** {candidate['Điều kiện xem xét']}")
            st.write(f"**Không gán nếu:** {candidate['Điều kiện loại trừ']}")
            st.warning(candidate["Trạng thái"])

            selected_component = st.selectbox(
                "Thành phần Functional Anatomy đang đánh giá",
                options=list(component_labels),
                format_func=lambda value: component_labels[value],
                key=f"component-{candidate['Threat ID']}",
            )
            attacker_question_options = {
                "Chưa liên kết": "Chưa liên kết câu hỏi Hình 25",
                **{
                    question["ID"]: (
                        f'{question["ID"]} — {question["Câu hỏi rà soát"]}'
                    )
                    for question in ATTACKER_MODEL_QUESTIONS
                },
            }
            selected_attacker_question = st.selectbox(
                "Câu hỏi Attacker Model (Hình 25) liên quan",
                options=list(attacker_question_options),
                format_func=lambda value: attacker_question_options[value],
                key=f"attacker-question-{candidate['Threat ID']}",
            )
            selected_dfd_element = st.selectbox(
                "Loại phần tử DFD để tham chiếu STRIDE-per-element",
                options=["Chưa phân loại", "External entity", "Process", "Data store", "Data flow"],
                help=(
                    "Phân loại này do analyst chọn để hướng dẫn rà soát; không tự suy ra "
                    "từ nhãn Functional Anatomy và không phải hard filter."
                ),
                key=f"dfd-element-{candidate['Threat ID']}",
            )
            if selected_dfd_element != "Chưa phân loại":
                matrix_row = next(
                    row
                    for row in STRIDE_PER_DFD_ELEMENT
                    if row["DFD element"] == selected_dfd_element
                )
                matrix_status = matrix_row[candidate["STRIDE"]]
                if matrix_status == "X":
                    st.caption(
                        "Shostack STRIDE-per-element: nhóm này được cân nhắc cho DFD element này; "
                        "vẫn cần kịch bản và bằng chứng."
                    )
                elif matrix_status == "?":
                    st.caption(
                        "Shostack đánh dấu trường hợp này bằng '?'; coi là câu hỏi cần xét, "
                        "không phải kết luận."
                    )
                else:
                    st.caption(
                        "Shostack không đánh dấu cặp này trong ma trận tham khảo. "
                        "Đây không phải lý do tự động loại trừ threat nếu có căn cứ cụ thể."
                    )
            selected_flow_label = st.selectbox(
                "Luồng / Trust Boundary liên quan",
                options=flow_labels,
                key=f"flow-{candidate['Threat ID']}",
            )
            attacker_position = st.selectbox(
                "Vị trí/khả năng tiếp cận của đối thủ (giả định analyst)",
                options=[
                    "Chưa xác định",
                    "Tiếp cận credential/RF gần đầu đọc",
                    "Tiếp cận vật lý đầu đọc hoặc đường cáp",
                    "Người dùng nội bộ có credential hợp lệ",
                    "Người vận hành có quyền cấu hình",
                ],
                key=f"attacker-{candidate['Threat ID']}",
            )
            attacker_assumptions = st.text_area(
                "Năng lực và điều kiện tiên quyết của đối thủ",
                key=f"attacker-assumptions-{candidate['Threat ID']}",
                placeholder="Ghi giả định cần kiểm tra; không coi đây là mô tả gốc Hình 25.",
            )
            left, right, confidence_column = st.columns(3)
            likelihood_value = left.selectbox(
                "Likelihood (L)",
                options=[None, 1, 2, 3, 4, 5],
                format_func=lambda value: (
                    "Chưa chấm" if value is None else f"{value} — {LIKELIHOOD_SCALE[value]}"
                ),
                key=f"likelihood-{candidate['Threat ID']}",
            )
            impact_value = right.selectbox(
                "Impact (I)",
                options=[None, 1, 2, 3, 4, 5],
                format_func=lambda value: (
                    "Chưa chấm" if value is None else f"{value} — {IMPACT_SCALE[value]}"
                ),
                key=f"impact-{candidate['Threat ID']}",
            )
            confidence = confidence_column.selectbox(
                "Độ tin cậy bằng chứng",
                options=["Chưa đánh giá", "Thấp", "Vừa", "Cao"],
                help="Độ tin cậy được báo cáo riêng, không làm tăng/giảm Risk = L × I.",
                key=f"confidence-{candidate['Threat ID']}",
            )
            rationale = st.text_area(
                "Căn cứ/giải thích điểm L và I",
                key=f"rationale-{candidate['Threat ID']}",
                placeholder="Ghi điều kiện, evidence ID/nguồn và lý do chấm điểm.",
            )
            suggestions = mitigation_suggestions(candidate["STRIDE"], device)
            st.markdown("**Gợi ý biện pháp — cần đánh giá tính phù hợp, chưa phải kiểm soát đã triển khai**")
            for suggestion in suggestions:
                st.markdown(f"- {suggestion}")
            mitigation = st.text_area(
                "Biện pháp người đánh giá đề xuất/chọn",
                key=f"mitigation-{candidate['Threat ID']}",
                placeholder="Ghi biện pháp được chọn, điều kiện áp dụng và cách xác minh hiệu quả.",
            )

            likelihood = likelihood_value
            impact = impact_value
            missing_rationale = (
                likelihood is not None and impact is not None and not rationale.strip()
            )
            if missing_rationale:
                score, band = None, "Chưa xác định"
                st.info("Cần ghi căn cứ cho L và I trước khi tính điểm.")
            else:
                score, band = assess_risk(likelihood, impact)
            if score is None:
                if not missing_rationale:
                    st.info("Rủi ro: chưa xác định — cần đủ căn cứ cho cả L và I.")
            else:
                st.metric("Rủi ro ban đầu (L × I)", f"{score} — {band}")

            exported_rows.append(
                {
                    **candidate,
                    "Thành phần được chọn": component_labels[selected_component],
                    "Attacker Model question": (
                        selected_attacker_question
                        if selected_attacker_question != "Chưa liên kết"
                        else ""
                    ),
                    "DFD element analyst mapping": selected_dfd_element,
                    "Luồng được chọn": selected_flow_label,
                    "Trust Boundary được chọn": (
                        flow_by_label[selected_flow_label]["Trust boundary"]
                        if selected_flow_label in flow_by_label
                        else "Chưa gắn luồng"
                    ),
                    "Attacker position (analyst assumption)": attacker_position,
                    "Attacker prerequisites": attacker_assumptions,
                    "Likelihood": likelihood if likelihood is not None else "",
                    "Impact": impact if impact is not None else "",
                    "Risk score": score if score is not None else "",
                    "Risk band": band,
                    "Evidence confidence": confidence,
                    "Scoring rationale": rationale,
                    "Mitigation suggestions": " | ".join(suggestions),
                    "Mitigation proposal": mitigation,
                    "Residual risk": "Chưa đánh giá",
                }
            )

    st.download_button(
        "Tải đánh giá thiết bị này (CSV)",
        data=csv_bytes(exported_rows),
        file_name=f"{device.device_id.lower()}_threat_assessment.csv",
        mime="text/csv",
        disabled=not exported_rows,
    )
    report_bytes = build_report_bundle(
        device,
        build_functional_anatomy(device),
        flows,
        exported_rows,
        protocol_rows,
    )
    st.download_button(
        "Tải báo cáo Framework (ZIP: Markdown + CSV)",
        data=report_bytes,
        file_name=f"{device.device_id.lower()}_framework_report.zip",
        mime="application/zip",
    )
    st.caption(
        "Ngưỡng khởi điểm: 1–4 thấp; 5–9 trung bình; 10–16 cao; 17–25 rất cao. "
        "Đây là rubric đề xuất, chưa phải thang đo đã được kiểm chứng."
    )


def _render_protocol_review(device, all_protocol_reviews) -> None:
    st.subheader("Checklist kiểm tra Wiegand và OSDP Secure Channel")
    st.warning(
        "Đây là đánh giá desk-based từ workbook, không phải kiểm thử giao tiếp trên thiết bị. "
        "Chỉ kiểm thử thực tế khi có thiết bị, cấu hình và ủy quyền phù hợp."
    )
    device_rows = [
        row
        for row in all_protocol_reviews
        if row["Device ID"] == device.device_id
    ]
    st.markdown(f"#### {device.device_id} — {device.model}")
    st.dataframe(device_rows, width="stretch", hide_index=True)
    st.markdown("#### Ma trận đối chiếu 16 thiết bị")
    st.dataframe(all_protocol_reviews, width="stretch", hide_index=True)
    st.download_button(
        "Tải ma trận protocol review (CSV)",
        data=csv_bytes(all_protocol_reviews),
        file_name="wiegand_osdp_sc_review_16_devices.csv",
        mime="text/csv",
    )
    st.markdown(
        """
        **Để xác nhận OSDP Secure Channel trên triển khai thực tế:** đối chiếu SKU/firmware;
        xác nhận reader và ACU cùng hỗ trợ; xem cấu hình key provisioning; kiểm tra log
        thương lượng/kết nối secure channel và trạng thái sau khởi động lại. Workbook chỉ
        cho biết một số model có tài liệu nêu khả năng hỗ trợ; không chứng minh kênh đang bật.
        """
    )


def _render_attacker_model() -> None:
    st.subheader("Attacker Model — Hình 25")
    st.markdown(
        "Bài báo mở rộng Functional Anatomy bằng external actor (credential vật lý/mobile, "
        "ACU) và giao diện giữa chúng; câu hỏi dưới đây được diễn giải từ trang 18–19."
    )
    st.caption(
        "Mục đích là sàng lọc bề mặt và ghi giả định đánh giá. Màu vàng/xanh trong hình gốc "
        "là phân loại của tác giả: vàng = công nghệ từng bị compromise dễ; xanh = cần nghiên cứu thêm. "
        "Không coi màu sắc là kết quả kiểm thử của 16 mẫu trong workbook."
    )
    st.dataframe(
        list(ATTACKER_MODEL_QUESTIONS),
        width="stretch",
        hide_index=True,
    )
    st.info(
        "Bài báo nêu chưa có penetration-testing methodology được công nhận chính thức "
        "riêng cho access-control readers; phần illustrative Wiegand/OSDP-SC của bài dựa "
        "trên đặc tính đã biết của giao thức, không phải quan sát thực nghiệm trên hệ thống triển khai."
    )


def _render_method_notes(method_notes, model_name_checks) -> None:
    st.subheader("Quy tắc và nguồn phương pháp")
    st.markdown(
        """
        1. Datasheet dùng để xác nhận tính năng/giao diện; nghiên cứu bảo mật và tiêu
           chuẩn dùng để hỗ trợ nhận định về nguy cơ.
        2. STRIDE được gắn với kịch bản và thành phần/luồng; không bắt buộc mọi model
           có đủ sáu nhóm.
        3. Phân biệt bằng chứng cấp công nghệ, model cụ thể và phụ thuộc cấu hình.
        4. OSDP được hỗ trợ không đồng nghĩa OSDP Secure Channel đang bật.
        5. Thiếu bằng chứng hoặc cấu hình thì ghi “chưa xác định”, không chấm mặc định.
        """
    )
    if method_notes:
        st.markdown("#### Ghi chú trong workbook")
        st.dataframe(
            [
                {"Chủ đề": row.get("Topic", ""), "Hướng dẫn": row.get("Guidance for this project", "")}
                for row in method_notes
            ],
            width="stretch",
            hide_index=True,
        )
    if model_name_checks:
        st.markdown("#### Kiểm tra tên model")
        st.dataframe(
            [
                {
                    "Trường": row.get("Field", ""),
                    "Phát hiện": row.get("Current finding", ""),
                    "Quy tắc": row.get("Action / reporting rule", ""),
                }
                for row in model_name_checks
            ],
            width="stretch",
            hide_index=True,
        )
    st.markdown("#### STRIDE-per-element (Shostack, p. 5)")
    st.dataframe(
        list(STRIDE_PER_DFD_ELEMENT),
        width="stretch",
        hide_index=True,
    )
    st.caption(
        "X = nhóm threat được cân nhắc cho DFD element; ? = trường hợp không chắc. "
        "Ma trận là heuristic của bối cảnh Microsoft, không phải luật phổ quát hay bộ lọc loại threat. "
        "Shostack yêu cầu phân tích chi tiết theo loại tương tác; không chỉ gắn chữ STRIDE."
    )
    st.markdown(
        "**Nguồn đã đối chiếu:** Jones, Williams & Anthi (2026), pp. 6, 17–20; "
        "Adam Shostack, *Experiences Threat Modeling at Microsoft*, pp. 4–7."
    )


if __name__ == "__main__":
    main()
