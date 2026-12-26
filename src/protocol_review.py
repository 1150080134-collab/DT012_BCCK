"""Desk-based protocol review cases derived from the supplied device evidence."""

from __future__ import annotations

from src.models import Device, ThreatEvidence


def _contains_protocol(value: str, protocol: str) -> bool:
    return protocol.casefold() in (value or "").casefold()


def build_protocol_review(
    device: Device, evidence_rows: tuple[ThreatEvidence, ...]
) -> list[dict[str, str]]:
    transmission = device.transmission
    evidence = [
        row
        for row in evidence_rows
        if row.device_id == device.device_id
    ]
    sc_support = " ".join(row.source_support for row in evidence)
    has_wiegand = _contains_protocol(transmission, "Wiegand")
    has_osdp = _contains_protocol(transmission, "OSDP")
    sc_named = (
        _contains_protocol(sc_support, "OSDP Secure Channel")
        or _contains_protocol(sc_support, "OSDP-SC")
    ) and (
        _contains_protocol(sc_support, "support")
        or _contains_protocol(sc_support, "hỗ trợ")
    )

    rows = []
    if has_wiegand:
        rows.append(
            {
                "Giao diện/kịch bản": "Wiegand — đánh giá liên kết đầu đọc → ACU",
                "Tình trạng theo workbook": "Table 1 liệt kê Wiegand; chưa xác minh mode đang cấu hình",
                "Bài báo nền tảng ghi nhận": "Jones et al., pp. 14–15, 19–20: Wiegand/Clock & Data panel traffic lacks cryptographic protection in the described scenario; replay/injection/data-harvesting risks are reasoned from protocol properties, not an observed deployment.",
                "Kiểm tra cần làm": "Xác nhận dây/đường truyền, vị trí ACU, khả năng tiếp cận và bằng chứng bảo vệ tính bí mật/toàn vẹn/xác thực.",
                "Bằng chứng cần": "Sơ đồ lắp đặt, cấu hình reader/ACU, tài liệu giao thức và kết quả kiểm thử có kiểm soát.",
                "Giới hạn": "Mapping workbook về skim/replay là bằng chứng ở cấp công nghệ; không chứng minh hệ thống cụ thể bị khai thác.",
            }
        )
    else:
        rows.append(
            {
                "Giao diện/kịch bản": "Wiegand — đối chiếu mẫu",
                "Tình trạng theo workbook": "Không được liệt kê trong Table 1; chưa đủ căn cứ kết luận model không hỗ trợ.",
                "Bài báo nền tảng ghi nhận": "Jones et al., pp. 14–15, 19–20: Wiegand/Clock & Data panel traffic lacks cryptographic protection in the described scenario; replay/injection/data-harvesting risks are reasoned from protocol properties, not an observed deployment.",
                "Kiểm tra cần làm": "Xác minh đúng biến thể/SKU và giao diện thực tế trước khi chạy kịch bản.",
                "Bằng chứng cần": "Datasheet đúng part number và cấu hình triển khai.",
                "Giới hạn": "Không tạo kết luận rủi ro Wiegand cho thiết bị chưa xác minh giao diện.",
            }
        )

    if has_osdp:
        if sc_named:
            sc_status = (
                "Nguồn trong workbook nêu OSDP Secure Channel capability; "
                "chưa xác minh reader/ACU đã bật."
            )
        else:
            sc_status = (
                "Table 1 liệt kê OSDP; workbook chưa thiết lập rõ capability OSDP-SC "
                "cho đúng cấu hình."
            )
    else:
        sc_status = (
            "OSDP không được liệt kê trong Table 1; có thể phụ thuộc biến thể, "
            "chưa kết luận không hỗ trợ."
        )
    rows.append(
        {
            "Giao diện/kịch bản": "OSDP Secure Channel — kiểm tra capability và cấu hình",
            "Tình trạng theo workbook": sc_status,
            "Bài báo nền tảng ghi nhận": "Jones et al., pp. 16, 19–20: confidentiality is provided when Secure Channel mode is used; secure-channel messages require MAC for integrity; physical bus access can still affect availability. The paper's example is conceptual, not a deployed-system test.",
            "Kiểm tra cần làm": "Xác minh SKU/firmware và hỗ trợ đồng thời ở reader+ACU; kiểm tra Secure Channel negotiation/session, key provisioning, trạng thái sau reboot và log.",
            "Bằng chứng cần": "Jones et al. pp. 16, 19–20 for the published claims; for a model/configuration-specific conclusion obtain the applicable SIA OSDP standard, exact datasheet/release notes, controller configuration and authorized test/log evidence.",
            "Giới hạn": "Hỗ trợ OSDP hoặc OSDP-SC không chứng minh Secure Channel đang được sử dụng; không tiến hành kiểm thử nếu chưa có ủy quyền.",
        }
    )
    return rows
