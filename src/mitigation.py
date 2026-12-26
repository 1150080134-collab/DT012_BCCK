"""Conditional mitigation suggestions; none are represented as deployed controls."""

from __future__ import annotations

from src.models import Device


MITIGATIONS = {
    "S": [
        "Ưu tiên credential có xác thực mật mã phù hợp; xác minh credential family và cấu hình thực tế.",
        "Nếu cả reader và ACU hỗ trợ, đánh giá chuyển sang OSDP Secure Channel; xác minh bật/tạo khóa/negotiation end-to-end.",
    ],
    "T": [
        "Xác minh bảo vệ tính toàn vẹn/xác thực trên liên kết reader–ACU; hạn chế tiếp cận vật lý dây dẫn và cấu hình.",
        "Quản lý thay đổi cấu hình có phê duyệt, lưu vết và khôi phục cấu hình chuẩn.",
    ],
    "R": [
        "Ghi log sự kiện gắn với danh tính, thời gian đồng bộ và kết quả quyết định truy cập; bảo vệ log khỏi sửa/xóa trái phép.",
        "Định kỳ kiểm tra khả năng đối chiếu log reader, ACU và hệ thống quản lý.",
    ],
    "I": [
        "Giảm thiểu dữ liệu credential/PIN/sinh trắc được lưu hoặc truyền; chỉ người có thẩm quyền được truy cập.",
        "Xác minh biện pháp mã hóa, kiểm soát truy cập và vòng đời/xóa dữ liệu sinh trắc nếu chức năng đó được triển khai.",
    ],
    "D": [
        "Đánh giá giám sát tamper/nguồn/liên kết và cảnh báo; thiết kế khôi phục phù hợp với yêu cầu vận hành và an toàn.",
        "Xác định rõ chính sách fail-safe/fail-secure với chủ hệ thống; không áp dụng thay đổi gây khóa/mở cửa ngoài ý muốn.",
    ],
    "E": [
        "Nếu có cấu hình/quản trị: dùng tài khoản riêng, least privilege, xác thực mạnh và vô hiệu hóa đường quản trị không dùng.",
        "Xác minh quy trình cập nhật firmware, chữ ký/nguồn phát hành và quyền phê duyệt cấu hình.",
    ],
}


def mitigation_suggestions(stride_code: str, device: Device) -> list[str]:
    suggestions = list(MITIGATIONS.get(stride_code, ()))
    transmission = (device.transmission or "").casefold()
    if stride_code in {"S", "T", "I"} and "wiegand" in transmission:
        suggestions.append(
            "Workbook ghi Wiegand cho mẫu này: cân nhắc thay bằng giao diện bảo vệ tốt hơn chỉ khi đúng reader/ACU hỗ trợ và đã kiểm thử cấu hình."
        )
    if "osdp" not in transmission and stride_code in {"S", "T", "I"}:
        suggestions.append(
            "Chưa xác minh OSDP cho biến thể đang xét; không giả định có thể chuyển sang OSDP-SC nếu chưa xác nhận SKU và ACU."
        )
    return suggestions
