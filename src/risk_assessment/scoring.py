"""Proposed, explicit risk scoring rubric."""

RISK_BANDS = (
    (4, "Thấp"),
    (9, "Trung bình"),
    (16, "Cao"),
    (25, "Rất cao"),
)

LIKELIHOOD_SCALE = {
    1: "Hiếm: cần nhiều điều kiện khó; chưa có đường khả thi trong cấu hình đã biết.",
    2: "Không chắc: cần tiếp cận/năng lực đặc biệt hoặc nhiều điều kiện chưa xác nhận.",
    3: "Có thể: có đường hợp lý nếu điều kiện tiếp cận/cấu hình cụ thể đúng.",
    4: "Có khả năng: bề mặt dễ tiếp cận, kỹ thuật đã biết và ít rào cản đáng kể.",
    5: "Gần như chắc chắn: kịch bản lặp lại dễ dàng trong điều kiện triển khai đã xác minh.",
}

IMPACT_SCALE = {
    1: "Không đáng kể: ảnh hưởng cục bộ, rất ngắn; không làm thay đổi quyền truy cập hay dữ liệu quan trọng.",
    2: "Thấp: ảnh hưởng hạn chế tới một người dùng/đầu đọc, có khôi phục nhanh.",
    3: "Vừa: có thể ảnh hưởng một cửa/nhóm người dùng hoặc lộ/sửa dữ liệu hạn chế.",
    4: "Cao: gián đoạn nhiều cửa, truy cập trái phép đáng kể hoặc ảnh hưởng dữ liệu nhạy cảm.",
    5: "Nghiêm trọng: ảnh hưởng diện rộng, khu vực trọng yếu hoặc hậu quả an toàn/vận hành lớn.",
}

EVIDENCE_CONFIDENCE = {
    "Cao": "Nguồn trực tiếp cho đúng model/phiên bản và cấu hình; kết quả/claim được tái lập.",
    "Vừa": "Nguồn đáng tin cậy cho đúng công nghệ/model nhưng cấu hình hoặc điều kiện áp dụng còn thiếu.",
    "Thấp": "Nguồn thứ cấp, model liên quan, suy luận hoặc giả định chưa được xác minh.",
}


def assess_risk(likelihood: int | None, impact: int | None) -> tuple[int | None, str]:
    """Return no score until both dimensions have explicit, valid values."""
    if likelihood is None or impact is None:
        return None, "Chưa xác định"
    if likelihood not in range(1, 6) or impact not in range(1, 6):
        raise ValueError("Likelihood và Impact phải nằm trong khoảng 1–5.")
    score = likelihood * impact
    band = next(label for maximum, label in RISK_BANDS if score <= maximum)
    return score, band
