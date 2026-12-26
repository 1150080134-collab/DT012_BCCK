"""STRIDE vocabulary used by threat identification and risk reporting."""

STRIDE_LABELS = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information Disclosure",
    "D": "Denial of Service",
    "E": "Elevation of Privilege",
}

STRIDE_SCENARIO_PROMPTS = {
    "S": "Đánh giá xem có thể giả mạo credential/danh tính qua bề mặt này hay không.",
    "T": "Đánh giá xem dữ liệu hoặc cấu hình qua bề mặt này có thể bị sửa đổi trái phép hay không.",
    "R": "Đánh giá xem hành động liên quan có thiếu log/bằng chứng đáng tin cậy để quy trách nhiệm hay không.",
    "I": "Đánh giá xem dữ liệu credential/định danh có thể bị tiết lộ qua bề mặt này hay không.",
    "D": "Đánh giá xem chức năng hoặc luồng liên quan có thể bị gián đoạn hay không.",
    "E": "Đánh giá xem có đường đi có căn cứ từ quyền thấp hơn tới quyền cấu hình/quản trị hay không.",
}

STRIDE_RULES = {
    "S": {
        "property": "Authentication",
        "consider": "Có thể giả mạo credential, danh tính hoặc thiết bị trong tương tác đã chọn.",
        "guard": "Cần biết credential/protocol cụ thể; không suy ra mọi thẻ contactless đều yếu.",
    },
    "T": {
        "property": "Integrity",
        "consider": "Có đường sửa đổi tín hiệu, dữ liệu hoặc cấu hình và ảnh hưởng tới quyết định truy cập.",
        "guard": "Cần nêu rõ điểm thay đổi và kiểm tra bảo vệ toàn vẹn hiện hữu.",
    },
    "R": {
        "property": "Accountability",
        "consider": "Một hành động có thể bị phủ nhận do thiếu log/bằng chứng gắn với danh tính và thời gian.",
        "guard": "Chỉ áp dụng nếu có hành động cần quy trách nhiệm và log nằm trong phạm vi hệ thống.",
    },
    "I": {
        "property": "Confidentiality",
        "consider": "Dữ liệu credential, định danh, PIN hoặc sinh trắc có thể lộ qua bề mặt đã chọn.",
        "guard": "Cần xác định dữ liệu nào, ai có thể đọc và đường lộ; không suy diễn nội dung LED/buzzer.",
    },
    "D": {
        "property": "Availability",
        "consider": "Một tình huống có thể làm mất chức năng đọc, xử lý hoặc truyền tới ACU.",
        "guard": "Nêu phạm vi, thời gian và chế độ fail-safe/fail-secure cần xác minh.",
    },
    "E": {
        "property": "Authorization",
        "consider": "Có đường từ quyền thấp tới chức năng quản trị/cấu hình đặc quyền.",
        "guard": "Không gán nếu chưa có chức năng đặc quyền và đường nâng quyền có căn cứ.",
    },
}

# The matrix reproduces the STRIDE-per-element table in Shostack, p. 5.
# A question mark is retained as uncertainty, not converted into a positive
# finding or a hard exclusion rule.
STRIDE_PER_DFD_ELEMENT = (
    {
        "DFD element": "External entity",
        "S": "X",
        "T": "",
        "R": "X",
        "I": "",
        "D": "",
        "E": "",
    },
    {
        "DFD element": "Process",
        "S": "X",
        "T": "X",
        "R": "X",
        "I": "X",
        "D": "X",
        "E": "X",
    },
    {
        "DFD element": "Data store",
        "S": "",
        "T": "X",
        "R": "?",
        "I": "X",
        "D": "X",
        "E": "",
    },
    {
        "DFD element": "Data flow",
        "S": "",
        "T": "X",
        "R": "",
        "I": "X",
        "D": "X",
        "E": "",
    },
)
