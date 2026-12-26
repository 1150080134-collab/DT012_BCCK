"""Attacker-oriented review questions transcribed from the supplied reader paper."""

ATTACKER_MODEL_QUESTIONS = (
    {
        "ID": "AM-1",
        "Câu hỏi rà soát": "Credential có thể bị lấy cắp để giả mạo danh tính không?",
        "Bề mặt liên quan": "Credential vật lý; yếu tố thứ hai như PIN/biometric nếu có",
        "Liên hệ STRIDE để xem xét": "S",
        "Ghi chú nguồn": "Bài báo nêu đây là cách giả mạo danh tính dễ; có thể không đủ nếu có yếu tố thứ hai.",
    },
    {
        "ID": "AM-2",
        "Câu hỏi rà soát": "Credential vật lý có thể bị clone hoặc spoof không?",
        "Bề mặt liên quan": "125 kHz hoặc một số loại smart contactless; đúng loại credential cần xác minh",
        "Liên hệ STRIDE để xem xét": "S",
        "Ghi chú nguồn": "Bài báo nêu một số công nghệ; không suy rộng sang mọi credential/model.",
    },
    {
        "ID": "AM-3",
        "Câu hỏi rà soát": "Thông tin có thể bị lộ trên giao diện vô tuyến không?",
        "Bề mặt liên quan": "Credential vật lý/mobile ↔ reader",
        "Liên hệ STRIDE để xem xét": "I",
        "Ghi chú nguồn": "Bài báo mô tả đây là câu hỏi reconnaissance; kết quả phụ thuộc công nghệ và cấu hình.",
    },
    {
        "ID": "AM-4",
        "Câu hỏi rà soát": "Mobile credential có thể bị spoof không?",
        "Bề mặt liên quan": "BLE/NFC và cơ chế xác thực mobile/cloud nếu nằm trong phạm vi",
        "Liên hệ STRIDE để xem xét": "S",
        "Ghi chú nguồn": "Bài báo gọi đây là câu hỏi còn mở do thiếu chi tiết triển khai công khai.",
    },
    {
        "ID": "AM-5",
        "Câu hỏi rà soát": "Thông tin có bị lộ tại panel interface reader–ACU không?",
        "Bề mặt liên quan": "Wiegand/Clock & Data; OSDP/SSCP qua RS-485",
        "Liên hệ STRIDE để xem xét": "I",
        "Ghi chú nguồn": "Bài báo phân biệt dữ liệu không mã hóa trên Wiegand/Clock & Data với RS-485 được mã hóa khi triển khai đúng và có khóa.",
    },
    {
        "ID": "AM-6",
        "Câu hỏi rà soát": "Có thể spoof/inject một lần đọc credential tại panel interface không?",
        "Bề mặt liên quan": "Wiegand/Clock & Data; RS-485/OSDP/SSCP chỉ trong giả định có khóa và điều kiện tương ứng",
        "Liên hệ STRIDE để xem xét": "S, T",
        "Ghi chú nguồn": "Khả năng man-in-the-middle trên RS-485 được nêu có điều kiện; không coi là khả thi nếu chưa chứng minh giả định.",
    },
    {
        "ID": "AM-7",
        "Câu hỏi rà soát": "Keypad có chế độ PIN-only/credential mode không?",
        "Bề mặt liên quan": "Keypad, PIN, cấu hình cửa và yếu tố thứ hai",
        "Liên hệ STRIDE để xem xét": "S, I",
        "Ghi chú nguồn": "Chỉ xem xét nếu model/cấu hình có keypad và chế độ đó; không suy đoán wear patterns thành lỗ hổng.",
    },
)
