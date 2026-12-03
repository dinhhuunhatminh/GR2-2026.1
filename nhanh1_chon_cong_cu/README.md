# Máy chủ MCP chọn công cụ bảo mật – v10 (bước 29, 29/10/2026)
Bản sao của `buoc28_hcl_dac_trung\mcp_chon_cong_cu_v9_de_xuat` (v9 KHÔNG bị sửa). Khác v9 đúng 2 chỗ:
- `data/bang_hcl_b28.json` thay bằng bảng bước 29 (`buoc29_nhan_ham_hcl_mitre\ket_qua\bang_hcl_b29.json`): nhãn y_ham (alert trong hàm bị vá + khớp CWE trên cây CWE-1000), 994 ca, 2.145 cặp, quét toàn repo 1.020 commit; μ = tỷ lệ công cụ (A0), κ = 10 theo luật GD6_PHIEU.md. Tên tệp giữ nguyên để mã không đổi.
- Đầu ra có `phien_ban_bo_chon` = 10 và `bang_xac_suat`.
Kiểm H4 (0/180 vi phạm, đổi so với v8 8/180) và H5 (F1–F7 đạt): `buoc29_nhan_ham_hcl_mitre\ket_qua\h4_h5_b29.json`.
Mô hình `'hcl_v8'` và `'bayes'` vẫn gọi được để đối chiếu.

## Dùng trong Claude Desktop
Trong cấu hình, khối `chon-cong-cu-bao-mat` trỏ `args` tới `D:\\2026.1\\GR2\\Dataset\\buoc29_nhan_ham_hcl_mitre\\mcp_chon_cong_cu_v10\\server.py`, tắt hẳn rồi mở lại Claude Desktop. Quay lại: đổi về đường dẫn cũ (v8: `buoc5_mcp\\mcp_chon_cong_cu_v8\\server.py`).

## Sửa 29/10/2026 17:30 (phát hiện khi demo bài 1a)
- Dấu vết ghi `mo_hinh_xac_suat: "bayes"` dù dùng bảng bước 29: chon_v6 đoán tên mô hình qua thuộc tính `sim_matrix` (chỉ có ở HCL bước 22). Sửa: mô hình tự khai `ten`/`mo_ta` (hcl_b28.py → 'hcl_b29'); chon_v6 dùng nếu có. Lỗi có từ v9 (bước 28), chỉ ảnh hưởng nhãn, không ảnh hưởng xác suất/lựa chọn.
- `tep.lockfile = []` (khách xác nhận không có) bị gắn "bỏ trống" và vẫn hỏi lại. Sửa suy_dien.py: chỉ coi là bỏ trống khi KHÔNG có khóa lockfile; mô tả trường trong huong_dan_mo_ta_du_an ghi rõ.
- Kiểm lại: lời gọi bài 1a cho cùng bộ công cụ (9 công cụ, cảnh báo sai 41,7, 332,0 s); H4 0/180, đổi so với v8 8/180; H5 F1–F7 đạt.
