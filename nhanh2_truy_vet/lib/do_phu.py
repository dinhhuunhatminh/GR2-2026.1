# -*- coding: utf-8 -*-
"""Độ phủ của một thư mục quét thô: nhóm dữ liệu nào CÓ MẶT và dùng được. Chỉ nhìn tên và nội dung tệp theo đúng mẫu tên mà lõi truy vết đọc (truy_vet_core_v14.py). Không đoán, không suy diễn.
Một tệp rỗng hoặc không đọc được thì KHÔNG tính là có dữ liệu (tệp nuclei rỗng có thể là 'không có phát hiện' hoặc 'quét lỗi', không phân biệt được từ tệp)."""
import fnmatch, json, os

# (nhóm, công cụ, mẫu tên, định dạng)
MAU = [
    ('ma_nguon', 'semgrep', 'semgrep_*.json', 'json'), ('ma_nguon', 'bandit', 'bandit.json', 'json'), ('ma_nguon', 'njsscan', 'njsscan.json', 'json'),
    ('ma_nguon', 'eslint_security', 'eslint_security.json', 'json'), ('ma_nguon', 'gitleaks', 'gitleaks.json', 'json'),
    ('thu_vien', 'osv-scanner', 'osv*.json', 'json'), ('thu_vien', 'grype', 'grype_dir*.json', 'json'),
    ('cau_hinh', 'kics', 'kics.json', 'json'),
    ('image', 'dockle', 'dockle*.json', 'json'), ('image', 'grype_image', 'grype_image*.json', 'json'),
    ('quet_dong', 'nuclei', 'nuclei*.jsonl', 'jsonl'), ('quet_dong', 'zap', 'zap*.json', 'json'), ('quet_dong', 'docker_bench', 'docker_bench*', 'tuy'),
]
NHOM_TEN = {'ma_nguon': 'mã nguồn (SAST, bí mật)', 'thu_vien': 'thư viện (SCA)', 'cau_hinh': 'cấu hình (IaC)', 'image': 'image', 'quet_dong': 'quét động'}
CONG_CU_DONG = ('nuclei', 'zap', 'docker_bench')


def _doc(p, dang):
    """-> (dung_duoc, ly_do, so_ban_ghi)"""
    try:
        if os.path.getsize(p) == 0: return False, 'tệp rỗng', 0
        if dang == 'tuy':   # docker_bench: .log hoặc .json, chỉ cần có nội dung
            return True, '', None
        if dang == 'jsonl':
            n = 0
            for dong in open(p, encoding='utf-8', errors='strict'):
                if dong.strip(): json.loads(dong); n += 1
            return (n > 0), ('' if n else 'không có dòng JSON nào'), n
        d = json.load(open(p, encoding='utf-8'))
        return True, '', (len(d) if isinstance(d, list) else None)
    except Exception as e:
        return False, 'không đọc được (%s)' % type(e).__name__, None


def do_phu(quet_dir):
    kq = {'thu_muc_ton_tai': os.path.isdir(quet_dir), 'tep': [], 'cong_cu_co': [], 'cong_cu_co_tep_khong_dung_duoc': [], 'nhom': {k: [] for k in NHOM_TEN}}
    if not kq['thu_muc_ton_tai']: kq.update(co_quet_dong=False, chi_tinh=True, nhom_thieu=list(NHOM_TEN)); return kq
    ten = sorted(f for f in os.listdir(quet_dir) if os.path.isfile(os.path.join(quet_dir, f)))
    for nhom, cc, mau, dang in MAU:
        for f in ten:
            if fnmatch.fnmatch(f, mau):
                if cc == 'grype' and f.startswith('grype_image'): continue
                ok, ly_do, n = _doc(os.path.join(quet_dir, f), dang)
                kq['tep'].append({'tep': f, 'nhom': nhom, 'cong_cu': cc, 'dung_duoc': ok, 'ly_do': ly_do, 'so_ban_ghi': n})
                if ok:
                    kq['nhom'][nhom].append(cc)
                    if cc not in kq['cong_cu_co']: kq['cong_cu_co'].append(cc)
                elif cc not in kq['cong_cu_co_tep_khong_dung_duoc']: kq['cong_cu_co_tep_khong_dung_duoc'].append(cc)
    for k in kq['nhom']: kq['nhom'][k] = sorted(set(kq['nhom'][k]))
    kq['nhom_thieu'] = [k for k, v in kq['nhom'].items() if not v]
    kq['co_quet_dong'] = bool(kq['nhom']['quet_dong'])
    kq['chi_tinh'] = not kq['co_quet_dong']
    return kq
