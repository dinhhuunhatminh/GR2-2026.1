# -*- coding: utf-8 -*-
"""Xếp hạng hai làn (v4) cho đầu ra truy_vet_v3. Quy tắc cố định, không AI, không trọng số tự đặt; khóa xếp dạng từ điển. Không sửa xep_hang_v3.
Làn 1 'ma_va_dong' (phát hiện pha CODE hoặc TEST): mục = cụm. Làn 2 'thu_vien_va_cau_hinh' (còn lại): thư viện gom theo gói, cấu hình gom theo (công cụ, luật).
Khóa làn 1: (có trace, có vị trí mã, mức phơi nhiễm, -độ nghiêm trọng, id). vi_tri_ma_truoc=False cho khóa cũ (không có 'có vị trí mã'), để so sánh.
Mọi phát hiện nằm đúng trong một mục (phân hoạch)."""
import collections

SEV = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0, 'Informational': 0}
PHOI = {'M1_PUBLIC_ENDPOINT': 0, 'M2_AUTH_ENDPOINT': 1, 'M3_PACKAGED_IMAGE': 2, 'M4_UNPACKAGED_DEAD': 3}


def _sev(f): return SEV.get(f.get('sev'), 1)


def _phoi(f):
    m = f.get('muc_phoi_nhiem_tinh')
    if m in PHOI: return PHOI[m]
    return 0 if f.get('phase') == 'TEST' else 2


def _co_vi_tri_ma(f): return f.get('phase') == 'CODE' and bool((f.get('anchors') or {}).get('file_path'))


def xep_hang_v4(R, dung_trace=True, vi_tri_ma_truoc=True):
    co_trace = set()
    for c in R['canh']:
        if c['luat'] == 'V1' and c['nhan'] == 'cung_loi': co_trace.update((c['a'], c['b']))
    lan1 = [f for f in R['phat_hien'] if f['phase'] in ('CODE', 'TEST')]
    lan2 = [f for f in R['phat_hien'] if f['phase'] not in ('CODE', 'TEST')]
    nhom = collections.OrderedDict()
    for f in lan1: nhom.setdefault(f.get('cum') or f['finding_id'], []).append(f)
    muc1 = []
    for cid, fs in nhom.items():
        k_trace = 0 if (dung_trace and any(f['finding_id'] in co_trace for f in fs)) else 1
        k_vt = 0 if any(_co_vi_tri_ma(f) for f in fs) else 1
        khoa = (k_trace, k_vt, min(_phoi(f) for f in fs), -max(_sev(f) for f in fs), cid) if vi_tri_ma_truoc else (k_trace, min(_phoi(f) for f in fs), -max(_sev(f) for f in fs), cid)
        muc1.append({'id': cid, 'lan': 1, 'thanh_vien': [f['finding_id'] for f in fs], 'khoa': khoa, 'co_trace': (k_trace == 0) if dung_trace else None, 'co_vi_tri_ma': k_vt == 0})
    muc1.sort(key=lambda m: m['khoa'])
    g2 = collections.OrderedDict()
    for f in lan2:
        pk = (f.get('anchors') or {}).get('package_name')
        g2.setdefault(('goi', pk) if pk else ('cau_hinh', f['tool'], f.get('raw_rule_id')), []).append(f)
    muc2 = [{'id': '|'.join(str(x) for x in k), 'lan': 2, 'thanh_vien': [f['finding_id'] for f in fs], 'khoa': (-max(_sev(f) for f in fs), -len(fs), str(k))} for k, fs in g2.items()]
    muc2.sort(key=lambda m: m['khoa'])
    return muc1, muc2
