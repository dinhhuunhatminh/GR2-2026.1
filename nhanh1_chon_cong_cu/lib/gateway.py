# -*- coding: utf-8 -*-
"""Decision gateway cho Nhánh 1 (phiếu PHIEU_GATEWAY.md, 07/12/2026).

Không chọn công cụ thay thuật toán: nhận kết quả chon_cong_cu (đã chạy), dựng cây G0..G5, các câu hỏi,
chạy thử lại thuật toán (qua hàm chon_thu do server truyền vào) cho R2 và R7, rồi ghi gateway_trace.json
và gateway_view.html. Số 0,5 (R3) và 1,75 (R4) là số tạm do Claude đặt.
"""
import json, os, time

D = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
KN = json.load(open(os.path.join(D, 'kha_nang_chay.json'), encoding='utf-8'))
MAU_VIEW = os.path.join(D, 'gateway_view_mau.html')

NGUONG_R3 = 0.5     # Claude đặt: công cụ chiếm hơn nửa ngân sách thì đánh dấu (chỉ hiển thị)
HE_SO_R4 = 1.75     # Claude đặt tạm: từ MỘT lần đo ZAP NodeGoat (2696 / 1537 giây)
TEN_BUOC = {'G0': 'Đầu vào', 'G1': 'Phân tích repo', 'G2': 'Artifact', 'G3': 'Điều kiện chạy', 'G4': 'Ngân sách', 'G5': 'Quyết định'}
# Chỉ 3 ký hiệu cho trạng thái cần người dùng để ý (người dùng yêu cầu 07/12); trạng thái khác ghi bằng chữ.
KY_HIEU = {'cho': '❓', 'canh_bao': '⚠️', 'bo': '⏭️'}
NHAN_CHU = {'xong': '', 'loai': 'không áp dụng', 'khong_chay': 'chưa chạy được', 'bat_buoc': 'bạn bắt buộc', 'khong_chon': 'không được chọn', 'loi': 'lỗi'}
QUYET_DINH = {'A': 'A · CHẠY ĐỦ', 'B': 'B · CHẠY MỘT PHẦN', 'C': 'C · HỎI NGƯỜI', 'D': 'D · DỪNG'}


def so(x):
    """1600.0 -> '1600'; giữ phần thập phân khi có."""
    try: return str(int(x)) if float(x).is_integer() else str(x)
    except (TypeError, ValueError): return str(x)


def gia_tri(k, v):
    if v is None: return 'chưa trả lời' if k in ('cho_phep_quet_dong', 'ten_image') else 'mặc định'
    if v is True: return 'cho phép' if k == 'cho_phep_quet_dong' else 'có'
    if v is False: return 'không cho phép' if k == 'cho_phep_quet_dong' else 'không'
    if isinstance(v, list): return ', '.join(map(str, v)) or 'trống'
    return so(v) if isinstance(v, (int, float)) else str(v)


def kha_nang(t):
    """Trạng thái chạy được của công cụ ở Nhánh 2: ('tinh'|'dong'|'khong', lý do)."""
    if t in KN['dong']: return 'dong', 'quét động (chay_quet_dong)'
    if t in KN['chua_ho_tro']: return 'khong', 'Nhánh 2 chưa chạy được: ' + KN['chua_ho_tro'][t]
    if t in KN['tinh_ho_tro']: return 'tinh', 'chay_quet_tinh hỗ trợ'
    return 'khong', 'Nhánh 2 chưa tích hợp công cụ này vào chay_quet_tinh / chay_quet_dong'


def _chip(ten, tt, ly_do='', nhan=None):
    c = {'ten': ten, 'trang_thai': tt, 'ly_do': ly_do}
    if nhan: c['nhan'] = nhan
    return c


def _phu_chong(chip, user):
    """Lớp phủ lựa chọn của người dùng (bắt buộc / bỏ) lên một chip công cụ."""
    if chip['ten'] in user['cam_nguoi_dung']: chip['trang_thai'] = 'bo'; chip['ly_do'] = 'người dùng bỏ' + (f" (lượt {user['luot_cam'][chip['ten']]})" if chip['ten'] in user['luot_cam'] else '')
    elif chip['ten'] in user['bat_buoc']: chip['trang_thai'] = 'bat_buoc'; chip['ly_do'] = 'người dùng bắt buộc' + (f" (lượt {user['luot_bb'][chip['ten']]})" if chip['ten'] in user['luot_bb'] else '') + (('; ' + chip['ly_do']) if chip['ly_do'] else '')
    return chip


def _so_sanh(goc, moi):
    """Khác biệt giữa bộ chọn gốc và bộ chọn khi chạy thử."""
    if moi['khong_kha_thi']: return {'kha_thi': False, 'chi_tiet': moi.get('ly_do', '')}
    a, b = set(goc['chon']), set(moi['chon'])
    return {'kha_thi': True, 'them': sorted(b - a), 'bot': sorted(a - b), 'thoi_gian_s': moi['tong']['thoi_gian_du_doan_s'], 'V': moi['tong']['V'],
            'V_goc': goc['tong']['V'], 'D': moi['tong']['D_bi_mat_cau_hinh'], 'D_goc': goc['tong']['D_bi_mat_cau_hinh']}


def xay_luot(kq, ts, chon_thu, luot_so, truoc=None):
    """kq: kết quả chon_cong_cu; ts: tham số gateway; chon_thu(bat_buoc_them, cam_them) -> {'chon','khong_kha_thi','tong','ly_do'}.
    truoc: lượt trước (để tính sự kiện), có thể None."""
    user = {'bat_buoc': list(ts.get('bat_buoc') or []), 'cam_nguoi_dung': list(ts.get('cam') or []), 'luot_cam': {}, 'luot_bb': {}}
    if ts.get('cho_phep_quet_dong') is False:                      # trả lời "không" ở câu hỏi quét động = bỏ các công cụ động
        user['cam_nguoi_dung'] += [t for t in KN['dong'] if t not in user['cam_nguoi_dung']]
    su_kien = _su_kien(ts, truoc, luot_so)
    for lt in (truoc or {}).get('_lich_su_su_kien', []) + su_kien:      # nhớ lượt gần nhất của mỗi lựa chọn
        if lt['loai'] == 'bo': user['luot_cam'][lt['cong_cu']] = lt['luot']
        if lt['loai'] == 'bat_buoc': user['luot_bb'][lt['cong_cu']] = lt['luot']
    buoc, hoi = [], []

    # --- G0, G1: đầu vào và lỗi đọc repo ---
    if kq.get('loi') or kq.get('trang_thai') == 'can_xac_nhan':
        loi = kq.get('loi') or [f"tệp lỗi khi đọc repo: {', '.join(t['id'] for t in kq.get('tep_loi', []))}"]
        tt0 = 'cho' if kq.get('trang_thai') == 'can_xac_nhan' else 'loi'
        buoc.append({'id': 'G0', 'trang_thai': tt0, 'tom_tat': '; '.join(loi)[:300], 'chips': []})
        for b in ('G1', 'G2', 'G3', 'G4'): buoc.append({'id': b, 'trang_thai': 'chua', 'tom_tat': 'chưa tới (dừng ở G0)', 'chips': []})
        if tt0 == 'cho':
            hoi.append({'id': 'tep_loi', 'noi_dung': 'Repo có tệp lỗi: ' + '; '.join(f"{t['id']} ({t.get('ly_do', '')})" for t in kq.get('tep_loi', [])),
                        'lua_chon': ['gọi lại với xu_ly_loi={tên tệp: "sua_roi_nap_lai" | "bo_tep_va_tiep_tuc" | "toi_xac_nhan_tep_dung"}']})
        for x in kq.get('can_hoi_lai') or []: hoi.append({'id': 'dau_vao', 'noi_dung': x, 'lua_chon': ['trả lời rồi gọi lại']})
        qd = 'C' if hoi else 'D'
        buoc.append({'id': 'G5', 'trang_thai': 'cho' if qd == 'C' else 'loi', 'tom_tat': QUYET_DINH[qd], 'chips': []})
        return _dong_goi(buoc, hoi, qd, kq, ts, su_kien, luot_so, truoc, None)

    if not kq.get('kha_thi') and 'tong' not in (kq.get('dau_vet') or {}):   # 10/12: bắt buộc vượt ngân sách → dừng có giải thích (trước đây KeyError)
        dv = kq.get('dau_vet') or {}; dvv = dv.get('dau_vao') or {}; ns = dvv.get('ngan_sach')
        ly = '; '.join(x['noi_dung'] for x in (dv.get('canh_bao') or kq.get('canh_bao') or []) if x.get('ma') == 'khong_kha_thi') or 'không có phương án khả thi'
        bb = list(dvv.get('bat_buoc') or [])
        buoc.append({'id': 'G0', 'trang_thai': 'xong', 'tom_tat': f"ngân sách {so(ns)} giây; bắt buộc: {', '.join(bb) or 'không'}", 'chips': []})
        for b in ('G1', 'G2', 'G3'): buoc.append({'id': b, 'trang_thai': 'chua', 'tom_tat': 'chưa xét (không có phương án khả thi)', 'chips': []})
        buoc.append({'id': 'G4', 'trang_thai': 'loi', 'tom_tat': 'không khả thi: ' + ly, 'chips': []})
        hoi.append({'id': 'khong_kha_thi', 'noi_dung': f'Không chọn được bộ công cụ: {ly}',
                    'lua_chon': ['(a) tăng ngân sách → ngan_sach_giay=<lớn hơn>', f"(b) bỏ yêu cầu bắt buộc → bat_buoc=[{', '.join(repr(t) for t in bb)} bớt công cụ gây vượt]"]})
        buoc.append({'id': 'G5', 'trang_thai': 'loi', 'tom_tat': QUYET_DINH['D'], 'chips': []})
        return _dong_goi(buoc, hoi, 'D', kq, ts, su_kien, luot_so, truoc, None)

    dv = kq['dau_vet']; tong = dv['tong']; cc = dv['cong_cu']; chon = list(kq['chon']); ns = tong['ngan_sach_s']
    goc = {'chon': chon, 'khong_kha_thi': not kq['kha_thi'], 'tong': tong}
    nr = kq.get('nap_repo') or {}
    buoc.append({'id': 'G0', 'trang_thai': 'xong', 'tom_tat': f"ngân sách {so(ns)} giây; môi trường chạy thử: {'có' if dv['dau_vao'].get('moi_truong_chay') else ('không' if dv['dau_vao'].get('moi_truong_chay') is False else 'chưa rõ (coi như không)')}; mức nhiễu {kq.get('muc_nhieu')}", 'chips': []})
    # 11.5 (S1): nguồn của ngân sách — người dùng nói con số, hay agent chọn theo ủy quyền; thiếu nguồn → hỏi (C)
    nguon = ts.get('nguon_ngan_sach')
    if nguon is None and truoc and truoc['tham_so'].get('ngan_sach_giay') == ts.get('ngan_sach_giay'): nguon = truoc['tham_so'].get('nguon_ngan_sach')
    ts['nguon_ngan_sach'] = nguon
    if nguon == 'nguoi_dung': buoc[-1]['tom_tat'] += '; nguồn: người dùng nói con số'
    elif nguon == 'uy_quyen':
        buoc[-1]['trang_thai'] = 'canh_bao'; buoc[-1]['tom_tat'] += '; nguồn: agent chọn theo ủy quyền'
        buoc[-1]['chips'].append(_chip('ngân sách', 'canh_bao', 'agent chọn con số theo ủy quyền của người dùng; người dùng chưa nói con số (Human-decision được ủy quyền)'))
    else:
        buoc[-1]['trang_thai'] = 'cho'; buoc[-1]['tom_tat'] += '; nguồn: chưa rõ'
        hoi.append({'id': 'ngan_sach', 'noi_dung': f"Ngân sách {so(ns)} giây chưa rõ do ai đặt" + (f' (nguon_ngan_sach="{nguon}" không hợp lệ: chỉ nhận nguoi_dung hoặc uy_quyen)' if nguon else '')
                    + '. Ngân sách là quyết định của người dùng (thời gian CI chấp nhận được). Kết quả dưới đây chỉ để tham khảo.',
                    'lua_chon': ['(a) người dùng nói con số → gọi lại với ngan_sach_giay=<số người dùng nói>, nguon_ngan_sach="nguoi_dung"',
                                 '(b) người dùng nói rõ để agent tự chọn → nguon_ngan_sach="uy_quyen" (gateway ghi ⚠️ ủy quyền)']})
    nn = ', '.join(f"{L} {round(kb) if kb is not None else '?'} KB" for L, kb in (dv['dau_vao'].get('ngon_ngu') or {}).items()) or 'không rõ'
    tep = dv['dau_vao'].get('tep') or {}
    tep_s = ', '.join(f'{k} {v}' for k, v in tep.items() if k != 'lockfile' and v) or 'không có'
    lf = ', '.join(tep.get('lockfile') or []) or 'không có'
    buoc.append({'id': 'G1', 'trang_thai': 'xong', 'tom_tat': f"ngôn ngữ: {nn}; tệp cấu hình: {tep_s}; lockfile: {lf}" + (f"; {nr.get('tong_tep')} tệp" if nr.get('tong_tep') else ''), 'chips': []})

    # --- G2: artifact (áp dụng theo dữ liệu dự án) ---
    chips2 = []
    for t, v in cc.items():
        if t == 'syft': continue
        chips2.append(_phu_chong(_chip(t, 'xong' if v['ap_dung'] else 'loai', v['ly_do_ap_dung'] if v['ap_dung'] else 'không áp dụng: ' + v['ly_do_ap_dung']), user))
    n_ok = sum(1 for c in chips2 if c['trang_thai'] == 'xong')
    buoc.append({'id': 'G2', 'trang_thai': 'xong', 'tom_tat': f'{n_ok} công cụ đủ đầu vào, {sum(1 for c in chips2 if c["trang_thai"] == "loai")} không áp dụng', 'chips': chips2})

    # --- G3: điều kiện chạy cho các công cụ được chọn ---
    chips3, khong_chay = [], []
    dong_chon = [t for t in chon if kha_nang(t)[0] == 'dong']
    for t in chon:
        k, ly = kha_nang(t)
        if k == 'khong': chips3.append(_chip(t, 'khong_chay', ly)); khong_chay.append(t); continue
        if k == 'dong':
            if ts.get('cho_phep_quet_dong') is True: chips3.append(_chip(t, 'xong', 'người dùng cho phép quét động, app đang chạy'))
            else: chips3.append(_chip(t, 'cho', 'cần xác nhận app đang chạy và cho phép quét động'))
            continue
        if t in KN['can_image'] and not ts.get('ten_image'):
            if 'image' in (ts.get('da_xem') or []):                   # 11.6: người dùng đã bỏ quét image → không còn ❓
                if t == 'grype': chips3.append(_chip(t, 'xong', ly + '; chỉ quét lockfile (bạn bỏ quét image)'))
                else: chips3.append(_chip(t, 'bo', 'bạn bỏ quét image: không chạy'))
            else: chips3.append(_chip(t, 'cho', KN['can_image'][t]))
            continue
        chips3.append(_chip(t, 'xong', ly + (f"; image: {', '.join(ts['ten_image'])}" + ((' (có sẵn trên máy)' if (ts.get('_build') or {}).get('san_co') else ' (gateway build từ Dockerfile)') if (ts.get('_build') or {}).get('tt') == 'xong' else '') if t in KN['can_image'] and ts.get('ten_image') else '')))
    for c in chips3:
        if c['ten'] in user['bat_buoc']: _phu_chong(c, user)
    if dong_chon and ts.get('cho_phep_quet_dong') is None and 'quet_dong' not in (ts.get('da_xem') or []):
        hoi.append({'id': 'quet_dong', 'noi_dung': f"Quét động ({', '.join(dong_chon)}) cần app đang chạy và sự cho phép của bạn. App đã chạy và bạn cho phép quét động không?",
                    'lua_chon': ['(a) cho phép → cho_phep_quet_dong=true', f"(b) không → cho_phep_quet_dong=false (bỏ {', '.join(dong_chon)} và chọn lại)"]})
    can_im = [t for t in chon if t in KN['can_image'] and kha_nang(t)[0] == 'tinh']
    bi = ts.get('_build') or {}                                      # phiếu 11.18: build image ở nền
    if can_im and not ts.get('ten_image') and 'image' not in (ts.get('da_xem') or []):
        if bi.get('tt') == 'dang_chay':
            hoi.append({'id': 'image_dang_build', 'noi_dung': f"Gateway đang build image {bi.get('ten')} từ Dockerfile của repo ({so(bi.get('giay', 0))} giây; log: build_image.log trong thư mục trace). Gọi lại gateway với cùng tham số để xem tiến độ.",
                        'lua_chon': ['gọi lại sau khoảng 30 giây, giữ build_image=true']})
        else:
            lc = ['(a) cho tên image → ten_image=["<tên>:<tag>"]', '(b) bỏ quét image → da_xem=["image"] (grype vẫn quét lockfile; dockle không chạy)']
            nd = f"{', '.join(can_im)} cần tên container image đã build để quét pha RELEASE."
            if bi.get('tt') == 'loi':
                nd = f"Build image {bi.get('ten')} lỗi: {(bi.get('cuoi') or '')[-300:]}"
                lc.append(f"(c) build lại → giữ build_image=true, da_xem=[..., \"build_lai:{bi.get('lan', 0)}\"]")
            elif ts.get('_co_dockerfile'):
                lc.append('(c) build từ Dockerfile của repo → build_image=true (gateway build ở nền, tên gr2/<tên repo>:<commit>)')
            hoi.append({'id': 'image', 'noi_dung': nd, 'lua_chon': lc})
    n_cho3 = sum(1 for c in chips3 if c['trang_thai'] == 'cho')
    buoc.append({'id': 'G3', 'trang_thai': 'cho' if n_cho3 else 'xong',
                 'tom_tat': f"{len(chon)} công cụ được chọn: {sum(1 for c in chips3 if c['trang_thai'] in ('xong', 'bat_buoc'))} chạy được, {n_cho3} chờ trả lời, {len(khong_chay)} Nhánh 2 chưa chạy được", 'chips': chips3})

    # --- G4: ngân sách ---
    chips4, ghi_chu4 = [], []
    for t in chon:                                                   # R3
        tg = cc[t]['thoi_gian_du_doan_s']
        if tg > NGUONG_R3 * ns: chips4.append(_chip(t, 'canh_bao', f'R3: dự đoán {so(tg)} / {so(ns)} giây ({round(100 * tg / ns)}%, trên mức đánh dấu 50% do Claude đặt)', f'{t} {round(100 * tg / ns)}%'))
    zgh = ts.get('zap_gioi_han_giay')
    for t in dong_chon:                                              # R4
        gh = zgh if (t == 'zap' and zgh) else KN['gioi_han_giay'].get(t, KN['gioi_han_giay']['_mac_dinh'])
        tg = cc[t]['thoi_gian_du_doan_s']
        if gh < tg * HE_SO_R4: chips4.append(_chip(t, 'canh_bao', f'R4: giới hạn {so(gh)} giây < dự đoán {so(tg)} × {HE_SO_R4} = {so(round(tg * HE_SO_R4, 1))} giây (hệ số tạm, Claude đặt từ một lần đo)', f'{t} dễ hết giờ'))
    yeu = [t for t in chon if ('cận trên p90' in cc[t]['cach_tinh_thoi_gian'] or 'không biết số tệp' in cc[t]['cach_tinh_thoi_gian'])]   # R5
    if yeu: ghi_chu4.append(f"R5: dự đoán thời gian yếu (cận trên p90, chưa đạt T3) cho {len(yeu)}/{len(chon)} công cụ: {', '.join(yeu)}")
    r2 = [t for t, v in cc.items() if v['ap_dung'] and not v['chon'] and str(v.get('ly_do_loai', '')).startswith('thêm vào sẽ vượt ngân sách')]
    for t in r2:                                                     # R2: chạy thử bắt buộc
        ss = _so_sanh(goc, chon_thu([t], []))
        if f'r2:{t}' in (ts.get('da_xem') or []):                    # 10/12: đã trả lời "giữ nguyên" → không còn chờ (bỏ ❓)
            chips4.append(_chip(t, 'khong_chon', f"R2: bị loại vì vượt ngân sách ({cc[t]['thoi_gian_du_doan_s']} giây); người dùng giữ nguyên"))
            continue
        chips4.append(_chip(t, 'cho', f"R2: bị loại vì vượt ngân sách ({cc[t]['thoi_gian_du_doan_s']} giây)", f'{t} bị loại'))
        if not ss['kha_thi']: kq_s = f"không khả thi: {ss['chi_tiet']}"
        else: kq_s = f"thêm {', '.join(ss['them']) or '-'}, phải bỏ {', '.join(x for x in ss['bot']) or '-'}; dự đoán {ss['thoi_gian_s']} giây; V {ss['V_goc']}→{ss['V']}, D {ss['D_goc']}→{ss['D']}"
        hoi.append({'id': f'r2:{t}', 'noi_dung': f"{t} (dự đoán {cc[t]['thoi_gian_du_doan_s']} giây) bị thuật toán loại vì vượt ngân sách {so(ns)} giây. Chạy thử với {t} bắt buộc: {kq_s}.",
                    'lua_chon': [f'(a) bắt buộc {t} → bat_buoc=[..., "{t}"]' + (' (không khả thi: cần tăng ngân sách)' if not ss['kha_thi'] else ''), f'(b) giữ nguyên → da_xem=["r2:{t}"]'], 'chay_thu': ss})
    khong_chay_tinh = [t for t in khong_chay if t not in user['bat_buoc']]
    if khong_chay_tinh and 'r7' not in (ts.get('da_xem') or []):    # R7
        ss = _so_sanh(goc, chon_thu([], khong_chay_tinh))
        tg_kc = round(sum(cc[t]['thoi_gian_du_doan_s'] for t in khong_chay_tinh), 1)
        kq_s = f"không khả thi: {ss['chi_tiet']}" if not ss['kha_thi'] else (f"thêm {', '.join(ss['them']) or 'không công cụ nào'}; dự đoán {ss['thoi_gian_s']} giây; V {ss['V_goc']}→{ss['V']}, D {ss['D_goc']}→{ss['D']} (V, D tính theo mô hình, gồm cả công cụ không chạy được)")
        hoi.append({'id': 'r7', 'noi_dung': f"{len(khong_chay_tinh)} công cụ được chọn nhưng Nhánh 2 chưa chạy được ({', '.join(khong_chay_tinh)}), chiếm {tg_kc} giây dự đoán. Chạy thử khi bỏ chúng: {kq_s}.",
                    'lua_chon': [f"(a) bỏ và chọn lại → cam=[..., {', '.join(repr(t) for t in khong_chay_tinh)}]", '(b) giữ nguyên trong danh sách (chỉ chạy phần chạy được) → da_xem=["r7"]'], 'chay_thu': ss})
    for t, v in cc.items():
        if v['ap_dung'] and not v['chon'] and t not in r2 and t != 'syft' and t not in user['cam_nguoi_dung']:
            chips4.append(_chip(t, 'khong_chon', v.get('ly_do_loai', '')))
    co_hoi4 = any(h['id'].startswith(('r2:', 'r7')) for h in hoi)          # công cụ người dùng bỏ chỉ hiện ở G2
    co_cb4 = any(c['trang_thai'] == 'canh_bao' for c in chips4)
    buoc.append({'id': 'G4', 'trang_thai': 'cho' if co_hoi4 else ('canh_bao' if co_cb4 else 'xong'), 'tom_tat': f"dự đoán {so(tong['thoi_gian_du_doan_s'])} / {so(ns)} giây (đã × hệ số an toàn {dv['tham_so']['he_so_an_toan']})",
                 'chips': chips4, 'ghi_chu': ghi_chu4})

    # --- G5: quyết định ---
    if not kq['kha_thi'] or not chon: qd = 'D'
    elif hoi: qd = 'C'
    elif khong_chay or any(c['trang_thai'] in ('cho', 'bo') for c in chips3): qd = 'B'   # 11.6: công cụ ⏭️ ở G3 không chạy → không báo A
    else: qd = 'A'
    buoc.append({'id': 'G5', 'trang_thai': {'A': 'xong', 'B': 'canh_bao', 'C': 'cho', 'D': 'loi'}[qd],
                 'tom_tat': QUYET_DINH[qd] + (f' ({len(hoi)} câu hỏi)' if hoi else ''), 'chips': []})
    return _dong_goi(buoc, hoi, qd, kq, ts, su_kien, luot_so, truoc, goc)


def _su_kien(ts, truoc, luot_so):
    if not truoc: return [{'luot': luot_so, 'loai': 'khoi_tao', 'mo_ta': 'chạy gateway lần đầu'}]
    a, b = truoc['tham_so'], ts; ev = []
    for t in sorted(set(b.get('cam') or []) - set(a.get('cam') or [])): ev.append({'luot': luot_so, 'loai': 'bo', 'cong_cu': t, 'mo_ta': f'người dùng bỏ {t}'})
    for t in sorted(set(a.get('cam') or []) - set(b.get('cam') or [])): ev.append({'luot': luot_so, 'loai': 'khoi_phuc', 'cong_cu': t, 'mo_ta': f'người dùng khôi phục {t}'})
    for t in sorted(set(b.get('bat_buoc') or []) - set(a.get('bat_buoc') or [])): ev.append({'luot': luot_so, 'loai': 'bat_buoc', 'cong_cu': t, 'mo_ta': f'người dùng bắt buộc {t}'})
    for t in sorted(set(a.get('bat_buoc') or []) - set(b.get('bat_buoc') or [])): ev.append({'luot': luot_so, 'loai': 'bo_bat_buoc', 'cong_cu': t, 'mo_ta': f'người dùng bỏ yêu cầu bắt buộc {t}'})
    for k, ten in (('ngan_sach_giay', 'ngân sách'), ('nguon_ngan_sach', 'nguồn ngân sách'), ('ten_image', 'tên image'), ('build_image', 'build image'), ('cho_phep_quet_dong', 'cho phép quét động'), ('zap_gioi_han_giay', 'giới hạn thời gian ZAP'), ('muc_nhieu', 'mức nhiễu')):
        if a.get(k) != b.get(k): ev.append({'luot': luot_so, 'loai': 'doi_tham_so', 'mo_ta': f'{ten}: {gia_tri(k, a.get(k))} → {gia_tri(k, b.get(k))}'})
    for x in sorted(set(b.get('da_xem') or []) - set(a.get('da_xem') or [])): ev.append({'luot': luot_so, 'loai': 'da_xem', 'mo_ta': f'người dùng giữ nguyên ở câu hỏi {x}'})
    if not ev: ev.append({'luot': luot_so, 'loai': 'chay_lai', 'mo_ta': 'chạy lại, không đổi tham số'})
    return ev


def _dong_goi(buoc, hoi, qd, kq, ts, su_kien, luot_so, truoc, goc):
    for b in buoc: b['ten'] = TEN_BUOC[b['id']]
    kt = (kq.get('khoang_trong') or []) if goc else []
    luot = {'luot': luot_so, 'luc': time.strftime('%Y-%m-%d %H:%M:%S'), 'tham_so': ts, 'quyet_dinh': qd, 'cay': buoc, 'cau_hoi': hoi,
            'khoang_trong': [{'ho': k['ho'], 'rui_ro_con_lai': k['rui_ro_con_lai'], 'goi_y': k['goi_y']} for k in kt],
            'chon': goc['chon'] if goc else [], 'tong': goc['tong'] if goc else None, 'su_kien': su_kien,
            '_lich_su_su_kien': (truoc or {}).get('_lich_su_su_kien', []) + su_kien,
            'nguon_so': ['kết quả chon_cong_cu (thuật toán Nhánh 1, chon_v6) trong lượt này', 'khả năng chạy của Nhánh 2: data/kha_nang_chay.json',
                         'R3 = 50% và R4 = 1,75 là số tạm do Claude đặt (1,75 từ một lần đo ZAP NodeGoat)']}
    return luot


def trinh_bay_md(luot, repo_ten, duong_dan_view):
    """Khuôn trả lời cố định 5 phần. Không có dấu thời gian để cùng đầu vào cho cùng văn bản."""
    L = []
    ns = luot['tong']['ngan_sach_s'] if luot['tong'] else luot['tham_so'].get('ngan_sach_giay')
    L.append(f"### Gateway chọn công cụ · {repo_ten} · " + (f"ngân sách {so(ns)} giây" if ns is not None else "chưa có ngân sách") + f" · lượt {luot['luot']}")
    L.append(f"**Quyết định: {QUYET_DINH[luot['quyet_dinh']]}**" + (f" ({len(luot['cau_hoi'])} câu hỏi)" if luot['cau_hoi'] else ''))
    L.append('Ký hiệu: ❓ chờ bạn trả lời · ⚠️ cảnh báo · ⏭️ bạn bỏ. Dòng không có ký hiệu là đã xong hoặc chỉ để thông tin.')
    L.append('')
    L.append('#### 1. Cây quyết định')
    for b in luot['cay']:
        kh = KY_HIEU.get(b['trang_thai'], '')
        L.append(f"- {kh + ' ' if kh else ''}**{b['id']} {b['ten']}:** {b['tom_tat']}")
        nhom = {}
        for c in b['chips']: nhom.setdefault(c['trang_thai'], []).append(c)
        for tt in ('cho', 'canh_bao', 'bo', 'bat_buoc', 'xong', 'khong_chay', 'loai', 'khong_chon'):
            if tt not in nhom: continue
            ds = nhom[tt]
            if tt == 'xong':
                L.append(f"  - {'đủ đầu vào' if b['id'] == 'G2' else 'chạy được'}: {', '.join(c['ten'] for c in ds)}")
            elif tt == 'khong_chon':
                L.append(f"  - không được chọn: {', '.join(c['ten'] + (' (vượt ngân sách, bạn giữ nguyên)' if c['ly_do'].startswith('R2:') else '') for c in ds)}")
            elif tt in KY_HIEU:
                for c in ds: L.append(f"  - {KY_HIEU[tt]} {c['ten']}: {c['ly_do']}")
            else:
                for c in ds:
                    ly = c['ly_do']
                    if tt == 'loai' and ly.startswith('không áp dụng: '): ly = ly[len('không áp dụng: '):]
                    if tt == 'khong_chay' and ly.startswith('Nhánh 2 chưa chạy được: '): ly = ly[len('Nhánh 2 chưa chạy được: '):]
                    L.append(f"  - {c['ten']} ({NHAN_CHU[tt]}): {ly}")
        for g in b.get('ghi_chu', []): L.append(f'  - Ghi chú {g}')
    L.append('')
    L.append('#### 2. Câu hỏi cho bạn')
    if luot['cau_hoi']:
        for i, h in enumerate(luot['cau_hoi'], 1):
            L.append(f"{i}. {h['noi_dung']}")
            for x in h['lua_chon']: L.append(f'   - {x}')
    else: L.append('Không có.')
    L.append('')
    L.append('#### 3. Khoảng trống còn lại')
    if luot['khoang_trong']:
        L.append('| Họ lỗi | Rủi ro còn lại | Gợi ý |'); L.append('|---|---|---|')
        for k in luot['khoang_trong']: L.append(f"| {k['ho']} | {k['rui_ro_con_lai']} | {k['goi_y']} |")
    else: L.append('Không có.')
    L.append('')
    L.append('#### 4. Nguồn số và trace')
    for n in luot['nguon_so']: L.append(f'- {n}')
    L.append('- Thay đổi ở lượt này: ' + '; '.join(e['mo_ta'] for e in luot['su_kien']))
    L.append(f'- Trang xem: hiện trong khung chat (nếu ứng dụng chat hỗ trợ giao diện MCP); bản tệp: `{duong_dan_view}`')
    return '\n'.join(L)


def ghi(thu_muc, luot, repo):
    """Ghi gateway_trace.json (giữ mọi lượt) và dựng lại gateway_view.html."""
    os.makedirs(thu_muc, exist_ok=True)
    p = os.path.join(thu_muc, 'gateway_trace.json')
    tr = doc(thu_muc) or {'phien_ban_gateway': 1, 'repo': repo, 'luot': []}
    tr['luot'].append(luot); tr['hien_tai'] = luot['luot']
    tmp = p + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f: json.dump(tr, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)
    v = os.path.join(thu_muc, 'gateway_view.html')
    html = open(MAU_VIEW, encoding='utf-8').read().replace('/*__TRACE__*/null', json.dumps(tr, ensure_ascii=False).replace('</', '<\\/'))
    with open(v + '.tmp', 'w', encoding='utf-8') as f: f.write(html)
    os.replace(v + '.tmp', v)
    return p, v


def doc(thu_muc):
    p = os.path.join(thu_muc, 'gateway_trace.json')
    if not os.path.exists(p): return None
    return json.load(open(p, encoding='utf-8'))
