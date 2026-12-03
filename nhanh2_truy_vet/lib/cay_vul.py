# -*- coding: utf-8 -*-
"""Cây vulnerability cho Nhánh 2 (bước xếp hạng phân cấp). Theo PHIEU_CAY_VUL.md.
Xương sống: OWASP Top 10 2021 (A01..A10) theo cây CWE-1344 của MITRE. Mức nghiêm trọng do công cụ gốc gán.
Đầu vào: kết quả truy vết (truy_vet_core / v14) có phat_hien[{family,sev,routes,tier,anchors,raw_cwe}] + canh.
Đầu ra: cây JSON + HTML (danh sách phân cấp có màu cảnh báo và số độ phủ). KHÔNG tự tìm lỗi, KHÔNG dùng AI.
Usage: python cay_vul.py <ket_qua.json> <ra.html> [route_map.json]
"""
import json, sys, collections

OWASP = {
 "A01": "A01:2021 Broken Access Control",
 "A02": "A02:2021 Cryptographic Failures",
 "A03": "A03:2021 Injection",
 "A04": "A04:2021 Insecure Design",
 "A05": "A05:2021 Security Misconfiguration",
 "A06": "A06:2021 Vulnerable & Outdated Components",
 "A07": "A07:2021 Identification & Authentication Failures",
 "A08": "A08:2021 Software & Data Integrity Failures",
 "A09": "A09:2021 Security Logging & Monitoring Failures",
 "A10": "A10:2021 Server-Side Request Forgery",
 "KHAC": "Chưa xếp nhóm",
}
# Bảng CWE -> nhóm OWASP (rút gọn cho CWE xuất hiện trong dự án; theo CWE-1344 MITRE)
CWE2A = {}
def _m(nhom, *cwes):
    for c in cwes: CWE2A["CWE-%d" % c] = nhom
_m("A01", 22, 23, 35, 59, 201, 275, 276, 284, 285, 306, 352, 425, 497, 538, 540, 548, 552, 601, 639, 668, 862, 863)
_m("A02", 261, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 759, 760, 798, 916)
_m("A03", 20, 74, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 184, 470, 471, 564, 643, 652, 917, 943, 1286, 1321)
_m("A04", 73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 419, 430, 434, 451, 501, 522, 525, 602, 642, 646, 653, 656, 799, 807, 840, 1021)
_m("A05", 2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 346, 1004, 1032)
_m("A06", 937, 1035, 1104, 1395)
_m("A07", 255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 307, 384, 521, 613, 620, 640, 798, 1216)
_m("A08", 345, 347, 353, 426, 494, 502, 506, 565, 784, 787, 829, 830, 915)
_m("A09", 117, 223, 532, 778)
_m("A10", 918)
_m("A01", 200, 201, 697)   # lộ thông tin; so sánh yếu (auth bypass)
_m("A05", 1333, 185)       # ReDoS -> cấu hình/thiết kế
_m("A04", 252, 754)

SEV = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1, "Informational": 1, None: 1}
SEV_VI = {5: "Nghiêm trọng", 4: "Cao", 3: "Trung bình", 2: "Thấp", 1: "Thông tin"}
HO_KIEM_DUOC = {"sqli", "cmd", "xss", "eval", "cors", "open_redirect", "path", "info_exposure",
                "access_control", "prototype", "validation"}
MAU = {"do": "#b42318", "cam": "#b25d00", "vang": "#b59a00", "xam": "#6b7280"}
MAU_VI = {"do": "ĐỎ", "cam": "CAM", "vang": "VÀNG", "xam": "XÁM"}

# ---- ĐIỂM NỘI TẠI (PHIEU_DIEM_NOI_TAI.md; trọng số ĐỀ XUẤT) ----
HS_HOP = {0: 1.5, 1: 1.2, 2: 1.0}      # >=3 hoặc không route -> 0.6
HS_PN = {"M1": 1.3, "M2": 1.1, "M3": 1.0, "M4": 0.9}
NGUONG_CB = [("do", 8.0), ("cam", 5.5), ("vang", 3.5)]  # dưới 3.5 -> xam

def _hop_min(f):
    nut = f.get("nut") or {}
    eps = nut.get("endpoint") or []
    hops = [e[2] for e in eps if isinstance(e, list) and len(e) > 2 and isinstance(e[2], int)]
    return min(hops) if hops else None

def _pn(f):
    m = str(f.get("muc_phoi_nhiem_tinh") or "")
    for k in ("M1", "M2", "M3", "M4"):
        if m.startswith(k): return k
    return None

def tinh_diem(f, cung_loi_ids, taisan_ids, hub_ids, so_route_ho):
    nen = SEV.get(f.get("sev"), 1)
    h = _hop_min(f); hs_h = HS_HOP.get(h, 0.6) if h is not None else 0.6
    pn = _pn(f); hs_pn = HS_PN.get(pn, 0.9)
    fid = f["finding_id"]
    cong_xn = 3 if fid in cung_loi_ids else (1 if fid in taisan_ids else 0)
    cong_lan = (1 if fid in hub_ids else 0) + (1 if so_route_ho >= 3 else 0)
    diem = round(nen * hs_h * hs_pn + cong_xn + cong_lan, 2)
    ct = "%d × %.1f(hop %s) × %.1f(%s) + %d(xác nhận) + %d(lan) = %.2f" % (
        nen, hs_h, (h if h is not None else "—"), hs_pn, (pn or "—"), cong_xn, cong_lan, diem)
    return diem, ct

def cb_tu_diem(diem):
    for ten, ng in NGUONG_CB:
        if diem >= ng: return ten
    return "xam"

def nhom_cua(f):
    for c in (f.get("raw_cwe") or []):
        if c in CWE2A: return CWE2A[c]
    HO2A = {"sqli": "A03", "cmd": "A03", "xss": "A03", "eval": "A03", "prototype": "A03",
            "path": "A01", "open_redirect": "A01", "access_control": "A01", "csrf": "A01", "info_exposure": "A01",
            "cors": "A05", "xxe": "A05", "validation": "A05", "regex": "A05",
            "weak_hash": "A02", "insecure_random": "A02", "jwt_secret": "A02",
            "ssrf": "A10", "deserialization": "A08", "bo_nho": "A08"}
    if f.get("family") in HO2A: return HO2A[f["family"]]
    t = f.get("tool")
    if t in ("grype", "osv-scanner"): return "A06"      # thư viện có CVE -> Vulnerable & Outdated Components
    if t in ("kics", "dockle", "docker_bench"): return "A05"  # cấu hình hạ tầng/image -> Misconfiguration
    if t == "gitleaks": return "A07"                    # bí mật lộ -> Auth/Identification
    return "KHAC"

def canh_bao(f, co_truy_vet):
    sv = SEV.get(f.get("sev"), 1); ho = f.get("family")
    if co_truy_vet and sv >= 4: return "do"
    if sv >= 4 and ho in HO_KIEM_DUOC: return "cam"
    if co_truy_vet: return "vang"
    return "xam"

RANK_CB = {"do": 3, "cam": 2, "vang": 1, "xam": 0}

def dung_cay(ket_qua_file, route_map=None, v3_file=None):
    R = json.load(open(ket_qua_file, encoding="utf-8"))
    F = R["phat_hien"]
    # Ghép hop + phơi nhiễm từ v3 vào (khi file chính là lõi core, thiếu hai trường này) theo finding_id
    if v3_file:
        V = json.load(open(v3_file, encoding="utf-8"))
        mp = {f["finding_id"]: f for f in V["phat_hien"]}
        for f in F:
            g = mp.get(f["finding_id"])
            if g:
                f.setdefault("muc_phoi_nhiem_tinh", g.get("muc_phoi_nhiem_tinh"))
                f.setdefault("nut", g.get("nut"))
    co_diem = any(f.get("muc_phoi_nhiem_tinh") for f in F)
    dlk = R.get("ds_lien_ket_chinh", [])
    if dlk:
        cung_loi_ids = {x for e in dlk if e.get("nhan") == "cung_loi" for x in (e.get("a"), e.get("b"))}
        taisan_ids = {x for e in dlk if e.get("nhan") in ("cung_tai_san", "chua_ro_ho") for x in (e.get("a"), e.get("b"))}
        hub_ids = {x for e in dlk if e.get("qua_hub") for x in (e.get("a"), e.get("b"))}
    else:
        # lõi core: "đã xác nhận động" = cạnh L1 (CODE<->TEST cùng họ, cùng route)
        L1 = [e for e in R.get("canh", []) if e.get("luat") == "L1"]
        cung_loi_ids = {x for e in L1 for x in (e.get("a"), e.get("b"))}
        taisan_ids = set(); hub_ids = set()
    co_tv = cung_loi_ids
    # số route theo họ (cho Cộng_lan_rộng)
    route_theo_ho = {}
    for f in F:
        route_theo_ho.setdefault(f.get("family"), set()).update(f.get("routes") or [])
    tong_route = None
    if route_map:
        try: tong_route = len({r["route"] for r in json.load(open(route_map, encoding="utf-8"))})
        except Exception: tong_route = None
    cay = {}
    for f in F:
        a = nhom_cua(f); ho = f.get("family") or "khac"
        if co_diem:
            diem, ct = tinh_diem(f, cung_loi_ids, taisan_ids, hub_ids, len(route_theo_ho.get(ho, ())))
            cb = cb_tu_diem(diem)
        else:
            diem, ct, cb = None, None, canh_bao(f, f["finding_id"] in co_tv)
        nut = cay.setdefault(a, {"loai": {}})
        lo = nut["loai"].setdefault(ho, {"la": []})
        an = f.get("anchors", {})
        vt = (an.get("file_path") or an.get("url_route") or an.get("package_name") or "?")
        if an.get("line_start"): vt = "%s:%s" % (vt, an["line_start"])
        lo["la"].append({"vi_tri": vt, "route": f.get("routes") or [], "sev": f.get("sev"),
                         "canh_bao": cb, "co_truy_vet": f["finding_id"] in co_tv, "tool": f.get("tool"),
                         "diem": diem, "ct_diem": ct})
    # tổng hợp số cho từng nút
    def gop(las):
        routes = set(r for l in las for r in l["route"])
        diems = [l["diem"] for l in las if l.get("diem") is not None]
        dmax = max(diems) if diems else None
        cb_node = cb_tu_diem(dmax) if dmax is not None else (max((l["canh_bao"] for l in las), key=lambda c: RANK_CB[c]) if las else "xam")
        return {"so_phat_hien": len(las), "so_route": len(routes),
                "so_da_truy_vet": sum(1 for l in las if l["co_truy_vet"]),
                "sev_max": max((SEV.get(l["sev"], 1) for l in las), default=1),
                "diem_max": dmax,
                "canh_bao": cb_node,
                "do_phu_route": (len(routes) / tong_route) if tong_route else None}
    out = {"nguon": ket_qua_file, "tong_route_app": tong_route, "nhom": {}}
    for a, nut in cay.items():
        las_all = [l for lo in nut["loai"].values() for l in lo["la"]]
        loai = {}
        for ho, lo in nut["loai"].items():
            loai[ho] = dict(gop(lo["la"]), la=sorted(lo["la"], key=lambda l: -(l["diem"] if l.get("diem") is not None else RANK_CB[l["canh_bao"]])))
        out["nhom"][a] = dict(gop(las_all), ten=OWASP[a], loai=loai)
    # sắp nhóm theo mức cảnh báo rồi số đã truy vết
    out["thu_tu"] = sorted(out["nhom"], key=lambda a: (-(out["nhom"][a]["diem_max"] or 0), -RANK_CB[out["nhom"][a]["canh_bao"]], a))
    return out

def xuat_html(cay, ra_html, ten_app=""):
    css = """body{font:14px/1.5 'Segoe UI',Arial,sans-serif;color:#1d2433;max-width:900px;margin:0 auto;padding:24px}
h1{font-size:22px}h2{font-size:15px;margin:18px 0 4px}.n{border-left:5px solid #ccc;padding:8px 12px;margin:8px 0;background:#f8f9fb;border-radius:0 6px 6px 0}
.ho{margin:4px 0 4px 18px;padding:4px 10px;border-left:3px solid #ddd}
.la{margin-left:30px;font-size:13px;color:#444;padding:2px 0}
.b{display:inline-block;min-width:54px;text-align:center;color:#fff;border-radius:4px;padding:1px 6px;font-size:11.5px;font-weight:700;margin-right:6px}
.st{color:#5b6476;font-size:12.5px}.cov{color:#1f5fbf;font-weight:600}
code{background:#eef;padding:0 3px;border-radius:3px;font-size:12px}
.tv{color:#1d7a46;font-weight:600}
.leg span{margin-right:14px}"""
    def badge(cb): return '<span class="b" style="background:%s">%s</span>' % (MAU[cb], MAU_VI[cb])
    h = ['<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>Cây vulnerability %s</title><style>%s</style></head><body>' % (ten_app, css)]
    h.append('<h1>Cây vulnerability – %s</h1>' % ten_app)
    h.append('<div class="leg"><b>Mức cảnh báo:</b> ' + ' '.join(badge(c) for c in ("do", "cam", "vang", "xam")) +
             ' &nbsp;|&nbsp; <span class="tv">có truy vết</span> = đã nối tĩnh↔động</div>')
    h.append('<p class="st">Khung: OWASP Top 10 2021 (cây CWE-1344, MITRE). Thứ tự trong nhánh xếp theo ĐIỂM NỘI TẠI = mức nền (công cụ gốc) × khoảng cách tới điểm vào × phơi nhiễm + xác nhận động + lan rộng (trọng số đề xuất, xem PHIEU_DIEM_NOI_TAI.md). Điểm là tín hiệu xếp hạng nội bộ, không phải CVSS.</p>')
    tr = cay.get("tong_route_app")
    for a in cay["thu_tu"]:
        n = cay["nhom"][a]
        cov = (" · độ phủ route %d/%d" % (n["so_route"], tr)) if tr else (" · %d route" % n["so_route"])
        h.append('<div class="n" style="border-left-color:%s">' % MAU[n["canh_bao"]])
        h.append('<h2>%s %s</h2>' % (badge(n["canh_bao"]), n["ten"]))
        dm = (' · điểm cao nhất <b>%.2f</b>' % n["diem_max"]) if n.get("diem_max") is not None else ''
        h.append('<div class="st">%d phát hiện · <span class="tv">%d có truy vết</span> · nặng nhất: %s%s<span class="cov">%s</span></div>'
                 % (n["so_phat_hien"], n["so_da_truy_vet"], SEV_VI[n["sev_max"]], dm, cov))
        for ho, lo in sorted(n["loai"].items(), key=lambda kv: -RANK_CB[kv[1]["canh_bao"]]):
            h.append('<div class="ho" style="border-left-color:%s">' % MAU[lo["canh_bao"]])
            lm = (' điểm %.2f' % lo["diem_max"]) if lo.get("diem_max") is not None else ''
            h.append('%s <b>%s</b>%s <span class="st">(%d phát hiện, %d route, %d có truy vết)</span>'
                     % (badge(lo["canh_bao"]), ho, lm, lo["so_phat_hien"], lo["so_route"], lo["so_da_truy_vet"]))
            for l in lo["la"][:12]:
                tv = ' <span class="tv">✓truy vết</span>' if l["co_truy_vet"] else ''
                rt = (' <code>%s</code>' % l["route"][0]) if l["route"] else ''
                dd = ('<b>%.2f</b> ' % l["diem"]) if l.get("diem") is not None else ''
                ctd = (' <span class="st" title="%s">= %s</span>' % (l["ct_diem"], l["ct_diem"])) if l.get("ct_diem") else ''
                h.append('<div class="la">%s %s%s%s%s <span class="st">[%s, %s]</span>%s</div>'
                         % (badge(l["canh_bao"]), dd, l["vi_tri"], rt, tv, l.get("tool") or "", SEV_VI[SEV.get(l["sev"], 1)], ctd))
            if len(lo["la"]) > 12: h.append('<div class="la st">… và %d phát hiện nữa</div>' % (len(lo["la"]) - 12))
            h.append('</div>')
        h.append('</div>')
    h.append('</body></html>')
    open(ra_html, "w", encoding="utf-8").write("".join(h))
    return {"ra": ra_html, "so_nhom": len(cay["nhom"]), "nhom_do": [a for a in cay["thu_tu"] if cay["nhom"][a]["canh_bao"] == "do"]}

if __name__ == "__main__":
    kq = sys.argv[1]; ra = sys.argv[2]; rm = sys.argv[3] if len(sys.argv) > 3 else None
    cay = dung_cay(kq, rm, sys.argv[5] if len(sys.argv) > 5 else None)
    r = xuat_html(cay, ra, sys.argv[4] if len(sys.argv) > 4 else "")
    json.dump(cay, open(ra.replace(".html", ".json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(r, ensure_ascii=False))
