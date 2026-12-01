#!/usr/bin/env python3
"""AISEC Watch — 外部から見た露出を毎日測る。顧客側の設定は一切不要。
使い方: python3 scan.py <domain>   → data.json / history.json を更新
"""
import json, ssl, socket, sys, urllib.request, urllib.error, datetime, re, os, http.client

UA = "AISEC-Watch/1.0 (+https://zetasol.jp)"
SOCK = 12

# 項目の重み（合計が点数になる）と、なぜ危険か・どう直すか
RULES = {
    "https":    (10, "暗号化なしの通信は盗聴・改ざんされます", "HTTPSを有効にし、常時リダイレクトする"),
    "tls":      (8,  "証明書切れは警告画面になり信頼を失います", "期限30日前までに更新する（自動更新が確実）"),
    "hsts":     (6,  "最初のhttp接続が乗っ取られる余地が残ります", "Strict-Transport-Security を1年以上で付与"),
    "csp":      (6,  "外部スクリプトの注入を止められません", "Content-Security-Policy を設定する"),
    "xcto":     (4,  "ブラウザが中身を誤解釈する余地があります", "X-Content-Type-Options: nosniff"),
    "xfo":      (4,  "他サイトに埋め込まれクリックジャッキングされます", "X-Frame-Options か frame-ancestors を設定"),
    "referrer": (3,  "遷移先にURL（個人情報を含む場合あり）が漏れます", "Referrer-Policy を設定"),
    "perms":    (3,  "不要なAPI（カメラ等）を要求される余地があります", "Permissions-Policy で不要機能を止める"),
    "spf":      (6,  "送信元詐称メールが通りやすくなります", "SPFレコードを設定（~all 以上）"),
    "dmarc":    (8,  "なりすましメールを弾けません", "DMARCを p=quarantine 以上で設定"),
    "mx":       (2,  "メール受信の構成が不明です", "MXレコードを設定（使わないなら明示）"),
    "caa":      (3,  "任意の認証局が証明書を発行できます", "CAAで発行元を限定する"),
    "exposed":  (12, "設定ファイルやバックアップが誰でも取得できます", "該当ファイルを公開領域から外す"),
    "redirect": (5,  "httpのまま来た利用者が暗号化されません", "http→https へ301で転送"),
    "robots":   (2,  "クロール制御が不明です", "robots.txt を設置"),
    "sitemap":  (2,  "検索エンジンへのURL提示ができていません", "sitemap.xml を用意"),
    "pages":    (6,  "公開ページの一部が開けない状態です", "該当URLの応答を直す"),
    "sectxt":   (1,  "脆弱性の連絡先が分からず報告が遅れます", ".well-known/security.txt を置く"),
}


def req(url, method="GET", timeout=12, cap=20000):
    r = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as res:
            return res.status, dict(res.headers), res.read(cap)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), b""
    except Exception as e:
        return 0, {}, str(e).encode()


def cert_info(host):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=SOCK) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                c = ss.getpeercert()
        exp = datetime.datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        days = (exp - datetime.datetime.now(datetime.timezone.utc)).days
        issuer = ""
        for part in c.get("issuer", ()):
            for k, v in part:
                if k == "organizationName":
                    issuer = v
        return days, issuer or "?"
    except Exception:
        return None, "?"


def raw_http(host):
    """http(80) の素の応答を、転送を追わずに見る"""
    try:
        c = http.client.HTTPConnection(host, 80, timeout=SOCK)
        c.request("GET", "/", headers={"User-Agent": UA})
        r = c.getresponse()
        hd = dict(r.getheaders())
        return r.status, hd, hd.get("Location", "")
    except Exception:
        return 0, {}, ""


def dns(name, typ):
    try:
        with urllib.request.urlopen("https://dns.google/resolve?name=%s&type=%s" % (name, typ), timeout=SOCK) as r:
            d = json.load(r)
        return [a.get("data", "") for a in d.get("Answer", [])]
    except Exception:
        return []


def scan(domain):
    base = "https://" + domain
    apex = domain[4:] if domain.startswith("www.") else domain
    items = []

    def add(key, cat, name, status, detail, level):
        w, why, fix = RULES[key]
        items.append({"key": key, "cat": cat, "name": name, "status": status, "detail": detail,
                      "level": level, "why": why, "fix": fix if level != "ok" else ""})

    st, hd, _ = req(base)
    add("https", "基本", "HTTPS 応答", str(st), "https://%s/ が %s を返しました" % (domain, st),
        "ok" if st in (200, 301, 302) else "ng")

    c80, h80, loc = raw_http(domain)
    loc = loc
    for k, v in h80.items():
        if k.lower() == "location":
            loc = v
    add("redirect", "基本", "HTTP→HTTPS 転送", str(c80), (loc or "転送先が読めません")[:90],
        "ok" if c80 in (301, 302, 307, 308) and loc.startswith("https://") else "warn")

    days, issuer = cert_info(domain)
    if days is None:
        add("tls", "証明書", "TLS証明書", "取得失敗", "証明書を読めませんでした", "ng")
    else:
        add("tls", "証明書", "TLS証明書の残り日数", "%d日" % days, "発行元 %s" % issuer,
            "ok" if days > 30 else ("warn" if days > 7 else "ng"))

    low = {k.lower(): v for k, v in hd.items()}
    for key, label, cat in [("hsts", "HSTS", "セキュリティヘッダ"), ("csp", "CSP", "セキュリティヘッダ"),
                            ("xcto", "X-Content-Type-Options", "セキュリティヘッダ"), ("xfo", "X-Frame-Options", "セキュリティヘッダ"),
                            ("referrer", "Referrer-Policy", "セキュリティヘッダ"), ("perms", "Permissions-Policy", "セキュリティヘッダ")]:
        hname = {"hsts": "strict-transport-security", "csp": "content-security-policy", "xcto": "x-content-type-options",
                 "xfo": "x-frame-options", "referrer": "referrer-policy", "perms": "permissions-policy"}[key]
        add(key, cat, label, "あり" if hname in low else "なし", (low.get(hname, "")[:90] or "未設定"),
            "ok" if hname in low else "warn")

    spf = [t for t in dns(apex, "TXT") if "v=spf1" in t]
    add("spf", "メール", "SPF（%s）" % apex, "あり" if spf else "なし", " ".join(spf)[:110] or "SPFレコードがありません",
        "ok" if spf else "warn")
    dmarc = [t for t in dns("_dmarc." + apex, "TXT") if "v=DMARC1" in t]
    add("dmarc", "メール", "DMARC（%s）" % apex, "あり" if dmarc else "なし", " ".join(dmarc)[:110] or "DMARCがありません",
        "ok" if dmarc else "warn")
    mx = dns(apex, "MX")
    add("mx", "メール", "MX", "%d件" % len(mx), " / ".join(mx)[:100] or "MXなし", "ok" if mx else "warn")

    caa = dns(apex, "CAA")
    add("caa", "DNS", "CAA（証明書発行の制限）", "%d件" % len(caa), " / ".join(caa)[:100] or "CAA未設定（どの認証局でも発行可能）",
        "ok" if caa else "warn")

    exposed = ["/.env", "/.git/config", "/wp-login.php", "/backup.zip", "/.DS_Store", "/config.php.bak", "/phpinfo.php", "/.htaccess"]
    hits = []
    for p in exposed:
        code, _, body = req(base + p)
        if code == 200 and len(body) > 0:
            hits.append("%s=%d" % (p, code))
    add("exposed", "露出ファイル", "設定・バックアップの露出", "0件" if not hits else "%d件" % len(hits),
        " / ".join(hits) if hits else "代表的な %d パスはすべて非公開" % len(exposed), "ok" if not hits else "ng")

    cst, _, _ = req(base + "/.well-known/security.txt")
    add("sectxt", "基本", "security.txt", str(cst), "連絡先の公開" if cst == 200 else "未設置", "ok" if cst == 200 else "info")

    code, _, body = req(base + "/robots.txt")
    add("robots", "クロール", "robots.txt", str(code), "sitemap 参照 %s" % ("あり" if "Sitemap" in body.decode("utf-8", "ignore") else "なし"),
        "ok" if code == 200 else "warn")

    code, _, body = req(base + "/sitemap.xml")
    urls = re.findall(r"<loc>(.*?)</loc>", body.decode("utf-8", "ignore"))
    add("sitemap", "クロール", "sitemap のURL数", "%d" % len(urls), "sitemapから%d件を確認" % len(urls), "ok" if urls else "warn")

    pages = []
    for u in urls[:15]:
        c, h, b = req(u, cap=2_000_000)
        size = 0
        for k, v in h.items():
            if k.lower() == "content-length":
                try:
                    size = int(v)
                except Exception:
                    size = 0
        pages.append({"url": u.replace(base, ""), "status": c, "bytes": size or len(b)})
    bad = [p for p in pages if p["status"] != 200]
    add("pages", "公開ページ", "公開URLの応答", "異常 %d件" % len(bad),
        ("sitemap %d件中 %d件が200" % (len(urls), len(urls) - len(bad))) if urls else "sitemap未検出",
        "ok" if not bad else "warn")

    return {"domain": domain, "items": items, "pages": pages}


def score(items):
    total = sum(RULES[i["key"]][0] for i in items)
    got = sum(RULES[i["key"]][0] for i in items if i["level"] == "ok")
    return round(got / total * 100) if total else 0


def grade(p):
    return "A+" if p >= 95 else "A" if p >= 85 else "B" if p >= 75 else "C" if p >= 65 else "D" if p >= 50 else "E"


def cat_scores(items):
    out = {}
    for i in items:
        c = i["cat"]
        e = out.setdefault(c, {"got": 0, "total": 0})
        e["total"] += RULES[i["key"]][0]
        if i["level"] == "ok":
            e["got"] += RULES[i["key"]][0]
    return [{"cat": c, "score": round(v["got"] / v["total"] * 100) if v["total"] else 0} for c, v in out.items()]


def main(domain):
    prev = None
    if os.path.exists("data.json"):
        try:
            prev = json.load(open("data.json"))
        except Exception:
            prev = None

    r = scan(domain)
    p = score(r["items"])
    now = datetime.datetime.now(datetime.timezone.utc)

    diff = {"new": [], "fixed": [], "same_ng": [], "delta": None}
    if prev and prev.get("score") is not None and prev.get("items"):
        old = {i["key"]: i for i in prev["items"]}
        for i in r["items"]:
            o = old.get(i["key"])
            if not o:
                continue
            if o["level"] == "ok" and i["level"] != "ok":
                diff["new"].append(i["name"])
            elif o["level"] != "ok" and i["level"] == "ok":
                diff["fixed"].append(i["name"])
            elif i["level"] != "ok":
                diff["same_ng"].append(i["name"])
        diff["delta"] = p - prev["score"]

    data = {
        "domain": domain,
        "checked_at": now.isoformat(timespec="seconds"),
        "score": p,
        "grade": grade(p),
        "summary": {"total": len(r["items"]),
                    "ok": sum(1 for i in r["items"] if i["level"] == "ok"),
                    "warn": sum(1 for i in r["items"] if i["level"] == "warn"),
                    "ng": sum(1 for i in r["items"] if i["level"] == "ng"),
                    "info": sum(1 for i in r["items"] if i["level"] == "info")},
        "cats": cat_scores(r["items"]),
        "diff": diff,
        "items": r["items"],
        "pages": r["pages"],
    }
    json.dump(data, open("data.json", "w"), ensure_ascii=False, indent=1)

    hist = []
    if os.path.exists("history.json"):
        try:
            hist = json.load(open("history.json"))
        except Exception:
            hist = []
    hist.append({"checked_at": data["checked_at"], "score": p, "grade": data["grade"],
                 "ng": data["summary"]["ng"], "warn": data["summary"]["warn"]})
    json.dump(hist[-60:], open("history.json", "w"), ensure_ascii=False, indent=1)
    print(json.dumps({"domain": domain, "score": p, "grade": data["grade"], "summary": data["summary"],
                      "delta": diff["delta"]}, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "www.zetasol.jp")
