#!/usr/bin/env python3
"""外から見た露出を測る（顧客側の設定は不要）。結果を data.json に書く。"""
import json, ssl, socket, sys, urllib.request, urllib.error, datetime, re

UA = "AISEC-Watch/1.0 (+https://zetasol.jp)"
SOCK = 12

def req(url, method="GET", timeout=12):
    r = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as res:
            return res.status, dict(res.headers), res.read(4000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), b""
    except Exception as e:
        return 0, {}, str(e).encode()

def cert_days(host):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=SOCK) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                c = ss.getpeercert()
        exp = datetime.datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z")
        return (exp - datetime.datetime.utcnow()).days, c.get("issuer", [[("", "")]])[1][0][1] if c.get("issuer") else "?"
    except Exception:
        return None, "?"

def dns(name, typ):
    try:
        with urllib.request.urlopen("https://dns.google/resolve?name=%s&type=%s" % (name, typ), timeout=SOCK) as r:
            d = json.load(r)
        return [a.get("data", "") for a in d.get("Answer", [])]
    except Exception:
        return []

def main(domain):
    base = "https://" + domain
    apex = domain[4:] if domain.startswith("www.") else domain   # DNS系はwww無しで引く
    out = {"domain": domain, "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "items": []}
    def add(cat, name, status, detail, level="ok"):
        out["items"].append({"cat": cat, "name": name, "status": status, "detail": detail, "level": level})

    st, hd, _ = req(base, method="GET")
    add("基本", "HTTPS 応答", str(st), "https://%s/ が %s を返しました" % (domain, st), "ok" if st in (200, 301, 302) else "ng")

    days, issuer = cert_days(domain)
    if days is None:
        add("証明書", "TLS証明書", "取得失敗", "証明書を読めませんでした", "warn")
    else:
        lv = "ok" if days > 30 else ("warn" if days > 7 else "ng")
        add("証明書", "TLS証明書の残り日数", "%d日" % days, "発行元 %s" % issuer, lv)

    need = {"strict-transport-security": "HSTS", "content-security-policy": "CSP",
            "x-content-type-options": "X-Content-Type-Options", "x-frame-options": "X-Frame-Options",
            "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy"}
    low = {k.lower(): v for k, v in hd.items()}
    for k, label in need.items():
        add("セキュリティヘッダ", label, "あり" if k in low else "なし",
            (low.get(k, "")[:80] or "未設定"), "ok" if k in low else "warn")

    spf = [t for t in dns(apex, "TXT") if "v=spf1" in t]
    add("メール", "SPF（%s）" % apex, "あり" if spf else "なし", " ".join(spf)[:100] or "TXTレコードにSPFがありません",
        "ok" if spf else "warn")
    dmarc = [t for t in dns("_dmarc." + apex, "TXT") if "v=DMARC1" in t]
    add("メール", "DMARC（%s）" % apex, "あり" if dmarc else "なし", " ".join(dmarc)[:100] or "_dmarc のTXTがありません",
        "ok" if dmarc else "warn")
    mx = dns(apex, "MX")
    add("メール", "MX", "%d件" % len(mx), " / ".join(mx)[:100] or "MXなし", "ok" if mx else "warn")

    exposed = ["/.env", "/.git/config", "/wp-login.php", "/backup.zip", "/.DS_Store", "/config.php.bak", "/phpinfo.php", "/.htaccess"]
    hits = []
    for p in exposed:
        code, _, body = req(base + p)
        if code == 200 and len(body) > 0:
            hits.append("%s=%d" % (p, code))
    add("露出ファイル", "設定・バックアップの露出", "0件" if not hits else "%d件" % len(hits),
        " / ".join(hits) if hits else "代表的な %d パスはすべて非公開" % len(exposed),
        "ok" if not hits else "ng")

    c80, h80, _ = req("http://" + domain, method="GET")
    loc = ""
    for k, v in h80.items():
        if k.lower() == "location":
            loc = v
    add("基本", "HTTP→HTTPS 転送", str(c80), (loc or "転送先が読めません")[:90],
        "ok" if c80 in (301, 302, 307, 308) and loc.startswith("https://") else "warn")

    caa = dns(apex, "CAA")
    add("DNS", "CAA（証明書発行の制限）", "%d件" % len(caa), " / ".join(caa)[:100] or "CAA未設定（どのCAでも発行可能）",
        "ok" if caa else "warn")

    cst, _, bst = req(base + "/.well-known/security.txt")
    add("基本", "security.txt", str(cst), "連絡先の公開" if cst == 200 else "未設置",
        "ok" if cst == 200 else "info")

    code, _, body = req(base + "/robots.txt")
    add("クロール", "robots.txt", "%s" % code, "sitemap 参照 %s" % ("あり" if "Sitemap" in body.decode("utf-8", "ignore") else "なし"),
        "ok" if code == 200 else "warn")

    code, _, body = req(base + "/sitemap.xml")
    urls = re.findall(r"<loc>(.*?)</loc>", body.decode("utf-8", "ignore"))
    add("公開ページ", "sitemap のURL数", "%d" % len(urls), "上位 %d を確認" % min(len(urls), 12), "ok" if urls else "warn")

    pages = []
    for u in urls[:12]:
        c, _, b = req(u)
        pages.append({"url": u.replace(base, ""), "status": c, "bytes": len(b)})
    out["pages"] = pages
    bad = [p for p in pages if p["status"] != 200]
    add("公開ページ", "全URLの応答", "異常 %d件" % len(bad),
        "sitemap %d件中 %d件が200" % (len(urls), len(urls) - len(bad)) if urls else "sitemap未検出",
        "ok" if not bad else "warn")

    ok = sum(1 for i in out["items"] if i["level"] == "ok")
    out["summary"] = {"total": len(out["items"]), "ok": ok, "warn": sum(1 for i in out["items"] if i["level"] == "warn"),
                      "ng": sum(1 for i in out["items"] if i["level"] == "ng")}
    with open("data.json", "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(json.dumps(out["summary"], ensure_ascii=False))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "www.zetasol.jp")
