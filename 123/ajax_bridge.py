import sys, json, ssl, gzip, urllib.request, urllib.parse
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
raw, base = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
idx = raw.find(",{")
u, opt = (raw[:idx].strip(), json.loads(raw[idx+1:])) if idx > 0 else (raw.strip(), {})
if base and not u.startswith("http"): u = urllib.parse.urljoin(base, u)
hdr = {"User-Agent": "Mozilla/5.0"}
for k, v in (opt.get("headers") or {}).items(): hdr[str(k).strip()] = str(v).strip().encode("utf-8").decode("latin-1", "ignore")
b = opt.get("body")
if isinstance(b, (dict, list)) or (isinstance(b, str) and b.strip().startswith("{")): hdr.setdefault("Content-Type", "application/json")
data = (b if isinstance(b, str) else json.dumps(b)).encode("utf-8") if b is not None else None
for px in [None, "http://127.0.0.1:10808"]:
    try:
        op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler({"http": px, "https": px} if px else {}))
        with op.open(urllib.request.Request(u, data=data, headers=hdr, method=opt.get("method", "GET").upper()), timeout=8) as r:
            res = r.read()
            print((gzip.decompress(res) if "gzip" in r.headers.get("Content-Encoding", "").lower() else res).decode("utf-8", errors="replace"))
            break
    except Exception: pass
