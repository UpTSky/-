import sys, os, re, json, urllib.parse, subprocess
from bs4 import BeautifulSoup

DL = "/sdcard/Download"
PY = "/data/data/com.termux/files/usr/bin/python3"
BR = DL + "/ajax_bridge.py"

def fetch_url(raw_url, kw=""):
    u = str(raw_url or "").replace("{{key}}", urllib.parse.quote(kw)).strip()
    opt = {}
    if ",{" in u:
        idx = u.index(",{")
        try:
            opt = json.loads(u[idx+1:])
        except Exception:
            pass
        u = u[:idx].strip()
    host = urllib.parse.urlparse(u).netloc.replace(":", "_")
    cf = f"{DL}/cache_{host}.html"
    if opt.get("webView"):
        if os.path.exists(cf) and os.path.getsize(cf) > 500:
            return 200, open(cf, encoding="utf-8", errors="ignore").read(), "OK"
        return 200, "", "NEED_WEBVIEW_CACHE"
    req_str = u + ("," + json.dumps(opt) if opt else "")
    try:
        out = subprocess.check_output([PY, BR, req_str, ""], timeout=18)
        txt = out.decode("utf-8", "ignore")
        if not txt.strip():
            return 0, "", "NET_ERR"
        if "__cf_chl" in txt or len(txt) in (2974, 4913):
            return 403, txt, "CF_SHIELD"
        return 200, txt, "OK"
    except Exception as e:
        return 0, str(e), "NET_ERR"

def run_js(code, res="", url="", kw=""):
    c = re.sub(r"^\s*(@js:<js>)|</js>\s*$", "", str(code).strip(), flags=re.I).strip()
    ls = [x for x in c.splitlines() if x.strip()]
    if ls and ";" not in ls[-1].rstrip(";") and not ls[-1].strip().startswith(("var ","let ","const ","if","for","while","function","return ","}")):
        ls[-1] = "return " + ls[-1].strip()
    js = ("const cp=require('child_process');" + f"const result={json.dumps(res)};" + f"const baseUrl={json.dumps(url)};" + "const java={" + f"get:(k)=>k==='key'?{json.dumps(kw)}:''," + "base64Decode:(s)=>Buffer.from(String(s||''),'base64').toString('utf8')," + f"ajax:(u)=>cp.execFileSync({json.dumps(PY)},[{json.dumps(BR)},String(u),''],{{encoding:'utf8'}})" + "};" + f"const source={{getKey:()=>({json.dumps(kw)})}};" + "const _o=(()=>{" + "\n".join(ls) + "})();process.stdout.write(String(_o==null?'':_o));")
    return subprocess.check_output(["node","-e",js], timeout=15).decode("utf-8", "ignore")

def eval_rule(data, rule, base="", kw=""):
    rule = str(rule or "").strip()
    if rule.lower().startswith("@css:"):
        rule = rule[5:].strip()
    if not rule:
        return ""
    if "<js>" in rule or rule.startswith("@js:"):
        return run_js(rule, data if isinstance(data, str) else json.dumps(data), base, kw)
    if isinstance(data, dict):
        cur = data
        for p in re.split(r"\.|\[_\]", rule.lstrip("$.")):
            if not p or p == "*": continue
            cur = cur.get(p) if isinstance(cur, dict) else (cur[int(p)] if isinstance(cur, list) and p.isdigit() else None)
        return cur if cur is not None else ""
    soup = BeautifulSoup(str(data), "html.parser")

    for sub in rule.split("||"):
        parts = sub.strip().split("@")
        attr = parts.pop() if len(parts) > 1 and parts[-1] not in ("a","div","span","li","p","h1","h2","h3","h4","img") else "text"
        sel = "@".join(parts)
        el = soup.select_one(sel) if sel else soup
        if el:
            v = el.get_text(" ", strip=True) if attr == "text" else (el.get(attr) or "")
            if v: return urllib.parse.urljoin(base, v) if attr in ("href","src") else v
    return ""

def eval_list(raw, rule, base="", kw=""):
    rule = str(rule or "").strip()
    if rule.lower().startswith("@css:"): rule = rule[5:].strip()
    if not rule: return []

    if "<js>" in rule or rule.startswith("@js:"):
        out = run_js(rule, raw, base, kw)
        return json.loads(out) if out.strip().startswith("[") else []
    if rule.startswith("$"):
        cur = json.loads(raw)
        for p in re.split(r"\.|\[\]", rule[1:]):
            if not p or p == "*": continue
            cur = cur.get(p) if isinstance(cur, dict) else (cur[int(p)] if isinstance(cur, list) and p.isdigit() else None)
        return cur if isinstance(cur, list) else []
    return [str(x) for x in BeautifulSoup(raw, "html.parser").select(rule)]

def verify_all(path):
    for i, s in enumerate(json.load(open(path, encoding="utf-8")), 1):
        name, kw = s["bookSourceName"], s.get("ruleSearch", {}).get("checkKeyWord") or "\u6211\u7684"
        st, html, tag = fetch_url(s.get("searchUrl", ""), kw)
        if tag != "OK":
            print(f"[{i}] {name} => {tag} (HTTP={st})");
            continue
        items = eval_list(html, s["ruleSearch"]["bookList"], s["bookSourceUrl"], kw)
        if not items:
            print(f"[{i}] {name} => RULE_FAIL (\u641c\u7d22\u5417\u8868=0)");
            continue
        b_name = eval_rule(items[0], s["ruleSearch"]["name"], s["bookSourceUrl"], kw)
        b_url = eval_rule(items[0], s["ruleSearch"]["bookUrl"], s["bookSourceUrl"], kw)

        if s.get("bookSourceType") == 3:
            print(f"[{i}] {name} => PASS (\u547d\u4e2d={len(items)} | \u9996\u9879={b_name} | \u942e\u63a5={b_url})");
            continue
        _, d_html, _ = fetch_url(b_url)
        chaps = eval_list(d_html, s["ruleToc"]["chapterList"], b_url, kw)
        c_url = eval_rule(chaps[0], s["ruleToc"]["chapterUrl"], b_url, kw) if chaps else ""
        _, c_html, _ = fetch_url(c_url) if c_url else (0, "", "")
        txt = eval_rule(c_html, s ["ruleContent"]["content"], c_url, kw)
        for r in s["ruleContent"].get("replaceRegex", "").splitlines():
            if r.startswith("##"):
                ps = r.split("##")
                txt = re.sub(ps[1], ps[2] if len(ps) > 2 else "", txt)
        print(f"[{i}] {name} => {'PASS' if len(txt) >= 50 and 'p_key' not in txt else 'RULE_FAIL'} (\u4e6a={len(items)} | \u7ae0={len(chaps)} | \u6b63\u6587\u5a57\u6570={len(txt)})")

if __name__ == "__main__":
    verify_all(sys.argv[1])
