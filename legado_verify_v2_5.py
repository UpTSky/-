import sys, re, json, urllib.request, urllib.parse, ssl, subprocess
from bs4 import BeautifulSoup

CTX = ssl._create_unverified_context()
UA = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36"

def fetch_url(raw_url, kw="", base="", hdr=None):
    import os, glob
    raw = str(raw_url or "").replace("{{key}}", urllib.parse.quote(kw)).strip()
    idx = raw.find(",{")
    u_part, opt_str = (raw[:idx].strip(), raw[idx+1:].strip()) if idx > 0 else (raw, "")
    u = urllib.parse.urljoin(base, u_part)
    opt = json.loads(opt_str) if opt_str else {}
    if opt.get("webView"):
        d = urllib.parse.urlparse(u).netloc.replace("www.", "")
        fs = sorted(glob.glob(f"/sdcard/Download/mitm_cache/*{d}*.html"))
        if fs: return 200, open(fs[0], encoding="utf-8", errors="ignore").read(), "OK"
        return 200, "", "NEED_WEBVIEW_CACHE"
    if hdr: opt.setdefault("headers", {}).update(hdr)
    req = f"{u},{json.dumps(opt)}" if opt else u
    out = subprocess.check_output(["python3", "/sdcard/Download/ajax_bridge.py", req, base]).decode("utf-8", "ignore")
    return (200, out, "OK") if out.strip() else (0, "", "NET_ERR")

def run_js(code, res="", url="", kw=""):
    c = re.sub(r"^\s*(@js:|<js>)|</js>\s*$", "", str(code).strip(), flags=re.I).strip()
    ls = [x for x in c.splitlines() if x.strip()]
    if ls and ";" not in ls[-1].rstrip(";") and not ls[-1].strip().startswith(("var ","let ","const ","if","for","while","function","return ","}")):
        ls[-1] = "return " + ls[-1].strip()
    js = f"const cp=require('child_process');const result={json.dumps(res)};const baseUrl={json.dumps(url)};const java={{get:(k)=>k==='key'?{json.dumps(kw)}:'',base64Decode:(s)=>Buffer.from(String(s),'base64').toString('utf8'),ajax:(u)=>cp.execFileSync('/data/data/com.termux/files/usr/bin/python3',['/sdcard/Download/ajax_bridge.py',String(u),''],{{encoding:'utf8'}})}};const source={{getKey:()=>({json.dumps(kw)})}};const _o=(()=>{{{chr(10).join(ls)}}})();process.stdout.write(String(_o==null?'':_o));"
    return subprocess.check_output(["node", "-e", js], timeout=25).decode("utf-8", "ignore")

def eval_rule(data, rule, base="", kw=""):
    rule = str(rule or "").strip()
    if rule.lower().startswith("@css:"): rule = rule[5:].strip()
    if not rule: return ""
    if "<js>" in rule or rule.startswith("@js:"): return run_js(rule, data if isinstance(data, str) else json.dumps(data), base, kw)
    if isinstance(data, dict):
        cur = data
        for p in re.split(r"\.|\[|\]", rule.lstrip("$.")):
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
        for p in re.split(r"\.|\[|\]", rule[1:]):
            if not p or p == "*": continue
            cur = cur.get(p) if isinstance(cur, dict) else (cur[int(p)] if isinstance(cur, list) and p.isdigit() else None)
        return cur if isinstance(cur, list) else []
    return [str(x) for x in BeautifulSoup(raw, "html.parser").select(rule)]

def verify_all(path):
    for i, s in enumerate(json.load(open(path, encoding="utf-8")), 1):
        try:
            name, kw = s["bookSourceName"], s.get("ruleSearch", {}).get("checkKeyWord") or "我的"
            st, html, tag = fetch_url(s.get("searchUrl", ""), kw, s["bookSourceUrl"], json.loads(s.get("header") or "{}"))
            if tag != "OK": print(f"[{i}] {name} => {tag} (HTTP={st})"); continue
            items = eval_list(html, s["ruleSearch"]["bookList"], s["bookSourceUrl"], kw)
            if not items: print(f"[{i}] {name} => RULE_FAIL (搜索列表=0)"); continue
            b_name = eval_rule(items[0], s["ruleSearch"]["name"], s["bookSourceUrl"], kw)
            b_url = eval_rule(items[0], s["ruleSearch"]["bookUrl"], s["bookSourceUrl"], kw)
            if s.get("bookSourceType") == 3: print(f"[{i}] {name} => PASS (命中={len(items)} | 首项={b_name} | 链接={b_url})"); continue
            _, d_html, _ = fetch_url(b_url)
            chaps = eval_list(d_html, s["ruleToc"]["chapterList"], b_url, kw)
            c_url = eval_rule(chaps[0], s["ruleToc"]["chapterUrl"], b_url, kw) if chaps else ""
            _, c_html, _ = fetch_url(c_url) if c_url else (0, "", "")
            txt = eval_rule(c_html, s["ruleContent"]["content"], c_url, kw)
            for r in s["ruleContent"].get("replaceRegex", "").splitlines():
                if r.startswith("##"):
                    ps = r.split("##")
                    txt = re.sub(ps[1], ps[2] if len(ps) > 2 else "", txt)
            print(f"[{i}] {name} => {'PASS' if len(txt) >= 50 and 'p_key' not in txt else 'RULE_FAIL'} (书={len(items)} | 章={len(chaps)} | 正文字数={len(txt)})")
        except Exception as e:
            print(f'[{i}] {name} => ERR ({e})')
if __name__ == "__main__": verify_all(sys.argv[1])
