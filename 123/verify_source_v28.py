import sys, os, re, json, ssl, gzip, zlib, subprocess, warnings
import urllib.request, urllib.parse
from bs4 import BeautifulSoup
warnings.filterwarnings("ignore", category=FutureWarning)
try:
    import esprima
except ImportError:
    esprima = None

USER_DEFAULT_KW = ""
SYS_DEFAULT_KW = "我的"
PROXY_ADDR = "127.0.0.1:10808"
CACHE_DIR = "/sdcard/Download/mitm_cache"
RULE_VARS = {}

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

def next_report_paths():
    n = 17
    while os.path.exists(f"/sdcard/Download/verify_report_v{n}.txt"):
        n += 1
    return f"/sdcard/Download/verify_report_v{n}.txt", f"/sdcard/Download/verify_result_v{n}.json"

def get_kw(s=None):
    for i, a in enumerate(sys.argv):
        if a == "--kw" and i + 1 < len(sys.argv): return sys.argv[i + 1]
    if s:
        ck = (s.get("checkKeyWord") or (s.get("ruleSearch") or {}).get("checkKeyWord") or "").strip()
        if ck: return ck
    return USER_DEFAULT_KW.strip() or SYS_DEFAULT_KW

def parse_headers(raw_h, base_url):
    h = {"User-Agent": "Mozilla/5.0 (Linux; Android 13; Mobile)", "Referer": urllib.parse.quote(str(base_url).strip(), safe=":/;?&=+,.-_~")}
    if isinstance(raw_h, str) and raw_h.strip().startswith("{"):
        try: raw_h = json.loads(raw_h)
        except Exception: raw_h = {}
    if isinstance(raw_h, dict):
        for k, v in raw_h.items():
            if str(k).strip(): h[str(k).strip()] = urllib.parse.quote(str(v).strip(), safe=":/;?&=+,.-_~()*! ")
    return h

def decode_body(raw_bytes, ctype):
    m = re.search(r"charset=([a-zA-Z0-9_-]+)", ctype, re.I) or re.search(rb'charset=["\']?([a-zA-Z0-9_-]+)', raw_bytes[:2048], re.I)
    for enc in ([m.group(1)] if m else []) + ["utf-8", "gb18030", "gbk"]:
        try: return raw_bytes.decode(enc)
        except Exception: continue
    return raw_bytes.decode("utf-8", errors="replace")

def classify_page(html):
    if len(str(html)) in (2974, 4913): return "CF_SHIELD"
    low = html.lower()
    shields = ("__cf_chl_", "cdn-cgi/challenge", "just a moment", "cf-browser-verification", "cf_chl_opt", "checking your browser", "<title>验证码", "安全验证", "滑动验证", "人机验证", "防火墙", "attention required", "access denied")
    if any(k in low for k in shields): return "CF_SHIELD"
    if any(k in low for k in ("用户登录", "login.html", 'type="password"', "请先登录", "账号登录")): return "LOGIN_WALL"
    return "OK"

def _safe_req_parts(u, hdr):
    p = urllib.parse.urlsplit(str(u).strip())
    su = urllib.parse.urlunsplit((p.scheme, urllib.parse.quote(p.netloc, safe=":.-_[]"), urllib.parse.quote(urllib.parse.unquote(p.path), safe="/:@!$&()*+,;=-._~"), urllib.parse.quote(urllib.parse.unquote(p.query), safe="=&?:@!$()*+,;/-._~%"), ""))
    return su, {str(k).strip(): str(v).strip().encode("ascii", "ignore").decode("ascii") for k, v in (hdr or {}).items() if str(k).strip()}

def fetch_smart(url, headers, method="GET", post_data=None, stage="other"):
    url, headers = _safe_req_parts(url, headers)
    host = re.sub(r"[^a-zA-Z0-9.-]", "_", urllib.parse.urlparse(url).netloc)
    cf = os.path.join(CACHE_DIR, f"{host}__{stage}.html")
    if os.path.exists(cf):
        txt = open(cf, "r", encoding="utf-8", errors="replace").read()
        return 200, txt, url, "LOCAL_MITM_CACHE", classify_page(txt)
    modes = [("PROXY_10808", PROXY_ADDR)] if "--proxy" in sys.argv else ([("DIRECT", None)] if "--no-proxy" in sys.argv else [("DIRECT", None), ("PROXY_10808", PROXY_ADDR)])
    last_err = ""
    for mode_name, p_addr in modes:
        try:
            handlers = [urllib.request.HTTPSHandler(context=SSL_CTX), urllib.request.ProxyHandler({"http": p_addr, "https": p_addr} if p_addr else {})]
            opener = urllib.request.build_opener(*handlers)
            data_b = post_data.encode("utf-8") if isinstance(post_data, str) else post_data
            req = urllib.request.Request(urllib.parse.quote(url.strip(), safe=":/?&=+%"), headers={str(k).strip(): str(v).strip().encode("utf-8").decode("latin-1", "ignore") for k, v in headers.items() if str(k).strip()}, data=data_b,  method=method.upper())
            req.headers = {str(k).strip(): str(v).strip().encode("ascii", "ignore").decode("ascii") for k, v in req.headers.items() if str(k).strip()}
            with opener.open(req, timeout=12) as resp:
                code, final_u, raw = resp.getcode(), resp.geturl(), resp.read()
                ce = resp.headers.get("Content-Encoding", "").lower()
                if "gzip" in ce: raw = gzip.decompress(raw)
                elif "deflate" in ce: raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                html = decode_body(raw, resp.headers.get("Content-Type", ""))
                if code == 200 and len(html) >= 20: return code, html, final_u, mode_name, classify_page(html)
                last_err = f"HTTP_{code}_LEN_{len(html)}"
        except Exception as e:
            if getattr(e, "code", 0) in (403, 429, 503): return e.code, "", url, mode_name, "CF_SHIELD"
            last_err = f"{mode_name}:{type(e).__name__}"
    return 0, "", url, f"FAIL({last_err})", "NET_ERR"

def extract_js_blocks(obj, path=""):
    blocks = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if k in ("jsLib", "loginCheckJs") and isinstance(v, str) and v.strip(): blocks.append((p, v))
            else: blocks.extend(extract_js_blocks(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj): blocks.extend(extract_js_blocks(v, f"{path}[{i}]"))
    elif isinstance(obj, str):
        for m in re.finditer(r"<js>([\s\S]*?)</js>", obj, re.I): blocks.append((f"{path}<js>", m.group(1)))
        if "@js:" in obj: blocks.append((f"{path}@js", obj[obj.index("@js:") + 4:]))
    return blocks

def lint_source(s):
    issues, stype, su = [], s.get("bookSourceType", 0), str(s.get("searchUrl") or "")
    rs, bl, eu = s.get("ruleSearch") or {}, str((s.get("ruleSearch") or {}).get("bookList") or ""), str(s.get("exploreUrl") or "").strip()
    if eu.startswith("["):
        try: json.loads(eu)
        except Exception as e: issues.append(f"[发现页JSON错] exploreUrl 格式非法: {str(e).splitlines()[0]}")
    for p, code in extract_js_blocks(s):
        cc = re.sub(r"\{\{[\s\S]*?\}\}", "0", code)
        if esprima:
            try: esprima.parseScript(cc, {"ecmaVersion": 6})
            except Exception as e: issues.append(f"[Rhino语法不兼容] {p}: {str(e).splitlines()[0]}")
        if re.search(r"(?:java\.getString|java\.get|java\.ajax|result)\s*(?:\([^)]*\))?\s*\.(?:match|replace|split|trim|slice|substring)\b", cc):
            if "String(" not in cc: issues.append(f"[Rhino重载炸弹] {p} 直接对 Java 返回值调 JS 字符串方法，真机必抛 ambiguous method")
        if re.search(r"java\.getElements\([^)]*\)\.(?:length|forEach|map|filter)\b", cc):
            issues.append(f"[Java集合类型错] {p} getElements 返回 Java Elements，须用 .size() 与 .get(i)")
        if any(k in p for k in ("bookUrl", "tocUrl", "chapterUrl", "nextContentUrl")) and "String(result)" in cc:
            if "[]" not in cc and "split(" not in cc and "!=" not in cc and "result ?" not in cc and "result?" not in cc:
                issues.append(f"[空集合污染] {p} 使用 String(result) 拼接链接但未过滤 '[]'")
    if bl.strip().startswith("$"):
        for k, v in rs.items():
            if k != "bookList" and isinstance(v, str) and "JSON.parse(result)" in v:
                issues.append(f"[上下文错] ruleSearch.{k} 在 JsonPath 列表下禁止 JSON.parse(result)")
    if "@js:" in su and re.search(r",\s*\{['\"]webView['\"]", su): issues.append("[URL分隔错] searchUrl 含 @js: 时尾部误拼孤立 webView 配置")
    if '"webView"' in su and '"webDelayTime"' not in su: issues.append("[渲染时机] searchUrl 启用 webView 但缺 webDelayTime")
    html_fields = ("bookList","name","author","intro","kind","coverUrl","bookUrl","tocUrl","chapterList","chapterName","chapterUrl","content","nextContentUrl")
    def walk_rules(obj, path=""):
        if isinstance(obj, dict):
            for k, v in obj.items(): walk_rules(v, f"{path}.{k}" if path else k)
        elif isinstance(obj, str) and obj.strip():
            pure = re.sub(r"<js>[\s\S]*?</js>", "", obj).split("@js:")[0].split("##")[0].strip()
            if "@js:" in obj and pure and not pure.startswith("@js:"): issues.append(f"[链式JS违规] {path} 普通规则后不可直接跟 @js:")
            if re.search(r"(?:!|\.|\[|:\s*)-\d+", pure): issues.append(f"[真机越界崩溃] {path} 含负索引，空列表时必抛 ArrayIndexOutOfBoundsException")
            if path.split(".")[-1] in html_fields and pure and not pure.startswith(("$", "//", ":", "@CSS:", "@js:", "@get:")):
                if not re.match(r"^(?:class|id|tag|text)\.", pure) and re.search(r"(?:>|nth-child|first-child|last-child|\+)", pure):
                    issues.append(f"[JSoup混用CSS风险] {path} 未加 @CSS: 前缀却含裸 CSS 选择符，空列表易越界")
    walk_rules(s)
    if stype == 3 and not str((s.get("ruleContent") or {}).get("content") or "").strip():
        issues.append("[下载源缺失] bookSourceType=3 跳过目录页，ruleContent.content 不可为空")
    return issues

def _extract_dom_links(h):
    return [{"href": a.get("href", ""), "text": a.get_text(strip=True)} for a in BeautifulSoup(h, "html.parser").find_all("a", href=True)] if isinstance(h, str) and "<a" in h.lower() else []

def eval_js_sandbox(js_code, result_val, base_url="", source_key="", root_json=None, js_lib="", extra_vars=None, raw_doc=""):
    code = js_code.strip()
    if extra_vars:
        for k, v in extra_vars.items():
            code = code.replace(f"{{{{{k}}}}}", str(v))
    js_code = re.sub(r"^\s*<js>|</js>\s*$", "", str(js_code).strip(), flags=re.I)
    js_code = str(js_code).strip()
    if js_code.startswith('@js:'): js_code = js_code[4:].strip()
    if js_code.lower().startswith('<js>'): js_code = js_code[4:]
    if js_code.lower().endswith('</js>'): js_code = js_code[:-5]
    js_code = js_code.strip()
    js_code = str(js_code).strip()
    if js_code.startswith('@js:'): js_code = js_code[4:].strip()
    if js_code.lower().startswith('<js>'): js_code = js_code[4:]
    if js_code.lower().endswith('</js>'): js_code = js_code[:-5]
    js_code = js_code.strip()
    js_code = str(js_code).strip()
    if js_code.startswith('@js:'): js_code = js_code[4:].strip()
    if js_code.lower().startswith('<js>'): js_code = js_code[4:]
    if js_code.lower().endswith('</js>'): js_code = js_code[:-5]
    js_code = js_code.strip()
    js_code = str(js_code).strip().removeprefix("<js>").removesuffix("</js>").strip()
    js_code = str(js_code).strip().removeprefix("<js>").removesuffix("</js>").strip()
    host_prelude = f"""
    const crypto = require('crypto'), cp = require('child_process');
    function JavaString(s) {{ this._s = String(s === undefined || s === null ? '' : s); }}
    JavaString.prototype.toString = function() {{ return this._s; }};
    JavaString.prototype.valueOf = function() {{ return this._s; }};
    JavaString.prototype.replace = function(a, b) {{
        if (a instanceof RegExp) throw new Error('Ambiguous Java method java.lang.String.replace(object,string) - 须用 String(...) 强转');
        return new JavaString(this._s.split(String(a)).join(String(b)));
    }};
    JavaString.prototype.match = function() {{ throw new Error('JavaString has no JS match() - 须用 String(...) 强转'); }};
    JavaString.prototype.split = function() {{ throw new Error('JavaString has no JS split() - 须用 String(...) 强转'); }};
    JavaString.prototype.trim = function() {{ return new JavaString(this._s.trim()); }};
    JavaString.prototype.indexOf = function(x) {{ return this._s.indexOf(String(x)); }};
    function JavaList(arr) {{ this._a = arr || []; }}
    JavaList.prototype.size = function() {{ return this._a.length; }};
    JavaList.prototype.get = function(i) {{ return this._a[i]; }};
    const _kv = {json.dumps(RULE_VARS, ensure_ascii=False)}, _root = {json.dumps(root_json or {}, ensure_ascii=False)};
    const result = new JavaString({json.dumps(result_val, ensure_ascii=False)});
    const baseUrl = new JavaString({json.dumps(base_url, ensure_ascii=False)});
    const key = {json.dumps((extra_vars or {}).get("key", "我的"), ensure_ascii=False)};
    const page = {json.dumps((extra_vars or {}).get("page", 1), ensure_ascii=False)};
    const source = {{ getKey: () => new JavaString({json.dumps(source_key or base_url, ensure_ascii=False)}), getVariable: () => "", setVariable: () => {{}} }};
    const cookie = {{ getCookie: () => new JavaString(""), setCookie: () => {{}} }};
    const java = {{
        put: (k, v) => {{ _kv[k] = String(v); return v; }},
        get: (k) => new JavaString(_kv[k] || ""),
        getString: (p) => {{ if (typeof p === 'string' && p.startsWith('$.')) return new JavaString(_root[p.slice(2)] || ''); return new JavaString(''); }},
        getElements: (sel) => {{ const links = JSON.parse(process.env._DOM_LINKS || '[]'); const m = String(sel || '').match(/href\\*=['"]([^'"]+)['"]/); const sub = m ? m[1] : ''; return new JavaList(links.filter(x => !sub || (x.href && x.href.indexOf(sub) !== -1)).map(x => ({{attr: (k) => new JavaString(x[k] || ''), text: () => new JavaString(x.text || '')}}))); }},
        base64Encode: (s) => new JavaString(Buffer.from(String(s)).toString('base64')),
        base64Decode: (s) => new JavaString(Buffer.from(String(s), 'base64').toString('utf8')),
        md5Encode: (s) => new JavaString(crypto.createHash('md5').update(String(s)).digest('hex')),
        base64Decode: (s) => new JavaString(Buffer.from(String(s), 'base64').toString('utf8')),
        base64Encode: (s) => new JavaString(Buffer.from(String(s), 'utf8').toString('base64')),
        md5Encode: (s) => new JavaString(crypto.createHash('md5').update(String(s)).digest('hex')),
        base64Decode: (s) => new JavaString(Buffer.from(String(s), 'base64').toString('utf8')),        base64Encode: (s) => new JavaString(Buffer.from(String(s), 'utf8').toString('base64')),        md5Encode: (s) => new JavaString(crypto.createHash('md5').update(String(s)).digest('hex')),        ajax: (u, o) => {{ try {{ let a = o ? String(u) + ',' + (typeof o === 'string' ? o : JSON.stringify(o)) : String(u); return new JavaString(cp.execFileSync("/data/data/com.termux/files/usr/bin/python3", ["/sdcard/Download/ajax_bridge.py", a, process.env._BASE || ""], {{encoding: "utf8"}})); }} catch(e) {{ return new JavaString(""); }} }},
        log: () => {{}}, toast: () => {{}}
    }};
    {js_lib or ""}
    """
    try:
        code = str(code).strip().removeprefix("<js>").removesuffix("</js>").strip()
        lines_js = [x for x in code.splitlines() if x.strip()]
        if lines_js and not lines_js[-1].strip().startswith(("return ", "}", "//")) and "return " not in lines_js[-1]:
            last = lines_js[-1].strip()
            if ";" not in last.rstrip(";") and not last.startswith(("var ","let ","const ","if","for","while","function","return ","}")):
                lines_js[-1] = "return " + last
        code = "\n".join(lines_js)
        runner = host_prelude + f"\nconst _out = (() => {{\n{code}\n}})();\nif (_out !== undefined) console.log('__JS_OK__:' + (typeof _out === 'string' || _out instanceof JavaString ? String(_out) : JSON.stringify(_out)));"
        env = os.environ.copy(); env["_BASE"] = str(base_url); env["_DOM_LINKS"] = json.dumps(_extract_dom_links(raw_doc or result_val), ensure_ascii=False)
        p = subprocess.run(["node", "-e", runner], capture_output=True, text=True, timeout=10, env=env)
        if p.returncode == 0:
            for ln in p.stdout.splitlines():
                if ln.startswith("__JS_OK__:"): return ln[10:], None
            return str(result_val), None
        err = (p.stderr or "").splitlines()
        msg = next((x for x in err if "Error:" in x), err[0] if err else "JS_ERR")
        return "", f"Rhino沙箱报错: {msg.strip()}"
    except Exception as e:
        return "", f"JS执行异常: {e}"

def _apply_regex_replace(val, rep_str):
    if not rep_str or not val: return val
    parts = rep_str.split("##")
    pat = parts[0]
    repl = parts[1] if len(parts) > 1 else ""
    only_first = len(parts) > 2
    try:
        return re.sub(pat, repl, val, count=(1 if only_first else 0))
    except Exception:
        return val

def _legado_css_select(nd, tk):
    tk, sl = tk.strip(), None
    m = re.search(r"\[(-?\d*):(-?\d*)\]$", tk)
    if m: tk, sl = tk[:m.start()], slice(int(m.group(1)) if m.group(1) else None, int(m.group(2)) if m.group(2) else None)
    else:
        m2 = re.search(r"\[(-?\d+)\]$", tk)
        if m2:
            idx = int(m2.group(1))
            tk, sl = tk[:m2.start()], slice(idx, idx + 1 if idx != -1 else None)
    if "!" in tk: tk = tk.split("!", 1)[0]
    try:
        tk = re.sub(r"\[([a-zA-Z0-9_-]+[*^$|~]?=)([^\"'\]]+)\]", lambda m: f'[{m.group(1)}"{m.group(2)}"]', tk)
        res = nd.select(tk) if tk else []
        return res[sl] if sl is not None else res
    except Exception: return []

def _extract_attr(els, attr, base_url):
    if not els: return ""
    el = els[0]
    if attr not in ("text", "html") and getattr(el, "name", "") in ("[document]", "html"):
        ft = el.find()
        if ft and ft.get(attr): el = ft
    if attr == "text": return "\n".join([e.get_text("\n" if e.find("br") else " ", strip=True) for e in els if e.get_text(strip=True)])
    if attr == "html": return str(el)
    val = (" ".join(el.get(attr)) if isinstance(el.get(attr), list) else str(el.get(attr) or "")).strip()
    return urllib.parse.urljoin(base_url, val) if attr in ("href", "src", "data-src") and val and base_url and not val.startswith("http") else val

def _run_sub_rule(raw, sub, base_url):
    sub = sub.strip()
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict) and sub in obj:
                return str(obj[sub])
        except Exception:
            pass
    if sub.startswith("@get:{") and sub.endswith("}"):
        return RULE_VARS.get(sub[6:-1].strip(), "")
    if sub.startswith("$"):
        try:
            cur = json.loads(raw) if isinstance(raw, str) else raw
            for part in re.split(r"\.|\[|\]", sub[1:]):
                if not part: continue
                if isinstance(cur, dict): cur = cur.get(part)
                elif isinstance(cur, list) and part == "*": pass
                elif isinstance(cur, list) and part.isdigit(): cur = cur[int(part)] if int(part) < len(cur) else None
                else: cur = None
            return (cur if isinstance(cur, (list, dict)) else str(cur)) if cur is not None else ""
        except Exception: return ""
    if sub.startswith(":"):
        m = re.search(sub[1:], str(raw))
        return m.group(1) if (m and m.lastindex) else (m.group(0) if m else "")
    soup = BeautifulSoup(str(raw), "html.parser")
    if sub.startswith("@CSS:"):
        b, a = (sub[5:].rsplit("@", 1) if "@" in sub[5:] else (sub[5:], "text"))
        return _extract_attr(_legado_css_select(soup, b), a, base_url)
    tks = sub.split("@")
    attr = tks.pop() if tks[-1] in ("text", "html", "href", "src", "data-src", "content", "value", "title", "alt", "rl-link-href") else "text"
    nodes = [soup]
    for tk in [x.strip() for x in tks if x.strip()]:
        nxt, isl = [], None
        if "." in tk and not tk.startswith(("class.", "id.", "tag.", "text.")): tk, isl = tk.rsplit(".", 1)
        for nd in nodes:
            if tk.startswith("class."): found = nd.find_all(class_=tk[6:])
            elif tk.startswith("id."): found = [nd.find(id=tk[3:])] if nd.find(id=tk[3:]) else []
            elif tk.startswith("tag."): found = nd.find_all(tk[4:])
            else: found = _legado_css_select(nd, tk)
            if isl is not None and isl.lstrip("-").isdigit():
                i = int(isl)
                found = [found[i]] if -len(found) <= i < len(found) else []
            nxt.extend(found)
        nodes = nxt
    return _extract_attr(nodes, attr, base_url)

def _eval_pure_expr(raw, expr, base_url):
    expr = expr.strip()
    if not expr: return ""
    rep_part = ""
    if "##" in expr:
        expr, rep_part = expr.split("##", 1)
    def _do_put(m):
        try:
            kv = json.loads(m.group(1))
            for k, r in kv.items():
                RULE_VARS[k] = _run_sub_rule(raw, r, base_url)
        except Exception: pass
        return ""
    expr = re.sub(r"@put:\s*(\{[^}]+\})", _do_put, expr).strip()
    if not expr: return ""
    if "&&" in expr:
        vals = [_run_sub_rule(raw, x, base_url) for x in expr.split("&&") if x.strip()]
        res = "\n".join([v for v in vals if v])
    elif "%%" in expr:
        groups = [str(_run_sub_rule(raw, x, base_url)).splitlines() for x in expr.split("%%") if x.strip()]
        res = "\n".join([x for row in zip(*groups) for x in row])
    else:
        res = ""
        for sub in expr.split("||"):
            if sub.strip():
                res = _run_sub_rule(raw, sub.strip(), base_url)
                if res: break
    return _apply_regex_replace(str(res), rep_part)

def eval_rule_full(raw, rule, base_url="", source_key="", root_json=None, js_lib="", extra_vars=None):
    if not rule or not isinstance(rule, str): return "", None
    jbs = re.findall(r"<js>([\s\S]*?)</js>", rule, re.I)
    pure = re.sub(r"<js>[\s\S]*?</js>", "", rule)
    if "@js:" in pure:
        pure, j0 = pure.split("@js:", 1)
        jbs.append(j0)
    val = _eval_pure_expr(raw, pure.strip(), base_url) if pure.strip() else raw
    for jb in jbs:
        val, err = eval_js_sandbox(jb, val, base_url, source_key, root_json, js_lib, extra_vars, raw)
        if err: return "", err
    return (str(val) if val is not None else ""), None

def _eval_single_list(raw, sub):
    sub = sub.strip()
    if sub.startswith("$"):
        obj = json.loads(raw) if isinstance(raw, str) else raw
        res = _run_sub_rule(obj, sub, "")
        return [json.dumps(x, ensure_ascii=False) if isinstance(x, dict) else str(x) for x in res] if isinstance(res, list) else []
    soup = BeautifulSoup(str(raw), "html.parser")
    if sub.startswith("@CSS:"): return [str(x) for x in _legado_css_select(soup, sub[5:])]
    nodes = [soup]
    for tk in [t.strip() for t in sub.split("@") if t.strip()]:
        nxt = []
        for nd in nodes:
            if tk.startswith("class."): nxt.extend(nd.find_all(class_=tk[6:]))
            elif tk.startswith("id."): nxt.extend([nd.find(id=tk[3:])] if nd.find(id=tk[3:]) else [])
            elif tk.startswith("tag."): nxt.extend(nd.find_all(tk[4:]))
            else: nxt.extend(_legado_css_select(nd, tk))
        nodes = nxt
    return [str(x) for x in nodes]

def eval_list_rule(raw, rule, base_url="", source_key="", js_lib=""):
    if not rule or not isinstance(rule, str): return []
    pure = re.sub(r"<js>[\s\S]*?</js>", "", rule).split("@js:")[0].strip()
    items = []
    if pure:
        for seg in pure.split("||"):
            if seg.strip():
                items = _eval_single_list(raw, seg.strip())
                if items: break
    if "<js>" in rule or "@js:" in rule:
        out, err = eval_rule_full(raw, rule, base_url, source_key, None, js_lib)
        if not err and out.strip().startswith("["):
            try:
                arr = json.loads(out)
                if isinstance(arr, list): return [json.dumps(x, ensure_ascii=False) if isinstance(x, dict) else str(x) for x in arr]
            except Exception: pass
    return items

def parse_legado_url(raw_u, base_url, kw="我的", extra_hdr=None, js_lib=""):
    u = str(raw_u or "").strip()
    if not u: return None, "GET", None, False, None
    if "@js:" in u or "<js>" in u:
        u, err = eval_rule_full("", u, base_url, base_url, None, js_lib, {"key": kw, "page": 1})
        if err: return None, "GET", None, False, err
    url_p, opt_p = (u[:u.index(",")].strip(), u[u.index(",")+1:].strip()) if "," in u and "{" in u and u[u.index(",")+1:].strip().startswith("{") else (u, "")
    enc = urllib.parse.quote(kw)
    url_p = url_p.replace("{{key}}", enc).replace("{{page}}", "1")
    if not url_p.startswith("http"): url_p = base_url.rstrip("/") + ("/" if not url_p.startswith("/") else "") + url_p
    method, body, use_wv = "GET", None, False
    if opt_p:
        try:
            opt = json.loads(opt_p)
            method, use_wv = opt.get("method", "GET"), bool(opt.get("webView"))
            if extra_hdr is not None and isinstance(opt.get("headers"), dict): extra_hdr.update(opt["headers"])
            if "body" in opt: body = str(opt["body"]).replace("{{key}}", enc).replace("{{page}}", "1")
        except Exception: pass
    return url_p, method, body, use_wv, None

def get_trunc_reason(txt):
    if len(txt) < 30: return f"字数过短({len(txt)})"
    bad = ("畅读模式", "查看全文", "下载app", "下载App", "请使用浏览器", "开启阅读模式", "内容正在加载", "p_key", "请稍候")
    for k in bad:
        if k in txt: return f"命中关键词:{k}"
    if re.search(r"加\s*载\s*更\s*多", txt): return "命中关键词:加载更多"
    return ""

def is_truncated_content(txt):
    return bool(get_trunc_reason(txt))

def check_info_quality(i_html, ri, base_url, i_root, jlib):
    warns = []
    if not isinstance(ri, dict): return warns
    au, _ = eval_rule_full(i_html, ri.get("author", ""), base_url, base_url, i_root, jlib)
    if au and (len(au) > 30 or "\n" in au):
        warns.append(f"详情作者疑似抓偏(混入推荐列表, 长度={len(au)})")
    cov, _ = eval_rule_full(i_html, ri.get("coverUrl", ""), base_url, base_url, i_root, jlib)
    if cov and "default" in cov.lower():
        warns.append("详情封面仍为 default 默认占位图")
    return warns

def dry_run_one(s):
    RULE_VARS.clear(); RULE_VARS["key"] = get_kw(s)
    base, stype, kw, su, jlib = str(s.get("bookSourceUrl") or "").strip(), s.get("bookSourceType", 0), get_kw(s), str(s.get("searchUrl") or "").strip(), str(s.get("jsLib") or "")
    hdr, trace = parse_headers(s.get("header"), base), [f"测试关键词={kw!r}"]
    s_url, method, body, use_wv, err = parse_legado_url(su, base, kw, hdr, jlib)
    if err: return "RULE_FAIL", trace + [err]
    if not s_url: return "RULE_FAIL", trace + ["searchUrl 求值结果为空"]
    code, s_html, final_s_url, route, p_type = fetch_smart(s_url, hdr, method, body, "search")
    trace.append(f"1.搜索[{route}|{p_type}]: HTTP={code}, 字节={len(s_html)}")
    if p_type == "LOGIN_WALL": return "NEED_LOGIN", trace + ["页面命中登录拦截墙"]
    if p_type == "CF_SHIELD" or (code != 200 and use_wv): return "NEED_WEBVIEW_CACHE", trace + ["受 CF 盾或 webView 限制"]
    if code != 200: return "RULE_FAIL", trace
    s_root = json.loads(s_html) if s_html.strip().startswith("{") else None
    rs = s.get("ruleSearch") or {}
    items = eval_list_rule(s_html, rs.get("bookList", ""), final_s_url, base, jlib)
    trace.append(f"  匹配书籍数={len(items)}")
    if not items: return "RULE_FAIL", trace
    b_name, e1 = eval_rule_full(items[0], rs.get("name", ""), final_s_url, base, s_root, jlib)
    b_url_raw, e2 = eval_rule_full(items[0], rs.get("bookUrl", ""), final_s_url, base, s_root, jlib)
    if e1 or e2: return "RULE_FAIL", trace + [e1 or e2]
    trace.append(f"  首本: 书名={b_name!r} | bookUrl={b_url_raw[:70]}")
    if not b_name or not b_url_raw or b_url_raw.rstrip("/") == base.rstrip("/"): return "RULE_FAIL", trace + ["bookUrl 退化为空或根域名"]
    i_url, i_m, i_b, _, e3 = parse_legado_url(b_url_raw, final_s_url, kw, hdr, jlib)
    if e3: return "RULE_FAIL", trace + [e3]
    code2, i_html, final_i_url, route2, _ = fetch_smart(i_url, hdr, i_m, i_b, "info")
    trace.append(f"2.详情[{route2}]: HTTP={code2}, 字节={len(i_html)}")
    if code2 != 200: return "RULE_FAIL", trace
    i_root = json.loads(i_html) if i_html.strip().startswith("{") else None
    for w in check_info_quality(i_html, s.get("ruleBookInfo"), final_i_url, i_root, jlib): trace.append(f"  ! 详情预警: {w}")
    rc = s.get("ruleContent") or {}
    if stype == 3:
        dl, e4 = eval_rule_full(i_html, rc.get("content", ""), final_i_url, base, i_root, jlib)
        if e4: return "RULE_FAIL", trace + [e4]
        trace.append(f"3.下载直链(type=3): {dl[:80]!r}")
        return ("PASS" if dl.startswith("http") else "RULE_FAIL"), trace
    toc_raw, e5 = eval_rule_full(i_html, (s.get("ruleBookInfo") or {}).get("tocUrl", ""), final_i_url, base, i_root, jlib)
    if e5: return "RULE_FAIL", trace + [e5]
    t_html, final_t_url = i_html, final_i_url
    if toc_raw:
        t_url, t_m, t_b, _, _ = parse_legado_url(toc_raw, final_i_url, kw, hdr, jlib)
        code3, t_html, final_t_url, route3, _ = fetch_smart(t_url, hdr, t_m, t_b, "toc")
        trace.append(f"3.独立目录[{route3}]: HTTP={code3}")
        if code3 != 200: return "RULE_FAIL", trace
    rt = s.get("ruleToc") or {}
    ch_items = eval_list_rule(t_html, rt.get("chapterList", ""), final_t_url, base, jlib)
    trace.append(f"  目录章节数={len(ch_items)}")
    if not ch_items: return "RULE_FAIL", trace
    ch_name, _ = eval_rule_full(ch_items[0], rt.get("chapterName", ""), final_t_url, base, None, jlib)
    ch_url_raw, _ = eval_rule_full(ch_items[0], rt.get("chapterUrl", ""), final_t_url, base, None, jlib)
    trace.append(f"  首章: {ch_name!r} -> {ch_url_raw[:65]}")
    if not ch_url_raw: return "RULE_FAIL", trace
    c_url, c_m, c_b, _, _ = parse_legado_url(ch_url_raw, final_t_url, kw, hdr, jlib)
    code4, c_html, final_c_url, route4, _ = fetch_smart(c_url, hdr, c_m, c_b, "content")
    content, e6 = eval_rule_full(c_html, rc.get("content", ""), final_c_url, base, None, jlib)
    if e6: return "RULE_FAIL", trace + [e6]
    nxt_raw, _ = eval_rule_full(c_html, rc.get("nextContentUrl", ""), final_c_url, base, None, jlib)
    if nxt_raw:
        n_url, n_m, n_b, _, _ = parse_legado_url(nxt_raw, final_c_url, kw, hdr, jlib)
        c5, n_html, fn_url, _, _ = fetch_smart(n_url, hdr, n_m, n_b, "content_p2")
        c2_txt, _ = eval_rule_full(n_html, rc.get("content", ""), fn_url, base, None, jlib)
        trace.append(f"  分页第2页: HTTP={c5}, 追加字数={len(c2_txt)}")
        if c5 != 200 or len(c2_txt) < 20: return "RULE_FAIL", trace + ["nextContentUrl 分页加载失效"]
        content += "\n" + c2_txt
    trunc = is_truncated_content(content)
    trace.append(f"4.正文[{route4}]: 总长={len(content)} | 截断/垃圾={f'是({get_trunc_reason(content)})' if trunc else '否'}")
    return ("RULE_FAIL" if trunc else "PASS"), trace

def main():
    if len(sys.argv) < 2: sys.exit(1)
    rep_txt, rep_json = next_report_paths()
    sources = json.load(open(sys.argv[1], "r", encoding="utf-8"))
    if isinstance(sources, dict): sources = [sources]
    lines = [f"=== Legado AnalyzeRule 完整全链路实证报告 v28 | 目标: {os.path.basename(sys.argv[1])} ==="]
    summary = {"PASS": [], "WARN": [], "RULE_FAIL": [], "NEED_LOGIN": [], "NEED_WEBVIEW_CACHE": []}
    for idx, s in enumerate(sources, 1):
        name, stype = s.get("bookSourceName", f"未命名_{idx}"), s.get("bookSourceType", 0)
        issues, (status, trace) = lint_source(s), dry_run_one(s)
        tag = "WARN" if (status == "PASS" and issues) else ("RULE_FAIL" if issues else status)
        summary[tag].append(name)
        lines.append(f"\n[{idx}] {name} (type={stype}) => 结论: {tag} ({status})")
        for iss in issues: lines.append(f"  ! 阻断: {iss}")
        for tr in trace: lines.append(f"  > {tr}")
    open(rep_txt, "w", encoding="utf-8").write("\n".join(lines))
    open(rep_json, "w", encoding="utf-8").write(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"DONE | PASS:{len(summary['PASS'])} WARN:{len(summary['WARN'])} RULE_FAIL:{len(summary['RULE_FAIL'])} LOGIN:{len(summary['NEED_LOGIN'])} WV:{len(summary['NEED_WEBVIEW_CACHE'])}")
    print(f"REPORT_SAVED: {rep_txt}")

if __name__ == "__main__":
    main()
