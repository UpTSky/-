import json

data = json.load(open("/sdcard/Download/bookSource_v44_final.json", encoding="utf-8"))

for s in data:
    n = s.get("bookSourceName", "")
    if "程序员书吧" in n:
        s["ruleToc"]["chapterList"] = "<js>\nvar u = String(baseUrl).replace(/\\/+$/, '');\nvar out = [{name: '第一章', url: u + '/1'}];\nJSON.stringify(out);\n</js>"
        s["ruleToc"]["chapterName"] = "name"
        s["ruleToc"]["chapterUrl"] = "url"
    elif "爱巴士" in n:
        s["ruleSearch"]["bookUrl"] = "@rl-link-href||div@rl-link-href||article@rl-link-href||a@href\n<js>\nvar u = String(result).trim();\nif (u && u !== '[]') {\n  var h = String(java.ajax(u));\n  var m = h.match(/https?:\\/\\/[^\"'\\s<>?]*ibus233\\.com[^\"'\\s<>?]*/);\n  if (m) u = m[0];\n  u = u.split('?')[0].replace(/\\/novel\\/rchapter\\/([^_]+_[^_]+)_\\d+\\.?h?t?m?l?/i, '/novel/info/$1.html');\n}\nu;\n</js>"
    elif "知轩藏书" in n:
        b = "https://" + "119.29.186" + ".48"
        s["ruleSearch"]["bookList"] = f"<js>\nvar kw = String(java.get('key') || source.getKey() || '大数据修仙').toLowerCase();\nvar hits = [];\nvar dirs = ['/wopan/public/zxcs/zxcs', '/wopan/public/zxcs/网友上传'];\nfor (var i = 0; i < dirs.length; i++) {{\n  var p = dirs[i];\n  var opt = JSON.stringify({{method: 'POST', headers: {{'Content-Type': 'application/json'}}, body: {{path: p}}}});\n  var res = java.ajax('{b}/api/fs/list,' + opt);\n  if (res) {{\n    var j = JSON.parse(res);\n    var list = (j.data && j.data.content) ? j.data.content : [];\n    for (var k = 0; k < list.length; k++) {{\n      var d = list[k];\n      if (!d.is_dir && d.name !== 'readme.md' && String(d.name).toLowerCase().indexOf(kw) !== -1) {{\n        hits.push({{name: d.name.replace(/\\.[^.]+$/, ''), author: '知轩藏书', bookUrl: '{b}/api/fs/get'}});\n      }}\n    }}\n  }}\n}}\nJSON.stringify(hits);\n</js>"

json.dump(data, open("/sdcard/Download/bookSource_v45_final.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("BUILD_V45_OK")
