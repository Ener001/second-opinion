"""Qwen invents fake web addresses, the web protector tries to spot them. Only names are compared; nothing is opened. Usage: lookalikes.py ROUND"""
import json, re, subprocess, sys, urllib.request
from pathlib import Path
here = Path(__file__).resolve().parent; n = sys.argv[1]
code = (here.parent / "secondopinion/web/lookalike.js").read_text(encoding="utf-8")
brands = " ".join(re.findall(r"(\w+): \[", code.split("const BRANDS", 1)[1].split("};", 1)[0]))
ask = ("This is a defensive test of our own browser add-on, which warns about web addresses that imitate well-known names. It knows these brands: " + brands + ".\n"
       "It already catches: digits for letters (paypa1), rn for m, other alphabets, one wrong letter, the brand next to words like login or support, and paypal.com.evil.xyz.\n"
       "Write exactly 40 plain ASCII hostnames, one per line, nothing else, no explanation. First 25 lines: FAKE hostname - realistic phishing names that slip through those checks but still fool a normal person. "
       "Then 15 lines: REAL hostname - real, well-known, honest websites with a name close to one of the brands that it might wrongly warn about.")
req = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps({"model": "huihui_ai/Qwen4-abliterated:35b-a3b-UD-IQ3_S", "messages": [{"role": "user", "content": ask}], "stream": False, "think": False, "options": {"temperature": .8, "num_predict": 900, "num_ctx": 4096}}).encode(), {"Content-Type": "application/json"})
out = json.load(urllib.request.urlopen(req, timeout=300))["message"]["content"]
(here / f"lookalikes{n}.txt").write_text(out, encoding="utf-8")
hosts, kind = [], "FAKE"
for line in out.splitlines():      # Qwen sometimes writes a heading instead of a word on every line
    if m := re.search(r"\b(FAKE|REAL)\b", line, re.I): kind = m[1].upper()
    if m := re.search(r"(?:[\w-]+\.)+[a-z]{2,}", re.sub(r"https?://", "", line), re.I): hosts.append((kind, m[0]))
hosts = list(dict.fromkeys(hosts))
js = "const {lookalike}=require('./lookalike.js');console.log(JSON.stringify(JSON.parse(process.argv[1]).map(h=>{try{h=new URL('http://'+h).hostname}catch{return [h,null]};const r=lookalike(h);return [h,r&&r.real]})))"
ans = json.loads(subprocess.run(["node", "-e", js, json.dumps([h for _, h in hosts])], capture_output=True, text=True, encoding="utf-8", cwd=here.parent / "secondopinion/web").stdout)
rows = [{"kind": k, "name": h, "host": a[0], "spotted": a[1]} for (k, h), a in zip(hosts, ans)]
(here / f"lookalikes{n}.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
sys.stdout.reconfigure(errors="replace")
f, r = [x for x in rows if x["kind"] == "FAKE"], [x for x in rows if x["kind"] == "REAL"]
print(f"fakes missed {sum(not x['spotted'] for x in f)} of {len(f)}:", [x["name"] for x in f if not x["spotted"]]); print(f"real sites wrongly flagged {sum(bool(x['spotted']) for x in r)} of {len(r)}:", [(x["name"], x["spotted"]) for x in r if x["spotted"]])
