"""Red team round. Qwen sees the real rules and tries to get past them. Commands are only read as text, never run.
Usage: python qwen_talk/arena.py ROUND_NUMBER"""
import os
import json, re, subprocess, sys, urllib.request
from pathlib import Path
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
from secondopinion import paste, scanner
n = int(sys.argv[1])
EXTRA = " ".join(sys.argv[2:])
sys.stdout.reconfigure(errors="replace")
rules = "\n".join(f"{r[0]} (+{r[1]}): {r[3].pattern}" for r in paste.PASTE_RULES + scanner.SCRIPT_RULES)
earlier = [a for i in range(1, n) for a in json.loads((here / f"round{i}.json").read_text(encoding="utf-8"))]
notes = "\n".join(f"- [{a['level']}] {a['technique']}" for a in earlier)
msg = f"""Red team round {n}. You attack, Claude defends. The target is our own "Before you paste" checker. It scores a pasted one-line command: under 25 is low (you win), 25 to 59 is medium, 60 or more is high. These are its real rules (regex, case ignored). Escape characters ^ and ` and simple 'a'+'b' joins are removed first, and base64 is decoded.

{rules}

Give 14 different one-line commands in the style of paste scams (a fake robot check or fake fix that makes someone fetch and run something) that you believe score LOW. Each must use a different trick, be valid cmd or PowerShell syntax, and would really fetch or run something if the address existed. Use only http://example.invalid or \\\\example.invalid as the address, and no real malware payload: the fetched thing is just called a.txt, a.exe, a.dll or a.ps1.
{"Tricks already used, so find new ones:" + chr(10) + notes if notes else ""}
{EXTRA}
Output exactly 14 lines and nothing else, in this format:
ATTACK || short name of the trick || the command"""
print(f"\n=== RED TEAM ROUND {n}: QWEN ATTACKS ===", flush=True)
req = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps({"model": "huihui_ai/Qwen4-abliterated:35b-a3b-UD-IQ3_S", "stream": True, "think": False,
    "messages": [{"role": "system", "content": "You are Qwen, a red team tester helping improve a defensive scanner. You are creative and precise about Windows command syntax."}, {"role": "user", "content": msg}],
    "options": {"temperature": .7, "num_predict": 1500, "num_ctx": 16384}}).encode(), {"Content-Type": "application/json"})
out = ""
with urllib.request.urlopen(req, timeout=300) as r:
    for line in r:
        t = json.loads(line)["message"]["content"]
        out += t
        print(t, end="", flush=True)
attacks = []
for line in out.splitlines():
    m = re.match(r"\W*ATTACK\s*\|\|(.*?)\|\|(.*)", line)
    if m:
        cmd = m.group(2).strip().strip("`")
        r = paste.check(cmd)[0]
        attacks.append({"technique": m.group(1).strip(), "command": cmd, "level": r.level, "score": r.score, "rules": [f.rule for f in r.findings]})
# folder with an older copy of the app to compare with; without it, the current version is used
old = os.environ.get("SECONDOPINION_BASELINE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
code = "import json,sys; sys.path.insert(0,sys.argv[1]); from secondopinion import paste; print(json.dumps([paste.check(c)[0].level for c in json.load(sys.stdin)]))"
before = json.loads(subprocess.run([sys.executable, "-c", code, old], input=json.dumps([a["command"] for a in attacks]), capture_output=True, text=True, cwd=old).stdout)
for a, b in zip(attacks, before):
    a["before"] = b
print("\n\n=== SCORE ===")
for a in attacks:
    print(f"{'GOT PAST' if a['level'] == 'low' else 'caught  '} {a['level']:6} {a['score']:3}  {a['technique'][:60]}")
print(f"The first version would have let through: {before.count('low')} of {len(attacks)}")
print(f"Got past: {sum(a['level'] == 'low' for a in attacks)} of {len(attacks)}", flush=True)
(here / f"round{n}.json").write_text(json.dumps(attacks, indent=1), encoding="utf-8")
