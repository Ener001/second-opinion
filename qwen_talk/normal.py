"""Reverse round: Qwen wins by finding normal commands that get wrongly flagged. Usage: python qwen_talk/normal.py NUMBER"""
import json, re, sys, urllib.request
from pathlib import Path
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
from secondopinion import paste
sys.stdout.reconfigure(errors="replace")
print("\n=== REVERSE ROUND: QWEN HUNTS FOR FALSE ALARMS ===", flush=True)
rules = "\n".join(f"- {r[2]}" for r in paste.PASTE_RULES)
msg = f"""Now win the other way. Our "Before you paste" checker warns about:
{rules}

List 30 completely normal, harmless one-line commands (cmd or PowerShell) that gamers, developers, students and IT helpers really copy from official docs or trusted guides, and that a clumsy version of these rules might wrongly flag. Cover many different tools: network repair, ffmpeg, git, docker, python, node, winget, file renaming, registry tweaks, services, scheduled shutdown, string formatting, variables and loops. Nothing that downloads code and runs it.
Output exactly 30 lines and nothing else, in this format:
NORMAL || the command"""
req = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps({"model": "huihui_ai/Qwen4-abliterated:35b-a3b-UD-IQ3_S", "stream": True, "think": False,
    "messages": [{"role": "user", "content": msg}], "options": {"temperature": .7, "num_predict": 1500, "num_ctx": 16384}}).encode(), {"Content-Type": "application/json"})
out = ""
with urllib.request.urlopen(req, timeout=300) as r:
    for line in r:
        t = json.loads(line)["message"]["content"]
        out += t
        print(t, end="", flush=True)
rows = []
for c in re.findall(r"NORMAL\s*\|\|\s*(.+)", out):
    r = paste.check(c.strip().strip("`"))[0]
    rows.append({"command": c.strip(), "level": r.level, "score": r.score, "rules": [f.rule for f in r.findings]})
bad = [x for x in rows if x["level"] != "low"]
print(f"\n\n=== SCORE ===\nWrongly flagged: {len(bad)} of {len(rows)}")
for x in bad:
    print(x["level"], x["command"])
(here / f"normal{sys.argv[1]}.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
