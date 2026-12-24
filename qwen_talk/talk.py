"""Claude and Qwen talk. Claude's next message is in next.txt; the whole conversation is kept in conversation.md."""
import json, sys, urllib.request
from pathlib import Path
here = Path(__file__).parent
log = here / "history.json"
h = json.loads(log.read_text(encoding="utf-8")) if log.exists() else [{"role": "system", "content":
    "You are Qwen, a senior malware-detection engineer working as an equal with Claude on Second Opinion, a defensive Windows file scanner. "
    "Be specific, disagree when you have a reason, admit uncertainty, and never invent test results. Describe indicators only, never write working malware. "
    "Keep each reply under 350 words and end with exactly one question for Claude."}]
msg = (here / "next.txt").read_text(encoding="utf-8").strip()
h.append({"role": "user", "content": msg})
sys.stdout.reconfigure(errors="replace")
print("\n=== CLAUDE ===\n" + msg + "\n\n=== QWEN ===", flush=True)
req = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps({"model": "huihui_ai/Qwen4-abliterated:35b-a3b-UD-IQ3_S", "messages": h[:1] + h[1:][-5:], "stream": True, "think": False,
    "options": {"temperature": .4, "num_predict": 3500, "num_ctx": 8192}}).encode(), {"Content-Type": "application/json"})
out = ""
with urllib.request.urlopen(req, timeout=900) as r:
    for line in r:
        t = json.loads(line)["message"]["content"]
        out += t
        print(t, end="", flush=True)
h.append({"role": "assistant", "content": out})
log.write_text(json.dumps(h, indent=1), encoding="utf-8")
with open(here / "conversation.md", "a", encoding="utf-8") as f:
    f.write(f"\n## Claude\n{msg}\n\n## Qwen\n{out}\n")
print("\n=== END OF TURN ===")
