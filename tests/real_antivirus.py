"""Asks the real antivirus on this PC. Uses the standard harmless test text (EICAR), so the antivirus may show a message."""
import json, os, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from secondopinion import firstwall as fw
TEST = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
assert fw.ask("a.txt", b"hello") is False
t = time.time(); assert fw.ask("a.txt", TEST.encode()) is True, "test text not recognised"; print(f"test text recognised in {time.time() - t:.1f}s")
for t in ("hello", "ping -n 10 google.com"): assert fw.ask("a.txt", t.encode()) is False, "one hit makes everything look bad"
hits = 0
for f in sorted((ROOT / "qwen_talk").glob("round*.json")):
    for a in json.loads(f.read_text(encoding="utf-8")):
        hits += fw.ask("cmd.exe", a["command"].encode()) is True
        assert fw.ask("cmd.exe", b"ping -n 10 google.com") is False, a["command"]
print("normal commands stay clean after every attack; attack lines the antivirus recognises as text:", hits); print("OK")
