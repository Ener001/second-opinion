"""Shows what the second wall would have stopped among the programs that run right now. Nothing is paused."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import psutil
from concurrent.futures import ThreadPoolExecutor
from secondopinion import scanner, wall
seen, jobs = set(), []
for p in psutil.process_iter(["exe", "cmdline"]):
    if (e := p.info["exe"]) and os.path.isfile(e):
        k = (e, tuple(p.info["cmdline"] or []))
        if k not in seen: seen.add(k); jobs.append(k)
def one(j):
    t = time.time(); r = wall.judge(j[0], list(j[1]), lambda p: scanner.scan_file(p), (25, 60)); return j[0], r, time.time() - t
with ThreadPoolExecutor(4) as pool: out = list(pool.map(one, jobs))
print(len(out), "programs,", sum(not wall.protected(e) for e, _, _ in out), "outside Windows and Program Files; slowest check", f"{max(t for *_, t in out):.1f}s", os.path.basename(max(out, key=lambda x: x[2])[0]))
for e, r, _ in out:
    if r: print("WOULD STOP", e, r.score, [f.rule for f in r.findings], r.note[:200])
