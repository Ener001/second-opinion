"""Counts this PC's citizens in a temporary list, then asks which running programs would have to wait. Nothing is paused."""
import os, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); os.environ["SECONDOPINION_HOME"] = tempfile.mkdtemp()
import psutil
from concurrent.futures import ThreadPoolExecutor
from secondopinion import castle, firstwall, scanner, wall
firstwall.ask = lambda *a: None; sys.stdout.reconfigure(errors="replace")
c = castle.Castle(); t = time.time(); refused = castle.census(c, scanner.scan_file)
print(f"census {time.time() - t:.0f}s: {len(c.publishers)} publishers, {len(c.files)} files, refused:", [(r.path, r.score) for r in refused])
seen, jobs = set(), []
for p in psutil.process_iter(["exe", "cmdline"]):
    e, a = p.info["exe"], p.info["cmdline"] or []
    if e and os.path.isfile(e) and (e, tuple(a)) not in seen:
        seen.add((e, tuple(a)))
        try: cwd = p.cwd()
        except psutil.Error: cwd = ""
        jobs.append((e, a, cwd))
def one(j):
    t = time.time(); why = c.stranger(j[0]); d = time.time() - t; r = wall.judge(j[0], j[1], scanner.scan_file, (25, 60), c, j[2]); return j[0], r, d
with ThreadPoolExecutor(4) as pool: out = list(pool.map(one, jobs))
slow = max(out, key=lambda x: x[2]); print(len(out), "running programs | longest wait for a citizen", f"{slow[2]:.2f}s", os.path.basename(slow[0]), "| would have to ask:", sum(bool(r) for _, r, _ in out))
for e, r, _ in out:
    if r: print("ASKS", os.path.basename(e), "|", r.stranger or "HIGH", "|", (r.note or r.path)[-150:])
