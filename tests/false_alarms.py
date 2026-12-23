"""Read-only: local checks on software already installed. Anything medium/high is a likely false alarm."""
import collections, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secondopinion import scanner, watcher
start, c = time.time(), collections.Counter()
roots = [r"C:\Program Files\nodejs", r"C:\Program Files\Git", sys.prefix, r"C:\Windows\System32"]
for root in roots:
    t, n = time.time(), 0
    for p in watcher.files(root, depth=6 if "System32" not in root else 0):
        if time.time() - t > 13: break
        try:
            if os.path.getsize(p) > 20e6: continue
            with open(p, "rb") as f: r = scanner.analyze(os.path.basename(p), f.read())
            if r.local_level != "low" and r.kind == "program": r = scanner.scan_file(p)
        except OSError: continue
        n += 1; c[r.kind, r.local_level] += 1
        if r.local_level != "low": print(r.local_level, r.score, p, [f.rule for f in r.findings])
    print(f"== {root}: {n} files in {time.time()-t:.0f}s", flush=True)
print(dict(c))
