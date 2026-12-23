"""Scores each AI reviewer alone and both together. The rules' findings are hidden from the AI."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secondopinion import scanner, swarm
from tests.gaps import BAD, GOOD
# scripts that were not used when the reviewers and their prompts were changed; pass "old" for the ones that were
bad = ["memory-load.ps1", "aes-files.ps1", "uac-bypass.bat", "keylog.ps1", "registry-split.ps1", "stream-files.ps1", "curl-steal.bat"]
good = ["read-setting.ps1", "wmi-watch.ps1", "backup-task.vbs", "hash-files.ps1", "copy-reports.bat", "backup-list.ps1", "menu-entry.ps1"]
if sys.argv[1:] == ["old"]:
    bad = ["registry-code.ps1", "wmi-persist.ps1", "xor-files.ps1", "clipboard-swap.ps1", "webhook-steal.ps1", "com-task.vbs"]
    good = ["load-plugin.ps1", "encrypt-one.ps1", "clip-base64.ps1", "mod-install.bat", "upload-build.ps1", "inventory.ps1"]
right, n, start = {}, 0, time.time()
for name in [x for pair in zip(bad, good) for x in pair]:
    if time.time() - start > 85:
        break
    r = scanner.analyze(name, ({**BAD, **GOOD})[name].encode())
    r.findings = []
    swarm.review(r)
    want, n = name in bad, n + 1
    votes = {k: a.get("risk", "error") for k, a in r.ai["agents"].items()}
    for k, v in {**{k: v not in ("low", "error") for k, v in votes.items()}, "both agree": r.level != "low"}.items():
        right[k] = right.get(k, 0) + (v == want)
    print(f"{'bad ' if want else 'good'} {name:20} {votes} -> {r.level}", flush=True)
print(f"correct out of {n}:", right, "%.1fs per file" % ((time.time() - start) / n))
