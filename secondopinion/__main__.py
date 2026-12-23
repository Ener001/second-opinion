import argparse, os, sys, threading
from . import scanner, store, swarm, watcher


def check(path, ai=True, model=swarm.MODEL):
    r = scanner.scan_file(path)
    store.apply_trust(r)
    if ai and swarm.needs_review(r):
        swarm.review(r, model)
    return r


def describe(r):
    out = [f"{'TRUSTED' if r.trusted else r.level.upper() + ' RISK'}  {r.name}  (evidence score {r.score}/100)"]
    out += [f"  - {f.text}" for f in r.findings] or ["  - Nothing suspicious found by the local checks"]
    if r.ai:
        for name, a in r.ai["agents"].items():
            out.append(f"  [{name}] " + (f"{a['risk']}: {a['reason']}" if "risk" in a else f"unavailable ({a['error']})"))
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(prog="secondopinion", description="Explains what risky files would do. Runs alongside Defender.")
    p.add_argument("--no-ai", action="store_true", help="local checks only")
    p.add_argument("--tray", action="store_true", help="start hidden, next to the clock")
    p.add_argument("--helper", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--restarted", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--uninstall", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--deep", action="store_true", help="use the larger 35B model")
    s = p.add_subparsers(dest="cmd")
    s.add_parser("gui")
    s.add_parser("scan").add_argument("paths", nargs="+")
    s.add_parser("watch").add_argument("folders", nargs="*")
    s.add_parser("quarantine").add_argument("path")
    s.add_parser("list")
    s.add_parser("restore").add_argument("id")
    a = p.parse_args()
    if a.helper:
        from .desktop import run_helper
        return run_helper()
    if a.uninstall:
        from .uninstall import run
        return run()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    model = swarm.DEEP_MODEL if a.deep else swarm.MODEL

    def show(path):
        try:
            print(describe(check(path, not a.no_ai, model)), "\n", flush=True)
        except OSError as e:
            print(f"Could not read {path}: {e}", flush=True)
            return False

    if a.cmd in (None, "gui"):
        from .gui import run
        run(a.tray or a.restarted, a.restarted)
    elif a.cmd == "scan":
        for path in a.paths:
            for f in (watcher.files(path) if os.path.isdir(path) else [path]):
                show(f)
    elif a.cmd == "watch":
        folders = a.folders or watcher.default_folders()
        print("Watching:", *folders, "(Ctrl+C to stop)", flush=True)
        try:
            watcher.watch(folders, show, threading.Event())
        except KeyboardInterrupt:
            pass
    elif a.cmd == "quarantine":
        print("Quarantined with id", store.quarantine(a.path))
    elif a.cmd == "list":
        for m in store.items():
            print(m["id"], m["path"])
    elif a.cmd == "restore":
        print("Restored", store.restore(a.id))


if __name__ == "__main__":
    main()
