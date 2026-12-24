"""Settings, history and totals. Everything stays in the user's own .secondopinion folder."""
import json, os, threading, time
from . import store

DEFAULTS = {
    "guard": False, "startup_guard": False, "ransom_guard": False, "camera_guard": False, "usb_guard": False, "usb_lock": False, "security_guard": False, "wall_guard": False, "castle": False, "practice": 0.0, "practice_told": False, "spare_copies": True, "copy_guard": False, "net_guard": False, "first_wall": True, "copy_fine": [], "self_protect": False, "folders": [], "skip": [], "auto_lock": False,
    "sensitivity": "balanced", "daily": False, "daily_hour": 18, "last_daily": "",
    "ai": True, "model": "qwen3.5:9b", "popups": True, "sound": True, "quiet_fullscreen": True,
    "history": True, "tray": True, "tray_told": False, "theme": "Auto", "motion": True, "vt_told": False,
}
LIMITS = {"relaxed": (40, 75), "balanced": (25, 60), "strict": (15, 45)}   # medium from, high from
_lock = threading.Lock()


def _save(name, value):
    store.HOME.mkdir(parents=True, exist_ok=True)
    tmp = store.HOME / (name + ".tmp")
    tmp.write_text(json.dumps(value, indent=1), encoding="utf-8")
    tmp.replace(store.HOME / name)


def _load(name, default):
    try:
        return json.loads((store.HOME / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def load():
    saved = _load("settings.json", {})
    cfg = dict(DEFAULTS, folders=[], skip=[])
    if isinstance(saved, dict):      # ignore anything missing, unknown or of the wrong type
        cfg.update({k: v for k, v in saved.items() if k in DEFAULTS and type(v) is type(DEFAULTS[k])})
    if cfg["sensitivity"] not in LIMITS:
        cfg["sensitivity"] = "balanced"
    cfg["daily_hour"] = min(23, max(0, cfg["daily_hour"]))
    return cfg


def save(cfg):
    with _lock:
        _save("settings.json", cfg)


def is_skipped(path, cfg):
    p = os.path.normcase(os.path.abspath(path))
    return any(p == s or p.startswith(s.rstrip("\\/") + os.sep) for s in (os.path.normcase(os.path.abspath(x)) for x in cfg["skip"]))


def log(cfg, kind, **data):
    if cfg["history"]:
        with _lock:
            _save("history.json", ([{"time": time.time(), "kind": kind, **data}] + _load("history.json", []))[:500])


def history():
    return _load("history.json", [])


def clear_history():
    with _lock:
        _save("history.json", [])


def totals():
    return {"checked": 0, "found": 0, "last": 0, **_load("totals.json", {})}


def count(checked=0, found=0, last=None):
    with _lock:
        t = totals()
        t["checked"] += checked
        t["found"] += found
        t["last"] = last or t["last"]
        _save("totals.json", t)
