"""Quarantine and trust list. Quarantined files are scrambled so they cannot run, and can be restored."""
import hashlib, json, os, time, uuid
from pathlib import Path

HOME = Path(os.environ.get("SECONDOPINION_HOME") or Path.home() / ".secondopinion")
KEY = bytes(b ^ 0xA5 for b in range(256))


def _write_new(path, data):
    with open(path, "xb") as f:      # "x": never overwrite
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def quarantine(path, expected_sha=None):
    path = Path(path).resolve()
    if Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve() in path.parents:
        raise ValueError("This file is part of Windows, so it was not moved. If it starts something you don't want, turn that off in Task Manager > Startup apps.")
    data = path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if expected_sha and sha != expected_sha:
        raise ValueError("The file changed since it was scanned. Scan it again first.")
    q = HOME / "quarantine"
    q.mkdir(parents=True, exist_ok=True)
    qid = uuid.uuid4().hex[:12]
    _write_new(q / f"{qid}.bin", data.translate(KEY))
    _write_new(q / f"{qid}.json", json.dumps({"id": qid, "path": str(path), "sha256": sha, "time": time.time()}).encode())
    try:
        path.unlink()
    except OSError:
        (q / f"{qid}.bin").unlink()
        (q / f"{qid}.json").unlink()
        raise
    return qid


def items():
    return sorted((json.loads(p.read_text()) for p in (HOME / "quarantine").glob("*.json")), key=lambda m: -m["time"])


def restore(qid):
    meta = next(m for m in items() if m["id"] == qid)
    q = HOME / "quarantine"
    data = (q / f"{qid}.bin").read_bytes().translate(KEY)
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise ValueError("The quarantined copy is damaged.")
    _write_new(meta["path"], data)
    (q / f"{qid}.bin").unlink()
    (q / f"{qid}.json").unlink()
    return meta["path"]


def delete(qid):
    """Permanently delete a quarantined copy."""
    meta = next(m for m in items() if m["id"] == qid)
    (HOME / "quarantine" / f"{meta['id']}.bin").unlink()
    (HOME / "quarantine" / f"{meta['id']}.json").unlink()


def trusted():
    try:
        return set(json.loads((HOME / "trusted.json").read_text()))
    except (OSError, ValueError):
        return set()


def trust(sha):
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = HOME / "trusted.tmp"
    tmp.write_text(json.dumps(sorted(trusted() | {sha})))
    tmp.replace(HOME / "trusted.json")


def untrust(sha):
    tmp = HOME / "trusted.tmp"
    tmp.write_text(json.dumps(sorted(trusted() - {sha})))
    tmp.replace(HOME / "trusted.json")


# ---- trusted publishers: matched on the full certificate subject of a valid signature, never just the name
def publishers():
    try:
        return set(json.loads((HOME / "publishers.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return set()


def trust_publisher(subject, on=True):
    if not subject:
        raise ValueError("Only programs with a valid signature have a publisher to trust.")
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = HOME / "publishers.tmp"
    tmp.write_text(json.dumps(sorted(publishers() | {subject} if on else publishers() - {subject})), encoding="utf-8")
    tmp.replace(HOME / "publishers.json")


def publisher_can_cover(r):
    """Trusting a publisher hides mild warnings only. Strong evidence and suspicious startup commands always show,
    because malware often runs through trusted programs such as PowerShell."""
    return bool(r.publisher) and r.kind == "program" and r.local_level != "high" and not any("(startup command)" in f.text for f in r.findings)


def apply_trust(r):
    r.trusted_by = "file" if r.sha256 in trusted() else "publisher" if publisher_can_cover(r) and r.publisher in publishers() else ""
    r.trusted = bool(r.trusted_by)
    return r
