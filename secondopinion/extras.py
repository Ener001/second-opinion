"""Ransomware alarm, camera and microphone use, network view, file shredder and junk finder."""
import collections, ctypes, os, secrets, stat, tempfile, time
from pathlib import Path

OFFICE = (b"PK\x03\x04", b"\xd0\xcf\x11\xe0")      # password-protected Office files use the second form
MAGIC = {".pdf": (b"%PDF",), ".jpg": (b"\xff\xd8",), ".jpeg": (b"\xff\xd8",), ".png": (b"\x89PNG",), ".docx": OFFICE, ".xlsx": OFFICE,
         ".pptx": OFFICE, ".doc": OFFICE, ".xls": OFFICE, ".ppt": OFFICE, ".zip": (b"PK",)}
CLOUD_ONLY = 0x400000 | 0x40000 | 0x1000      # reading these would download them from OneDrive
MAX_FILES = 40000


def cloud_only(st):
    return bool(getattr(st, "st_file_attributes", 0) & CLOUD_ONLY)


# ---- ransomware alarm
def personal_folders():
    import winreg
    out = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
        for name in ("Personal", "My Pictures", "Desktop"):
            try:
                out.append(os.path.expandvars(winreg.QueryValueEx(k, name)[0]))
            except OSError:
                pass
    return [f for f in dict.fromkeys(out) if os.path.isdir(f)]


class RansomWatch:
    """Notices many documents being scrambled or renamed within a minute. Only looks, never writes."""
    def __init__(self, folders, need=5, window=60):
        self.folders, self.need, self.window = folders, need, window
        self.hits = collections.deque()
        self.seen = self.look()

    def look(self):
        docs, names, n = {}, collections.defaultdict(set), 0
        for folder in self.folders:
            for here, dirs, files in os.walk(folder):
                dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "venv", ".venv", "site-packages")]
                try:
                    entries = [e for e in os.scandir(here) if e.is_file(follow_symlinks=False)]
                except OSError:
                    continue
                for e in entries:
                    names[here].add(e.name)
                    if os.path.splitext(e.name)[1].lower() in MAGIC and n < MAX_FILES:
                        try:
                            st = e.stat()
                        except OSError:
                            continue
                        n += 1
                        docs[e.path] = (st.st_size, st.st_mtime_ns, cloud_only(st))
        return docs, names

    @staticmethod
    def scrambled(path):
        try:
            with open(path, "rb") as f:
                head = f.read(8)
        except OSError:
            return False
        return bool(head) and not head.startswith(MAGIC[os.path.splitext(path)[1].lower()])

    def step(self):
        """Returns the affected files when the alarm should go off, otherwise an empty list."""
        (old, old_names), (new, names) = self.seen, self.look()
        self.seen = (new, names)
        now = time.time()
        for p, sig in new.items():
            if p in old and old[p][:2] != sig[:2] and not sig[2] and self.scrambled(p):
                self.hits.append((now, p))
        for p in old.keys() - new.keys():
            here, name = os.path.split(p)
            added = names.get(here, set()) - old_names.get(here, set())
            if any(a.startswith((name + ".", os.path.splitext(name)[0] + ".")) and os.path.splitext(a)[1].lower() not in MAGIC for a in added):
                self.hits.append((now, p))
        while self.hits and now - self.hits[0][0] > self.window:
            self.hits.popleft()
        files = list(dict.fromkeys(p for _, p in self.hits))
        if len(files) >= self.need:
            self.hits.clear()
            return files
        return []


# ---- camera and microphone
def device_use():
    """[(device, app, in use now, last used)] from Windows' own privacy records."""
    import winreg
    out, base = [], r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"

    def read(device, key, app):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                start, stop = (winreg.QueryValueEx(k, v)[0] for v in ("LastUsedTimeStart", "LastUsedTimeStop"))
        except OSError:
            return
        if start:
            out.append((device, app, stop == 0, max(start, stop) / 1e7 - 11644473600))

    def subkeys(key):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
        except OSError:
            return []
    for device, name in (("Camera", "webcam"), ("Microphone", "microphone")):
        for app in subkeys(f"{base}\\{name}"):
            if app == "NonPackaged":
                for a in subkeys(f"{base}\\{name}\\NonPackaged"):
                    read(device, f"{base}\\{name}\\NonPackaged\\{a}", a.replace("#", "\\"))
            else:
                read(device, f"{base}\\{name}\\{app}", app.split("_")[0])
    return sorted(out, key=lambda x: (not x[2], -x[3]))


# ---- network
REMOTE_TOOLS = {"teamviewer.exe": "TeamViewer", "anydesk.exe": "AnyDesk", "rustdesk.exe": "RustDesk", "screenconnect.clientservice.exe": "ScreenConnect",
                "ateraagent.exe": "Atera", "supremo.exe": "Supremo", "ultraviewer_desktop.exe": "UltraViewer", "winvnc.exe": "VNC", "tvnserver.exe": "TightVNC",
                "remoting_host.exe": "Chrome Remote Desktop", "quickassist.exe": "Quick Assist"}


def online_programs():
    """[(program path, open connections, different addresses)]"""
    import ipaddress, psutil
    found = collections.defaultdict(list)
    for c in psutil.net_connections("inet"):
        if c.status == "ESTABLISHED" and c.raddr and c.pid and not ipaddress.ip_address(c.raddr.ip.split("%")[0]).is_loopback:
            found[c.pid].append(c.raddr.ip)
    apps = collections.defaultdict(list)
    for pid, ips in found.items():
        try:
            apps[psutil.Process(pid).exe() or f"Windows process {pid}"] += ips
        except psutil.Error:
            apps[f"Protected Windows process {pid}"] += ips
    return sorted(((p, len(i), len(set(i))) for p, i in apps.items()), key=lambda x: -x[1])


def remote_access():
    """(is Windows Remote Desktop allowed or None if unknown, running remote-control tools)"""
    import psutil, winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server") as k:
            rdp = winreg.QueryValueEx(k, "fDenyTSConnections")[0] == 0
    except OSError:
        rdp = None
    names = {(p.info["name"] or "").lower() for p in psutil.process_iter(["name"])}
    return rdp, sorted(REMOTE_TOOLS[n] for n in names & REMOTE_TOOLS.keys())


# ---- shredder
def shred(path):
    """Overwrite, rename and permanently delete one file."""
    p = Path(path)
    st = os.lstat(p)
    if p.is_symlink() or not stat.S_ISREG(st.st_mode):
        raise ValueError("Only normal files can be shredded.")
    if st.st_nlink > 1:
        raise ValueError("This file is shared with another place on the disk, so it was left alone.")
    p = p.resolve()
    for name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        if os.environ.get(name) and Path(os.environ[name]).resolve() in p.parents:
            raise ValueError("This file belongs to Windows or an installed program, so it was left alone.")
    with open(p, "r+b") as f:
        left = st.st_size
        while left > 0:
            left -= f.write(secrets.token_bytes(min(left, 1 << 20)))
        f.flush()
        os.fsync(f.fileno())
    hidden = p.with_name(secrets.token_hex(8))
    p.rename(hidden)
    hidden.unlink()


# ---- junk
def junk():
    """[(name, bytes)]. Only measures; nothing is deleted here."""
    def size(folder):
        total = 0
        for here, _, files in os.walk(folder):
            for f in files:
                try:
                    total += os.lstat(os.path.join(here, f)).st_size
                except OSError:
                    pass
        return total

    class Bin(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_uint32), ("size", ctypes.c_int64), ("count", ctypes.c_int64)]
    b = Bin()
    b.cb = ctypes.sizeof(b)
    ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(b))
    local, win = os.environ.get("LOCALAPPDATA", ""), os.environ.get("SystemRoot", r"C:\Windows")
    return [("Your temporary files", size(tempfile.gettempdir())), ("Windows temporary files", size(os.path.join(win, "Temp"))), ("Recycle Bin", b.size),
            ("Windows Update leftovers", size(os.path.join(win, "SoftwareDistribution", "Download"))), ("Crash reports", size(os.path.join(local, "CrashDumps")))]


def deep_roots():
    """Where programs live on every fixed drive, without Windows itself."""
    system = os.environ.get("SystemDrive", "C:") + "\\"
    roots = [os.path.expanduser("~"), os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramData")]
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    roots += [f"{chr(65 + i)}:\\" for i in range(26) if mask >> i & 1 and f"{chr(65 + i)}:\\" != system and ctypes.windll.kernel32.GetDriveTypeW(f"{chr(65 + i)}:\\") == 3]
    return [r for r in dict.fromkeys(roots) if r and os.path.isdir(r)]


def usb_worm(drive):
    """USB worms hide your real folders and leave shortcuts with the same names. Returns those names."""
    try:
        items = list(os.scandir(drive))
        hidden = {os.path.splitext(i.name)[0].lower() for i in items if i.stat().st_file_attributes & 2} | {i.name.lower() for i in items if i.stat().st_file_attributes & 2}
    except OSError:
        return []
    return [i.name for i in items if i.name.lower().endswith(".lnk") and i.name[:-4].lower() in hidden]
