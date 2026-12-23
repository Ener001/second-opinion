"""Read-only look at what starts with Windows, what is running, and which USB drives are plugged in."""
import ctypes, json, os, re, shutil, subprocess
from dataclasses import dataclass

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass(frozen=True)
class StartupItem:
    name: str
    command: str
    target: str


def _powershell(script, timeout=20, **env):
    base = {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}
    try:
        return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], env={**base, **env},
                              capture_output=True, text=True, timeout=timeout, creationflags=NO_WINDOW).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def target_of(command):
    """The program file a command line starts."""
    c = os.path.expandvars(command.strip())
    if m := re.match(r'"([^"]+)"', c):
        return m.group(1) if os.path.isabs(m.group(1)) else shutil.which(m.group(1)) or m.group(1)
    # like Windows: try the shortest piece first, then longer ones, because paths may contain spaces
    words = c.split(" ")
    for n in range(1, min(len(words), 12) + 1):
        piece = " ".join(words[:n]).rstrip(",")
        if found := shutil.which(piece) or (piece if os.path.isfile(piece) else None):
            return found
    m = re.match(r"([a-z]:\\.+?\.(?:exe|bat|cmd|ps1|vbs|js|com|scr|dll))(?=[\s,]|$)", c, re.I)
    return m.group(1) if m else words[0]


def startup_items():
    import winreg
    items, base = [], r"Software\Microsoft\Windows\CurrentVersion"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for sub in ("Run", "RunOnce"):
            for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                try:
                    with winreg.OpenKey(hive, f"{base}\\{sub}", 0, winreg.KEY_READ | view) as k:
                        for i in range(winreg.QueryInfoKey(k)[1]):
                            name, value, _ = winreg.EnumValue(k, i)
                            if isinstance(value, str) and value.strip():
                                items.append(StartupItem(name or "(default)", value, target_of(value)))
                except OSError:
                    pass
    links = []
    for root in (os.environ.get("APPDATA"), os.environ.get("PROGRAMDATA")):
        folder = os.path.join(root or "", r"Microsoft\Windows\Start Menu\Programs\Startup")
        for n in os.listdir(folder) if root and os.path.isdir(folder) else []:
            p = os.path.join(folder, n)
            if n.lower().endswith(".lnk"):
                links.append(p)
            elif n.lower() != "desktop.ini":
                items.append(StartupItem(n, p, p))
    if links:
        out = _powershell("$w=New-Object -ComObject WScript.Shell; ($env:SO_LINKS -split '\\|') | % { $s=$w.CreateShortcut($_); "
                          "[pscustomobject]@{l=$_;t=$s.TargetPath;a=$s.Arguments} | ConvertTo-Json -Compress }", SO_LINKS="|".join(links))
        for line in out.splitlines():
            try:
                d = json.loads(line)
                if d["t"]:
                    items.append(StartupItem(os.path.basename(d["l"])[:-4], f'"{d["t"]}" {d["a"]}'.strip(), d["t"]))
            except (ValueError, KeyError):
                pass
    return list(dict.fromkeys(items))


def running_programs():
    import psutil
    return sorted({p.info["exe"] for p in psutil.process_iter(["exe"]) if p.info["exe"] and os.path.isfile(p.info["exe"])})


def usb_drives():
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    roots = [f"{chr(65 + i)}:\\" for i in range(26) if mask >> i & 1]
    return [r for r in roots if ctypes.windll.kernel32.GetDriveTypeW(r) == 2 and os.path.isdir(r)]


def main_antivirus():
    """(name, is on) for the antivirus Windows says is active, or None."""
    out = _powershell("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | % { \"$($_.productState)|$($_.displayName)\" }")
    found = [(line.split("|", 1)[1].strip(), bool(int(line.split("|")[0]) & 0x1000)) for line in out.splitlines() if re.match(r"\d+\|", line)]
    return next((f for f in found if f[1]), found[0] if found else None)


def fullscreen_app():
    """True when a game or video fills the screen."""
    u = ctypes.windll.user32
    h = u.GetForegroundWindow()
    if not h or h in (u.GetDesktopWindow(), u.GetShellWindow()):
        return False
    name = ctypes.create_unicode_buffer(64)
    u.GetClassNameW(h, name, 64)
    r = (ctypes.c_long * 4)()
    u.GetWindowRect(h, r)
    return name.value not in ("WorkerW", "Progman") and r[0] <= 0 and r[1] <= 0 and r[2] >= u.GetSystemMetrics(0) and r[3] >= u.GetSystemMetrics(1)


def new_drive_letters():
    """Drives that can be plugged in or opened: USB sticks, USB disks and disk images."""
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    roots = [f"{chr(65 + i)}:\\" for i in range(26) if mask >> i & 1]
    return {r for r in roots if ctypes.windll.kernel32.GetDriveTypeW(r) in (2, 3, 5)}


class _Device(ctypes.Structure):
    _fields_ = [("handle", ctypes.c_void_p), ("kind", ctypes.c_ulong)]


def keyboards():
    """Names of connected keyboards. This only lists devices and never reads what is typed."""
    user, n = ctypes.windll.user32, ctypes.c_uint(0)
    user.GetRawInputDeviceList(None, ctypes.byref(n), ctypes.sizeof(_Device))
    items = (_Device * (n.value + 8))()
    n.value = len(items)
    got = user.GetRawInputDeviceList(items, ctypes.byref(n), ctypes.sizeof(_Device))
    if got in (-1, 0xFFFFFFFF):
        raise OSError("keyboards could not be listed")
    found = set()
    for d in items[:got]:
        if d.kind == 1:
            size = ctypes.c_uint(0)
            user.GetRawInputDeviceInfoW(ctypes.c_void_p(d.handle), 0x20000007, None, ctypes.byref(size))
            name = ctypes.create_unicode_buffer(size.value + 1)
            user.GetRawInputDeviceInfoW(ctypes.c_void_p(d.handle), 0x20000007, name, ctypes.byref(size))
            if name.value:
                found.add(name.value)
    return found


def lock_pc():
    ctypes.windll.user32.LockWorkStation()


def antivirus_healthy():
    """Quick answer from Windows Security: True when an antivirus is on. None when Windows can't say."""
    health = ctypes.c_int(-1)
    try:
        return health.value == 0 if ctypes.windll.wscapi.WscGetSecurityProviderHealth(4, ctypes.byref(health)) == 0 else None
    except (AttributeError, OSError):
        return None
