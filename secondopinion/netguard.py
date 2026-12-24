"""Shows which programs go online and controls the firewall that Windows already has. It is not a firewall engine of its own."""
import collections, ctypes, hashlib, os, re, subprocess, time, winreg
from ctypes import wintypes
from . import config, scanner

PREFIX = "Second Opinion block "
PANIC = "Second Opinion emergency stop"
RULES = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
NETSH = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "netsh.exe")


def online():
    """{program path: set of (own port, other address, other port)} for connections to other computers."""
    import ipaddress, psutil
    pids = collections.defaultdict(set)
    for c in psutil.net_connections("inet"):
        if c.raddr and c.pid and c.status in ("ESTABLISHED", "SYN_SENT") and not ipaddress.ip_address(c.raddr.ip.split("%")[0]).is_loopback:
            pids[c.pid].add((c.laddr.port, c.raddr.ip, c.raddr.port, c.status))
    out = collections.defaultdict(set)
    for pid, links in pids.items():
        try:
            if exe := psutil.Process(pid).exe():
                out[exe] |= links
        except psutil.Error:
            pass
    return dict(out)


def rules():
    """Our own active block rules: {name: program path or ''}. Reading them needs no administrator."""
    found = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RULES) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                v = winreg.EnumValue(k, i)[1]
                if isinstance(v, str) and "Second Opinion" in v:
                    parts = dict(p.split("=", 1) for p in v.split("|") if "=" in p)
                    name = parts.get("Name", "")
                    if (name.startswith(PREFIX) or name == PANIC) and parts.get("Action") == "Block" and parts.get("Active") == "TRUE":
                        found[name] = os.path.expandvars(parts.get("App", ""))
    except OSError:
        pass
    return found


def blocked():
    return {os.path.normcase(p): n for n, p in rules().items() if n != PANIC}


def panic_on():
    return PANIC in rules()


def rule_name(path):
    return PREFIX + hashlib.sha256(os.path.normcase(path).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def block_args(path):
    """A Windows path can't contain quotes, so it can't break out of its own argument."""
    path = os.path.abspath(path)
    if '"' in path or not os.path.isfile(path):
        raise ValueError("not a program")
    return f'advfirewall firewall add rule name="{rule_name(path)}" dir=out action=block program="{path}" enable=yes profile=any'


def unblock_args(path):
    return f'advfirewall firewall delete rule name="{rule_name(path)}"'


def panic_args(on):
    return f'advfirewall firewall add rule name="{PANIC}" dir=out action=block enable=yes profile=any' if on else f'advfirewall firewall delete rule name="{PANIC}"'


class _Run(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("mask", wintypes.ULONG), ("hwnd", wintypes.HWND), ("verb", wintypes.LPCWSTR), ("file", wintypes.LPCWSTR), ("args", wintypes.LPCWSTR), ("dir", wintypes.LPCWSTR),
                ("show", ctypes.c_int), ("app", wintypes.HINSTANCE), ("ids", ctypes.c_void_p), ("cls", wintypes.LPCWSTR), ("key", wintypes.HKEY), ("hot", wintypes.DWORD), ("icon", wintypes.HANDLE), ("process", wintypes.HANDLE)]


def as_admin(args, timeout=60_000):
    """Runs Windows' own netsh after the normal administrator question. Returns its exit code, or None when the user said no."""
    shell, kernel = ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.WaitForSingleObject.argtypes, kernel.GetExitCodeProcess.argtypes, kernel.CloseHandle.argtypes = [wintypes.HANDLE, wintypes.DWORD], [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)], [wintypes.HANDLE]
    info = _Run(size=ctypes.sizeof(_Run), mask=0x40, verb="runas", file=NETSH, args=args, dir=os.path.dirname(NETSH), show=0)
    if not shell.ShellExecuteExW(ctypes.byref(info)) or not info.process:
        return None
    code = wintypes.DWORD(1)
    kernel.WaitForSingleObject(info.process, timeout)
    kernel.GetExitCodeProcess(info.process, ctypes.byref(code))
    kernel.CloseHandle(info.process)
    return code.value


def signer(path):
    status, who = scanner.signature(path)
    return scanner.publisher_name(who) if status == "Valid" else ""


class NetWatch:
    """Reports programs without a signature that go online for the first time, and blocks that don't work."""
    def __init__(self, seen=None, look=online, sign=signer, blocks=blocked):
        self.look, self.sign, self.blocks = look, sign, blocks
        self.seen = config._load("online.json", None) if seen is None else seen
        self.first = not isinstance(self.seen, dict)      # the first time only learns what is normal here
        self.seen = {} if self.first else self.seen
        self.before, self.failed = {}, set()

    def step(self):
        """[("new", path)] and [("leak", path)]"""
        now, events = self.look(), []
        blocks = self.blocks()
        for path, links in now.items():
            key = os.path.normcase(path)
            try:
                s = os.stat(path)
                version = f"{s.st_size}-{s.st_mtime_ns}"
            except OSError:
                version = ""
            if self.seen.get(key) != version:
                self.seen[key] = version
                if not self.first and not self.sign(path):
                    events.append(("new", path))
            # a blocked program that still opens new connections means another firewall is in charge
            fresh = {x for x in links if x[3] == "ESTABLISHED"} - self.before.get(key, links)
            if key in blocks and fresh and key not in self.failed:
                self.failed.add(key)
                events.append(("leak", path))
            self.before[key] = {x for x in links if x[3] == "ESTABLISHED"}
        for key in set(self.before) - {os.path.normcase(p) for p in now}:
            self.before[key] = set()
        self.failed &= set(blocks)
        self.first = False
        return events

    def run(self, stop, emit, interval=2):
        saved, last = None, 0
        while True:
            try:
                for e in self.step():
                    emit(e)
                if len(self.seen) != saved and time.time() - last > 10:
                    config._save("online.json", dict(list(self.seen.items())[-3000:]))
                    saved, last = len(self.seen), time.time()
            except Exception:
                pass
            if stop.wait(interval):
                return


def internet_works(timeout=4):
    """Tries Windows' own connection test address, to see whether the emergency stop really stops traffic."""
    import socket
    try:
        socket.create_connection(("www.msftconnecttest.com", 80), timeout).close()
        return True
    except OSError:
        return False
