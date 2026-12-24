"""Castle mode: the gate only opens for citizens. A program is a citizen because of what it is (its exact contents or its publisher's valid
signature), never because of its name or how harmless it looks. Everyone else waits until the user decides."""
import ctypes, hashlib, json, os, re, threading, time
from ctypes import wintypes
from . import scanner, store

FILE = "castle.json"
WIN = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
# programs that run other people's code: the file they open has to be a citizen too
RUNNERS = {"python", "pythonw", "py", "pyw", "node", "deno", "bun", "java", "javaw", "ruby", "perl", "php", "lua", "autohotkey", "autohotkey64", "autohotkey32", "autohotkeyu64", "autoit3", "electron", "dotnet", "bash", "sh", "wsl"}
DEFENDER = os.path.normcase(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform")) + os.sep
CODE = (".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sct", ".inf", ".msi", ".msp", ".dll", ".ocx", ".cpl", ".chm", ".py", ".pyw", ".pyz", ".mjs", ".cjs", ".jar", ".rb", ".pl", ".php", ".lua", ".ahk", ".a3x", ".au3", ".sh", ".xsl", ".csproj", ".proj", ".targets")
# tools that run whatever file they get, also when it is called notes.txt
EATERS = {"wscript", "cscript", "mshta", "regsvr32", "rundll32", "msbuild", "installutil", "regasm", "regsvcs", "cmstp", "msiexec", "odbcconf", "certutil"}
# a command that reads a file and runs its text
FEEDS = re.compile(r"\|\s*&?\s*[\"']?(?:\S*\\)?(?:cmd|powershell|pwsh|python\w*|py|node|ruby|perl|php|bash|sh|wscript|cscript|iex|invoke-expression)\b|<|\biex\b|invoke-expression|scriptblock|\bload(?:file|from)\b|\bexec\(|\beval\(|import-module|\bipmo\b|add-type", re.I)
_lock = threading.RLock()

_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_kernel.CreateFileW.restype = wintypes.HANDLE
_kernel.CloseHandle.argtypes = [wintypes.HANDLE]


def _may(path, access):
    """Asks Windows whether we would get this access. Opens the item only, changes nothing."""
    h = _kernel.CreateFileW(path, access, 7, None, 3, 0x02000000, None)      # share everything, must exist, folders too
    if h == wintypes.HANDLE(-1).value:
        return ctypes.get_last_error() != 5      # 5 = access denied; "in use" still means allowed
    _kernel.CloseHandle(h)
    return True


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def open_to_all(path):
    """True when a normal program could have put this file here or changed it, whatever the folder is called."""
    if is_admin():
        return False      # an administrator may write everywhere, so the question would tell us nothing
    folder = os.path.dirname(path)
    return _may(folder, 0x2) or _may(folder, 0x40000) or _may(path, 0x2) or _may(path, 0x40000)      # add files, change rights, write, change rights


def walled(path):
    """Inside Windows or Program Files, and really closed to normal programs. A read-only USB stick or a folder that malware locked itself is not enough."""
    from .wall import protected
    return protected(path) and not open_to_all(path)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def system_name(name):
    return os.path.isfile(os.path.join(WIN, "System32", name))


class Castle:
    """The list of citizens. The copy in memory counts: when another program changes the file, it is put back."""
    def __init__(self, path=None):
        self.path = path or store.HOME / FILE
        self.files, self.publishers, self.workshops, self.ready = {}, {}, [], False
        self.saved = None
        self.load()

    def load(self):
        try:
            raw = self.path.read_text(encoding="utf-8")
            d = json.loads(raw)
            self.files, self.publishers = {str(k): str(v) for k, v in d["files"].items()}, {str(k): str(v) for k, v in d["publishers"].items()}
            self.workshops, self.ready, self.saved = [str(w) for w in d["workshops"]], True, raw
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            pass

    def save(self):
        with _lock:
            raw = json.dumps({"files": self.files, "publishers": self.publishers, "workshops": self.workshops}, indent=1)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(raw, encoding="utf-8")
            tmp.replace(self.path)
            self.saved, self.ready = raw, True

    def forged(self):
        """True when someone else changed the list. It is put back right away."""
        with _lock:
            if self.saved is None:
                return False
            try:
                if self.path.read_text(encoding="utf-8") == self.saved:
                    return False
            except (OSError, ValueError):
                pass
            try:
                self.save()
            except OSError:
                pass
            return True

    def admit(self, sha, name):
        with _lock:
            self.files[sha] = name
            self.save()

    def admit_publisher(self, subject):
        with _lock:
            self.publishers[subject] = scanner.publisher_name(subject)
            self.save()

    def remove(self, key):
        with _lock:
            self.files.pop(key, None)
            self.publishers.pop(key, None)
            self.save()

    def set_workshops(self, folders):
        with _lock:
            self.workshops = [os.path.normpath(f) for f in folders if not bad_workshop(f)]
            self.save()

    def in_workshop(self, path):
        p = os.path.normcase(os.path.realpath(path))
        return any(p.startswith(os.path.normcase(os.path.realpath(w)).rstrip("\\") + os.sep) for w in self.workshops)

    def stranger(self, path, sha=""):
        """Why this file is not a citizen, or "" when it is one."""
        path = os.path.realpath(path)
        if walled(path):
            return ""
        sha = sha or sha256(path)
        if sha in self.files or sha in store.trusted():
            return ""
        status, who = scanner.signature(path, sha)
        name = os.path.basename(path)
        if status == "HashMismatch":
            return "Was changed after its publisher signed it"
        if status != "Valid":
            return "Is new here and has no publisher signature"
        if scanner.publisher_name(who) in ("Microsoft Windows", "Microsoft Windows Publisher"):
            if os.path.normcase(path).startswith(DEFENDER) and not open_to_all(path):      # Defender updates itself outside the Windows folder
                return ""
            return "Is a part of Windows, copied outside the Windows folder"
        if who not in self.publishers:
            return f"Its publisher is new here: {scanner.publisher_name(who)}"
        return self.smuggled(path)

    def smuggled(self, path, which=False):
        """A real program with a fake Windows library next to it loads the fake one."""
        if not path.lower().endswith(".exe"):
            return ""
        folder = os.path.dirname(path)
        try:
            near = [f for f in os.listdir(folder) if f.lower().endswith(".dll") and system_name(f)]
        except OSError:
            return ""
        for f in near[:60]:
            dll = os.path.join(folder, f)
            try:
                sha = sha256(dll)
            except OSError:
                continue
            if sha not in self.files and scanner.signature(dll, sha)[0] != "Valid":
                return dll if which else f"Has an unknown {f} next to it, which uses the name of a part of Windows"
        return ""


WEEK = 7 * 86400


class Rehearsal:
    """The practice week: writes down who would have waited at the gate. Nothing is stopped."""
    def __init__(self, path=None):
        self.path, self.seen, self.guests, self.lock = path or store.HOME / "practice.json", {}, {}, threading.Lock()
        try:
            for x in json.loads(self.path.read_text(encoding="utf-8")):
                self.seen[x["id"]] = {k: t(x[k]) for k, t in (("id", str), ("name", str), ("path", str), ("sha", str), ("publisher", str), ("why", str), ("note", str), ("level", str), ("asks", int), ("last", float))}
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def note(self, r):
        """One question the castle would have asked. A changed program of the same name is a new question, but stays one line."""
        script = r.note.startswith("Opened by")
        key = os.path.normcase(r.path) + ("|" + r.note if r.note and not script else "")
        with self.lock:
            x = self.seen.setdefault(key, {"id": key, "asks": 0})
            x.update(name=r.name, path=r.path, sha=r.sha256, publisher=r.publisher, why=r.stranger, note=r.note, level=r.local_level, last=time.time())
            x["asks"] += 1
            if len(self.seen) > 500:
                del self.seen[min(self.seen, key=lambda k: self.seen[k]["last"])]
            self._save()

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(list(self.seen.values()), indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def drop(self, key):
        with self.lock:
            self.seen.pop(key, None)
            self._save()

    def clear(self):
        with self.lock:
            self.seen = {}
            self._save()

    def asks(self):
        return sum(x["asks"] for x in self.seen.values())


def opened(exe, args, cwd=""):
    """Code files on this command line. Relative names count from the folder the program runs in."""
    tool = os.path.splitext(os.path.basename(exe))[0].lower()
    base = re.sub(r"[\d.]+$", "", tool)      # python3.12 is python
    found, whole = [], " ".join(args[1:]).replace("^", "")
    whole += " " + re.sub(r"[\"'`]", "", whole) if re.search(r"\w[\"'`]+[\w.]", whole) else ""      # gu""est.b"at" is still guest.bat
    whole += " " + re.sub(r"[\"']\s*\+\s*[\"']", "", whole) if "+" in whole else ""
    here = lambda t: re.sub(r"%(?:cd|~dp0)%?|\$pwd\b|\$\(pwd\)", lambda _: cwd or ".", t, flags=re.I)
    args, whole = [here(a) for a in args], here(whole)
    any_ending = tool in EATERS or bool(FEEDS.search(whole))
    pieces = list(args[1:]) + re.findall(r"[A-Za-z]:\\[^\"<>|*?\n,;&]+|\\\\[^\"<>|*?\n,;&]+|[^\s\"'<>|*?,;&()=]+", whole) + re.findall(r"[\"']([^\"'\n]+)[\"']", whole)
    for m in pieces:
        m = os.path.expandvars(m.strip("\"' ,"))
        if m.lower().startswith("file:///"):
            m = m[8:].replace("/", "\\")
        for c in ([m] + [m[:i.end()] for i in re.finditer(r"\.\w{2,7}(?=\s|$)", m)]):
            if c.lower().rstrip(". ").endswith(CODE) or any_ending and len(c) > 2 and not c.startswith("-"):
                p = os.path.normpath(os.path.join(cwd or os.path.dirname(exe), c))
                if p not in found and os.path.isfile(p):
                    found.append(p)
    if tool in ("cmd", "powershell", "pwsh"):      # "guest" alone starts guest.bat: Windows adds the ending
        for m in dict.fromkeys(pieces):
            m = os.path.expandvars(m.strip("\"' ,@"))
            if m and len(m) < 260 and not m.startswith(("-", "/")) and not os.path.splitext(m)[1]:
                spot = os.path.normpath(os.path.join(cwd or os.path.dirname(exe), m))
                found += [spot + e for e in (".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".msc") if spot + e not in found and os.path.isfile(spot + e)]
    if base in ("java", "javaw"):      # "java -cp folder Name" runs Name.class
        spots = [s for a, b in zip(args[1:], args[2:]) if a in ("-cp", "-classpath", "--class-path") for s in b.split(";")] or ["."]
        for a in args[1:]:
            found += [p for s in spots if re.fullmatch(r"[\w.$/]+", a) and os.path.isfile(p := os.path.normpath(os.path.join(cwd or os.path.dirname(exe), s.rstrip("*"), *re.split(r"[./]", a)) + ".class"))]
    # "python -m name" runs name from the folder it starts in
    for a, b in zip(args[1:], args[2:]):
        if a == "-m":
            spot = os.path.join(cwd or os.path.dirname(exe), *b.split("."))
            found += [p for p in (spot + ".py", os.path.join(spot, "__main__.py"), os.path.join(spot, "__init__.py")) if os.path.isfile(p) and os.path.normcase(os.path.dirname(os.path.realpath(p))) != os.path.normcase(os.path.dirname(os.path.realpath(__file__)))]
    # "python script", "node .": a runner may open a file without a known ending
    if (base in RUNNERS or tool in RUNNERS) and not found:
        for a in args[1:]:
            if not a.startswith("-"):
                p = os.path.normpath(os.path.join(cwd or os.path.dirname(exe), a))
                if os.path.isfile(p):
                    found.append(p)
                break
    return found[:20]


def helpers():
    """Libraries and programs that this user's Windows programs load by registration (COM). Any program may add one, so malware uses it to ride along."""
    import winreg
    found = {}
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\CLSID", 0, winreg.KEY_READ | view) as root:
                for i in range(winreg.QueryInfoKey(root)[0]):
                    name = winreg.EnumKey(root, i)
                    for kind in ("InprocServer32", "LocalServer32"):
                        try:
                            with winreg.OpenKey(root, name + "\\" + kind, 0, winreg.KEY_READ | view) as k:
                                value = winreg.QueryValueEx(k, "")[0]
                        except OSError:
                            continue
                        if isinstance(value, str) and value.strip():
                            found[name, kind, value] = os.path.expandvars(value.strip())
        except OSError:
            pass
    return found


def bad_workshop(folder):
    """Places where downloads and malware land can't be a free zone."""
    p = os.path.normcase(os.path.realpath(folder)).rstrip("\\")
    home = os.path.normcase(os.path.expanduser("~"))
    local, roam, temp = (os.path.normcase(os.path.realpath(os.environ.get(k) or home)) for k in ("LOCALAPPDATA", "APPDATA", "TEMP"))
    never = [home, os.path.join(home, "downloads"), os.path.join(home, "desktop"), os.path.join(home, "documents"), local, roam, temp, os.path.normcase(str(store.HOME)), WIN.rstrip("\\")]
    inside = [os.path.join(home, "downloads"), temp, WIN.rstrip("\\")]
    return len(p) <= 3 or p.startswith("\\\\") or any(p == n or n.startswith(p + os.sep) for n in never) or any(p.startswith(n + os.sep) for n in inside)


def residents(limit=4000):
    """Programs that already live on this PC: running now, in the Start menu or on the desktop, set to start with Windows, and their neighbours."""
    import psutil
    from . import system, uninstall
    first = []
    for p in psutil.process_iter(["exe"]):
        first.append(p.info["exe"])
    for find in (lambda: [getattr(i, "path", "") for i in system.startup_items()], lambda: [s if isinstance(s, str) else (s.get("target") if isinstance(s, dict) else s[-1]) for s in _shortcuts()]):
        try:
            first += find()
        except Exception:
            continue
    out = {}
    for exe in first:
        if exe and os.path.isfile(exe) and exe.lower().endswith(".exe"):
            exe = os.path.realpath(exe)
            if not exe.lower().startswith(WIN):
                out.setdefault(os.path.normcase(exe), exe)
    for exe in list(out.values()):
        folder = os.path.dirname(exe)
        if bad_workshop(folder):      # a program lying in Downloads or on the desktop says nothing about its neighbours
            continue
        for f in os.listdir(folder)[:400]:
            if f.lower().endswith(".exe"):
                p = os.path.join(folder, f)
                out.setdefault(os.path.normcase(p), p)
    return list(out.values())[:limit]


def _shortcuts():
    script = "$w=New-Object -ComObject WScript.Shell; Get-ChildItem -Recurse -ErrorAction SilentlyContinue -Include *.lnk -Path ([Environment]::GetFolderPath('Programs')),([Environment]::GetFolderPath('CommonPrograms')),([Environment]::GetFolderPath('Desktop')),([Environment]::GetFolderPath('CommonDesktopDirectory')) | % { $w.CreateShortcut($_.FullName).TargetPath }"
    import subprocess
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script], capture_output=True, timeout=40, creationflags=subprocess.CREATE_NO_WINDOW).stdout
    return [l.strip() for l in out.decode("utf-8", "replace").splitlines() if l.strip()]


def census(castle, check, progress=lambda done, total: None):
    """Fills the list for the first time. Anything with a warning is not let in, even if it was already here."""
    from concurrent.futures import ThreadPoolExecutor
    paths, refused, done = residents(), [], [0]

    def one(path):
        try:
            if open_to_all(path):
                r = check(path)
                if r.level != "low" and not r.trusted:
                    refused.append(r)
                elif r.publisher and scanner.publisher_name(r.publisher) not in ("Microsoft Windows", "Microsoft Windows Publisher"):
                    castle.publishers[r.publisher] = scanner.publisher_name(r.publisher)
                    for _ in range(20):      # libraries that came with the program and look clean belong to it
                        if not (dll := castle.smuggled(path, True)):
                            break
                        d = check(dll)
                        if d.level != "low":
                            refused.append(d)
                            break
                        castle.files[d.sha256] = d.name
                else:
                    castle.files[r.sha256] = r.name
        except OSError:
            pass
        done[0] += 1
        progress(done[0], len(paths))
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(one, paths))
    castle.save()
    return refused
