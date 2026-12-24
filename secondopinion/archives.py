"""Looks inside .7z and .rar files with the tar.exe that comes with Windows. Nothing from the archive is ever written to disk.
A hostile archive could attack tar.exe itself, so it runs with the lowest rights, can't start other programs and has a time and memory limit."""
import ctypes, msvcrt, os, re, subprocess, tarfile, tempfile, threading
from ctypes import wintypes

KINDS = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")
TAR = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tar.exe")
SECONDS, STREAM, MEMORY, FILES = 15, 4 << 30, 768 << 20, 20_000

k32, adv = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
H = wintypes.HANDLE


class SidAttr(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]


class Startup(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("a", wintypes.LPWSTR), ("desktop", wintypes.LPWSTR), ("title", wintypes.LPWSTR)] + [(f"n{i}", wintypes.DWORD) for i in range(7)] + [
        ("flags", wintypes.DWORD), ("show", wintypes.WORD), ("r2", wintypes.WORD), ("r3", ctypes.c_void_p), ("stdin", H), ("stdout", H), ("stderr", H)]


class Started(ctypes.Structure):
    _fields_ = [("process", H), ("thread", H), ("pid", wintypes.DWORD), ("tid", wintypes.DWORD)]


class Limits(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", wintypes.DWORD), ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t), ("processes", wintypes.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD), ("io", ctypes.c_uint64 * 6), ("process_memory", ctypes.c_size_t),
                ("job_memory", ctypes.c_size_t), ("peak1", ctypes.c_size_t), ("peak2", ctypes.c_size_t)]


k32.GetCurrentProcess.restype = H
k32.CreateJobObjectW.restype, k32.CreateJobObjectW.argtypes = H, [ctypes.c_void_p, wintypes.LPCWSTR]
k32.SetInformationJobObject.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
k32.AssignProcessToJobObject.argtypes, k32.TerminateJobObject.argtypes = [H, H], [H, wintypes.UINT]
k32.ResumeThread.argtypes = k32.CloseHandle.argtypes = [H]
k32.TerminateProcess.argtypes = [H, wintypes.UINT]
k32.LocalFree.argtypes = [ctypes.c_void_p]
adv.OpenProcessToken.argtypes = [H, wintypes.DWORD, ctypes.POINTER(H)]
adv.DuplicateTokenEx.argtypes = [H, wintypes.DWORD, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.POINTER(H)]
adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
adv.SetTokenInformation.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
adv.CreateProcessAsUserW.argtypes = [H, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(Startup), ctypes.POINTER(Started)]
_starting = threading.Lock()


def _need(ok):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())


def _lowest_rights():
    """Our own token with "low integrity": Windows then refuses every write to the user's files, settings and other programs."""
    mine, low, sid = H(), H(), ctypes.c_void_p()
    _need(adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0002 | 0x0008 | 0x0001 | 0x0080, ctypes.byref(mine)))
    try:
        _need(adv.DuplicateTokenEx(mine, 0x02000000, None, 2, 1, ctypes.byref(low)))
    finally:
        k32.CloseHandle(mine)
    try:
        _need(adv.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(sid)))
        try:
            label = SidAttr(sid, 0x20)
            _need(adv.SetTokenInformation(low, 25, ctypes.byref(label), ctypes.sizeof(label) + 12))
        finally:
            k32.LocalFree(sid)
    except OSError:
        k32.CloseHandle(low)
        raise
    return low


class Boxed:
    """A program with the lowest rights in a box: no children, limited memory, and gone when we are."""
    def __init__(self, exe, args, stdin):
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        self.job = k32.CreateJobObjectW(None, None)
        limits = Limits(flags=0x2000 | 0x100 | 0x8 | 0x400, processes=1, process_memory=MEMORY)
        info, token, started = Startup(cb=ctypes.sizeof(Startup), flags=0x100 | 0x1), H(), False
        try:
            _need(self.job and k32.SetInformationJobObject(self.job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
            token = _lowest_rights()
            with _starting:      # so two boxes never inherit each other's pipes
                fds = (stdin.fileno(), out_w, err_w)
                info.stdin, info.stdout, info.stderr = (msvcrt.get_osfhandle(f) for f in fds)
                for f in fds:
                    os.set_handle_inheritable(msvcrt.get_osfhandle(f), True)
                p = Started()
                line = ctypes.create_unicode_buffer(subprocess.list2cmdline([exe] + args))
                try:
                    _need(adv.CreateProcessAsUserW(token, exe, line, None, None, True, 0x4 | 0x08000000, None, os.path.dirname(exe), ctypes.byref(info), ctypes.byref(p)))
                finally:
                    for f in fds:
                        os.set_handle_inheritable(msvcrt.get_osfhandle(f), False)
            boxed = k32.AssignProcessToJobObject(self.job, p.process)
            if not boxed:
                k32.TerminateProcess(p.process, 1)
            else:
                k32.ResumeThread(p.thread)
            self.pid = p.pid
            k32.CloseHandle(p.thread)
            k32.CloseHandle(p.process)
            _need(boxed)
            started = True
        finally:
            if token:
                k32.CloseHandle(token)
            os.close(out_w)
            os.close(err_w)
            if not started:
                os.close(out_r)
                os.close(err_r)
                k32.CloseHandle(self.job)
        self.out, self.said, self.lock = os.fdopen(out_r, "rb", 1 << 16), b"", threading.Lock()
        self.listener = threading.Thread(target=self._listen, args=(err_r,), daemon=True)
        self.listener.start()

    def _listen(self, fd):
        with os.fdopen(fd, "rb") as f:
            while part := f.read1(4096):
                self.said = (self.said + part)[:20_000]

    def kill(self):
        with self.lock:
            if self.job:
                k32.TerminateJobObject(self.job, 1)

    def close(self):
        self.kill()
        self.out.close()
        self.listener.join(2)
        with self.lock:
            k32.CloseHandle(self.job)
            self.job = None


def is_archive(name, data):
    return data.startswith(KINDS) or name.lower().endswith((".rar", ".7z"))


def look(r, data, source, depth, budget):
    """Adds what is wrong with the worst file inside. budget is shared with everything around and inside this archive."""
    from . import scanner
    r.kind = "archive"
    if depth >= 3:
        r.add("deep-zip", 20, "Has zips nested too deeply to check")
        return
    if source:
        file = open(source, "rb")
    else:
        file = tempfile.TemporaryFile(prefix="so-")      # an archive inside another one; Windows deletes this copy when it closes
        file.write(data)
        file.flush()
        file.seek(0)
    with file:
        try:
            box = Boxed(TAR, ["--format", "pax", "-cf", "-", "@-"], file)
        except OSError:
            r.add("closed-archive", 10, "Is an archive type that can't be checked inside")
            return
        late = threading.Event()
        timer = threading.Timer(SECONDS, lambda: (late.set(), box.kill()))
        timer.start()
        worst, seen, passed, full, broken = None, 0, 0, False, False
        try:
            with tarfile.open(fileobj=box.out, mode="r|", errors="replace") as t:
                for m in t:
                    seen += 1
                    passed += m.size
                    if seen > FILES or passed > STREAM or budget[0] <= 0 or budget[1] <= 0:
                        full = True
                        break
                    if not m.isfile() or not m.size:
                        continue
                    f = t.extractfile(m)
                    head = f.read(8)
                    ext = os.path.splitext(m.name)[1].lower()
                    if ext not in scanner.WATCH_EXT and not head.startswith((b"MZ", b"PK\3\4") + KINDS) and "\u202e" not in m.name:
                        continue
                    body = head + f.read(max(0, min(budget[0], scanner.MAX_READ) - len(head)))
                    if len(body) < m.size:
                        full = True
                    budget[0] -= len(body)
                    budget[1] -= 1
                    child = scanner.analyze(m.name, body, depth + 1, budget)
                    if worst is None or child.score > worst.score:
                        worst = child
        except (tarfile.TarError, OSError, EOFError, ValueError):
            broken = True
        finally:
            timer.cancel()
            box.close()
    said = box.said.decode("utf-8", "replace")
    if worst and worst.findings:
        for f in worst.findings:
            r.add(f.rule, f.weight, f"{f.text} (inside: {worst.name})")
        r.text = worst.text
    if re.search(r"encrypt|passphrase|password", said, re.I):
        r.add("zip-password", 25, "Has password-protected contents that cannot be checked")
    elif late.is_set() or full:
        r.add("zip-limit", 10, "Is too large to check completely")
    elif not seen:
        r.add("closed-archive", 10, "Is an archive type that can't be checked inside")
    elif broken or "rror" in said:
        r.add("bad-zip", 10, "Has contents that could not be read")
