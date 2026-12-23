"""Notices new or changed files. Windows reports changes right away, and a full look now and then catches anything it missed."""
import ctypes, os, queue, threading, time
from ctypes import wintypes
from .extras import cloud_only
from .scanner import WATCH_EXT

GUARD_DEPTH = 12
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.CreateFileW.restype = wintypes.HANDLE
k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p]
k32.CancelIoEx.argtypes, k32.CloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p], [wintypes.HANDLE]


def default_folders():
    import winreg
    found = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
        for name in ("Desktop", "{374DE290-123F-4565-9164-39C4925E467B}"):
            try:
                found.append(os.path.expandvars(winreg.QueryValueEx(k, name)[0]))
            except OSError:
                pass
    for extra in (os.path.join(os.path.expanduser("~"), "Downloads"),      # where Nearby Sharing and most transfers land
                  os.path.join(os.environ.get("USERPROFILE", ""), "Bluetooth")):
        if os.path.isdir(extra) and extra not in found:
            found.append(extra)
    return [f for f in found if os.path.isdir(f)] or [os.path.join(os.path.expanduser("~"), d) for d in ("Desktop", "Downloads")]


def files(folder, depth=4, every=False):
    root = os.path.abspath(folder)
    for here, dirs, names in os.walk(root):
        level = 0 if here == root else os.path.relpath(here, root).count(os.sep) + 1
        dirs[:] = dirs if level < depth else []
        for n in names:
            if every or os.path.splitext(n)[1].lower() in WATCH_EXT:
                p = os.path.join(here, n)
                try:
                    if cloud_only(os.stat(p)):      # reading it would download it from OneDrive
                        continue
                except OSError:
                    continue
                yield p


def _state(path):
    try:
        s = os.stat(path)
        return None if cloud_only(s) else (s.st_size, s.st_mtime_ns)
    except OSError:
        return None


def snapshot(folders):
    snap = {}
    for folder in folders:
        for p in files(folder, GUARD_DEPTH):
            if state := _state(p):
                snap[p] = state
    return snap


class Listener:
    """Asks Windows to report every change in a folder and all folders inside it."""
    def __init__(self, folder, out):
        self.folder, self.out = os.path.abspath(folder), out
        # list access, shared with everyone, works on folders
        self.handle = k32.CreateFileW(self.folder, 1, 7, None, 3, 0x02000000, None)
        self.ok = self.handle not in (None, wintypes.HANDLE(-1).value)
        self.stopped = False
        if self.ok:
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()

    def _run(self):
        buffer, got = ctypes.create_string_buffer(60_000), wintypes.DWORD()
        while not self.stopped and k32.ReadDirectoryChangesW(self.handle, buffer, len(buffer), True, 0x1 | 0x2 | 0x8 | 0x10 | 0x40, ctypes.byref(got), None, None):
            if not got.value:
                self.out.put((0, self.folder))      # too many changes at once: look at everything
                continue
            data, at = buffer.raw[:got.value], 0
            while True:
                step, action, size = (int.from_bytes(data[at + o:at + o + 4], "little") for o in (0, 4, 8))
                if action in (1, 3, 5):      # added, changed, renamed to
                    self.out.put((action, os.path.join(self.folder, data[at + 12:at + 12 + size].decode("utf-16-le", "surrogatepass"))))
                if not step:
                    break
                at += step
        if not self.stopped:
            self.ok = False      # for example a removed drive; the full look takes over
        k32.CloseHandle(self.handle)

    def stop(self):
        self.stopped = True
        if self.ok:
            k32.CancelIoEx(self.handle, None)


def watch(folders, on_file, stop, interval=30, settle=.15, longest=3):
    """Calls on_file(path) for each new or changed file. on_file returns False to retry later."""
    changes = queue.SimpleQueue()
    listeners = [Listener(f, changes) for f in folders]      # listen first, so nothing slips in during the first look
    done, waiting = snapshot(folders), {}      # waiting: path -> [first seen, last change, state]
    pause = interval if all(x.ok for x in listeners) else min(interval, 2)
    next_look = time.monotonic() + pause

    def note(path):
        now = time.monotonic()
        w = waiting.setdefault(path, [now, now, None])
        w[1] = now
    while not stop.is_set():
        try:
            action, path = changes.get(timeout=.05 if waiting else .25)
            for _ in range(5000):
                if action == 0:
                    next_look = 0
                elif os.path.splitext(path)[1].lower() in WATCH_EXT:
                    note(path)
                elif action != 3 and os.path.isdir(path):      # a whole folder was moved in
                    for p in files(path, GUARD_DEPTH):
                        note(p)
                action, path = changes.get_nowait()
        except queue.Empty:
            pass
        now = time.monotonic()
        for path, w in list(waiting.items()):
            # normally wait until a file is finished, but one that never stops changing must not dodge the check
            if now - w[1] < settle and now - w[0] < longest:
                continue
            state = _state(path)
            if state is None or done.get(path) == state:
                del waiting[path]
            elif state != w[2] and w[2] is not None and now - w[0] < longest:
                w[1], w[2] = now, state      # still growing
            elif on_file(path) is False:
                w[0] = w[1] = now + 1      # try again in a moment
            else:
                done[path] = state
                del waiting[path]
        if now >= next_look:
            start = time.monotonic()
            seen = snapshot(folders)
            for path, state in seen.items():
                if done.get(path) != state and path not in waiting:
                    waiting[path] = [now, now, state]
            done = {p: s for p, s in done.items() if p in seen}
            pause = interval if all(x.ok for x in listeners) else min(interval, 2)
            next_look = time.monotonic() + max(pause, (time.monotonic() - start) * 5)
    for x in listeners:
        x.stop()
