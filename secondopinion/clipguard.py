"""Copy guard: checks a copied command before it can be pasted. The clipboard text is only looked at, never saved."""
import ctypes, hashlib, os, re, time
from ctypes import wintypes

u, k = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
u.GetClipboardData.argtypes, u.GetClipboardData.restype = [wintypes.UINT], wintypes.HANDLE
u.GetClipboardOwner.restype = wintypes.HWND
k.GlobalLock.argtypes, k.GlobalLock.restype, k.GlobalUnlock.argtypes = [wintypes.HGLOBAL], ctypes.c_void_p, [wintypes.HGLOBAL]
k.GlobalSize.argtypes, k.GlobalSize.restype = [wintypes.HGLOBAL], ctypes.c_size_t
CF_TEXT = 13
# password managers set these to say "don't look at this"
PRIVATE = ("ExcludeClipboardContentFromMonitorProcessing", "Clipboard Viewer Ignore")
LIMIT = 60_000


def number():
    return u.GetClipboardSequenceNumber()


def _get(fmt, limit):
    h = u.GetClipboardData(fmt)
    p = k.GlobalLock(h) if h else None
    if not p:
        return b""
    try:
        return ctypes.string_at(p, min(k.GlobalSize(h), limit))
    finally:
        k.GlobalUnlock(h)


def read():
    """(text, website it came from) or None when it is empty, private, ours or busy."""
    if not u.IsClipboardFormatAvailable(CF_TEXT) or any(u.IsClipboardFormatAvailable(u.RegisterClipboardFormatW(n)) for n in PRIVATE):
        return None
    pid = wintypes.DWORD()
    u.GetWindowThreadProcessId(u.GetClipboardOwner(), ctypes.byref(pid))
    if pid.value == os.getpid():
        return None
    for _ in range(5):
        if u.OpenClipboard(None):
            break
        time.sleep(.03)
    else:
        return None
    try:
        text = _get(CF_TEXT, LIMIT * 2).decode("utf-16-le", "ignore").split("\0", 1)[0]
        source = _get(u.RegisterClipboardFormatW("Chromium internal source URL"), 4000).decode("utf-16-le", "ignore").split("\0", 1)[0]
    finally:
        u.CloseClipboard()
    site = re.match(r"https?://([^/:?#]+)", source)
    return text, site.group(1) if site else ""


def mark(text):
    return hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()


class CopyGuard:
    def __init__(self, check, alarm, ignored=lambda: ()):
        self.check, self.alarm, self.ignored = check, alarm, ignored

    def look(self, got):
        if not got or not got[0].strip() or mark(got[0]) in self.ignored():
            return None
        r = self.check(got[0])
        if r.local_level == "high":
            self.alarm(got[0], got[1], r)
            return r

    def run(self, stop, interval=.2):
        last = number()
        while not stop.wait(interval):
            now = number()
            if now != last:
                last = now
                try:
                    self.look(read())
                except Exception:      # a strange clipboard must never stop the guard
                    pass
