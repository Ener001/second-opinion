"""The first wall: asks the antivirus that is already on this PC. Windows passes the question on (AMSI), so nothing leaves the PC because of us."""
import ctypes, os, threading
from ctypes import wintypes

MAX = 32 << 20
FOUND = 32768
_lock, _state = threading.Lock(), {}


def _open():
    if "scan" not in _state:
        try:
            dll = ctypes.WinDLL(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "amsi.dll"))
            context = ctypes.c_void_p()
            dll.AmsiScanBuffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p, wintypes.ULONG, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            dll.AmsiOpenSession.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            dll.AmsiCloseSession.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            _state["scan"] = (dll, context) if dll.AmsiInitialize(ctypes.c_wchar_p("Second Opinion"), ctypes.byref(context)) == 0 else None
        except OSError:
            _state["scan"] = None
    return _state["scan"]


def ask(name, data):
    """True when the antivirus warns, False when it does not, None when it can't be asked. False does not mean safe."""
    with _lock:
        ready = _open()
        if not ready or not data or len(data) > MAX:
            return None
        dll, context = ready
        # each question gets its own session: without one, some antiviruses join all questions together and flag everything after one hit
        result, session = ctypes.c_int(), ctypes.c_void_p()
        if dll.AmsiOpenSession(context, ctypes.byref(session)) != 0:
            return None
        try:
            if dll.AmsiScanBuffer(context, data, len(data), str(name)[:200], session, ctypes.byref(result)) != 0:
                return None
        finally:
            dll.AmsiCloseSession(context, session)
        return result.value >= FOUND


def judge(r, data):
    """Adds the first wall's answer to a report."""
    answer = ask(r.name, data)
    r.first = {True: "warned", False: "quiet"}.get(answer, "")
    if answer:
        r.add("first-wall", 100, "Your main antivirus recognises this as harmful")
    return r


def judge_file(r):
    try:
        if os.path.getsize(r.path) <= MAX:
            with open(r.path, "rb") as f:
                judge(r, f.read())
    except OSError:
        pass
    return r
