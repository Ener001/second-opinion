"""Tray icon, single running copy, and starting with Windows."""
import ctypes, os, subprocess, sys, threading, time
from ctypes import wintypes

NAME = "SecondOpinion"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
for f, args in (("CreateMutexW", [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]), ("OpenMutexW", [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]),
                ("CreateEventW", [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]), ("OpenEventW", [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR])):
    getattr(k32, f).argtypes, getattr(k32, f).restype = args, wintypes.HANDLE
k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
k32.SetEvent.argtypes = k32.CloseHandle.argtypes = [wintypes.HANDLE]


class Single:
    """Makes sure only one copy runs. A second copy can ask the first to show itself or quit."""
    def __init__(self, name=NAME):
        self.name = "Local\\" + name
        self.mutex = k32.CreateMutexW(None, False, self.name)
        self.first = ctypes.get_last_error() != 183      # already exists
        self.signals = {}
        if self.first:
            self.signals = {s: k32.CreateEventW(None, False, False, f"{self.name}.{s}") for s in ("show", "quit")}

    def pending(self):
        return [s for s, h in self.signals.items() if k32.WaitForSingleObject(h, 0) == 0]

    def close(self):
        for h in (self.mutex, *self.signals.values()):
            k32.CloseHandle(h)
        self.signals = {}


def tell(signal, name=NAME):
    h = k32.OpenEventW(2, False, f"Local\\{name}.{signal}")
    if h:
        k32.SetEvent(h)
        k32.CloseHandle(h)
    return bool(h)


def is_running(name=NAME):
    h = k32.OpenMutexW(0x100000, False, "Local\\" + name)
    if h:
        k32.CloseHandle(h)
    return bool(h)


def draw_icon(color="#38bdf8", size=256):
    from PIL import Image, ImageDraw
    k = 4
    n = size * k
    im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)

    def side(m):      # shield outline with margin m, in 0..1 units
        def curve(a, b, c):
            return [tuple((1 - t) ** 2 * a[i] + 2 * (1 - t) * t * b[i] + t * t * c[i] for i in (0, 1)) for t in (x / 24 for x in range(25))]
        l, r, t, b = .1 + m, .9 - m, .04 + m, .97 - m * 1.2
        pts = curve((.5, t), (.68, t + .13), (r, t + .13)) + curve((r, .5), (r, .8), (.5, b)) + curve((.5, b), (l, .8), (l, .5)) + curve((l, t + .13), (.32, t + .13), (.5, t))
        return [(x * n, y * n) for x, y in pts]
    d.polygon(side(0), fill=color)
    d.polygon(side(.085), fill="#0c1626")
    d.line([(.33 * n, .5 * n), (.46 * n, .63 * n), (.68 * n, .37 * n)], fill=color, width=round(.085 * n), joint="curve")
    return im.resize((size, size), Image.LANCZOS)


class Tray:
    """Icon near the clock. Menu clicks are only queued, because the window belongs to another thread."""
    def __init__(self, send, guards_on):
        import pystray
        item = pystray.MenuItem
        self.icon = pystray.Icon(NAME, draw_icon(size=64), "Second Opinion", pystray.Menu(
            item("Open Second Opinion", lambda: send("show"), default=True),
            item("Run quick check", lambda: send("quick")),
            item("New file guard", lambda: send("guard"), checked=lambda _: guards_on()),
            pystray.Menu.SEPARATOR,
            item("Quit", lambda: send("quit"))))
        self.state = None
        threading.Thread(target=self.icon.run, daemon=True).start()

    def update(self, color, tip):
        if self.icon.visible and (color, tip) != self.state:
            self.state = (color, tip)
            self.icon.icon, self.icon.title = draw_icon(color, 64), tip[:120]
            self.icon.update_menu()

    def stop(self):
        self.icon.stop()


# ---- start with Windows
def installed():
    return bool(getattr(sys, "frozen", False))


def startup_command(exe=None):
    """What Windows runs when you sign in. Without the installer that is Python with start.pyw from our own folder."""
    if exe or installed():
        return f'"{exe or sys.executable}" --tray'
    quiet = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")      # no black window
    start = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "start.pyw")
    return f'"{quiet if os.path.isfile(quiet) else sys.executable}" "{start}" --tray'


def autostart(value=None, key=RUN_KEY, exe=None):
    """Read the setting, or change it when value is True or False."""
    import winreg
    command = startup_command(exe)
    if value is not None:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
            if value:
                winreg.SetValueEx(k, NAME, 0, winreg.REG_SZ, command)
            else:
                try:
                    winreg.DeleteValue(k, NAME)
                except FileNotFoundError:
                    pass
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
            return winreg.QueryValueEx(k, NAME)[0] == command
    except OSError:
        return False


# ---- restart helper (optional): brings the app back if something other than the user closes it
HELPER = NAME + "Helper"


def _quit_flag():
    from . import store
    store.HOME.mkdir(parents=True, exist_ok=True)
    return store.HOME / "closed-by-user"


def closed_by_user():
    """Called on Quit, updates and uninstall, so the helper stops too instead of bringing the app back."""
    _quit_flag().write_text("1", encoding="utf-8")


def _start(option):
    cmd = [sys.executable, option] if installed() else [sys.executable, "-m", "secondopinion", option]
    folder = os.path.dirname(sys.executable) if installed() else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    subprocess.Popen(cmd, cwd=folder, creationflags=subprocess.CREATE_NO_WINDOW)


def ensure_helper():
    if not is_running(HELPER):
        _start("--helper")


def run_helper(start=_start, sleep=time.sleep, running=is_running, name=HELPER):
    one = Single(name)
    if not one.first:
        return
    flag, restarts, gone = _quit_flag(), [], 0
    flag.unlink(missing_ok=True)
    try:
        while True:
            sleep(.25)
            if flag.exists():
                return
            gone = 0 if running() else gone + 1
            if gone >= 2:
                restarts = [t for t in restarts if time.time() - t < 600] + [time.time()]
                if len(restarts) > 5:      # it keeps crashing, so stop trying
                    return
                start("--restarted")
                gone = -40      # time to start up
    finally:
        one.close()
