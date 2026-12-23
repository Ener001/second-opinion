"""Removes the installed app. Settings and locked-away files are kept."""
import os, subprocess, sys, time, tkinter as tk
from pathlib import Path
from tkinter import messagebox
from . import desktop, store

UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\SecondOpinion"
MARKER = "second-opinion-install.txt"


def shortcuts():
    from .system import _powershell
    out = _powershell("[Environment]::GetFolderPath('Programs'); [Environment]::GetFolderPath('Desktop')").split("\n")
    return [Path(f.strip()) / "Second Opinion.lnk" for f in out if f.strip()]


def run():
    import winreg
    here = Path(sys.executable).parent
    root = tk.Tk()
    root.withdraw()
    if not desktop.installed() or not (here / MARKER).is_file():
        messagebox.showerror("Second Opinion", "This copy was not installed by the installer, so there is nothing to uninstall.")
        return
    n = len(store.items())
    note = f"\n\n{n} locked-away file(s) will stay locked. To get them back, choose No and use Locked away first." if n else ""
    if not messagebox.askyesno("Uninstall Second Opinion?", "The app will be removed. Your settings and history are kept." + note):
        return
    desktop.closed_by_user()
    desktop.tell("quit")
    for _ in range(50):
        if not desktop.is_running() and not desktop.is_running(desktop.HELPER):
            break
        time.sleep(.2)
    desktop.autostart(False)
    for s in shortcuts():
        s.unlink(missing_ok=True)
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except OSError:
        pass
    messagebox.showinfo("Second Opinion", "Second Opinion has been removed.")
    # the running program can't delete itself, so PowerShell removes the folder once it has closed
    subprocess.Popen(["powershell", "-NoProfile", "-Command", "Wait-Process -Id $env:SO_PID -ErrorAction SilentlyContinue; Start-Sleep 1; Remove-Item -LiteralPath $env:SO_DIR -Recurse -Force"],
                     env={**os.environ, "SO_PID": str(os.getpid()), "SO_DIR": str(here)}, cwd=os.environ["SystemRoot"], creationflags=subprocess.CREATE_NO_WINDOW)
