"""The installer window. Installs for the current user only, so no administrator rights are needed."""
import ctypes, os, shutil, subprocess, sys, threading, time, tkinter as tk, zipfile
from pathlib import Path
from tkinter import messagebox
from secondopinion import desktop, system, uninstall, widgets as ui

VERSION = "1.2.0"
PAYLOAD = Path(getattr(sys, "_MEIPASS", ".")) / "app.zip"


def unpack(dest):
    """Unpack next to the target first, so a failed update leaves the old version working."""
    dest = Path(dest)
    new, old = dest.with_name(dest.name + ".new"), dest.with_name(dest.name + ".old")
    if dest.exists() and not (dest / uninstall.MARKER).is_file():
        raise RuntimeError(f"{dest} already exists and belongs to something else.")
    for d in (new, old):
        if d.exists():
            shutil.rmtree(d)
    new.mkdir(parents=True)
    with zipfile.ZipFile(PAYLOAD) as z:
        z.extractall(new)
    (new / uninstall.MARKER).write_text(VERSION)
    if dest.exists():
        dest.rename(old)
    try:
        new.rename(dest)
    except OSError:
        if old.exists():
            old.rename(dest)
        raise
    shutil.rmtree(old, ignore_errors=True)
    return dest / "Second Opinion.exe"


def register(exe, on_desktop, at_start):
    import winreg
    programs, desk = uninstall.shortcuts()
    for link, wanted in ((programs, True), (desk, on_desktop)):
        if wanted:
            system._powershell("$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:SO_LINK); $s.TargetPath=$env:SO_EXE; $s.WorkingDirectory=Split-Path $env:SO_EXE; $s.Save()",
                               SO_LINK=str(link), SO_EXE=str(exe))
    desktop.autostart(at_start, exe=str(exe))
    size = sum(f.stat().st_size for f in exe.parent.rglob("*") if f.is_file()) // 1024
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, uninstall.UNINSTALL_KEY) as k:
        for name, value in (("DisplayName", "Second Opinion"), ("DisplayVersion", VERSION), ("DisplayIcon", str(exe)),
                            ("InstallLocation", str(exe.parent)), ("UninstallString", f'"{exe}" --uninstall')):
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
        for name, value in (("EstimatedSize", size), ("NoModify", 1), ("NoRepair", 1)):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, value)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--extract-to":      # for testing: files only, nothing registered
        unpack(sys.argv[2])
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    ui.S = root.winfo_fpixels("1i") / 96
    ui.use("Lagoon")
    px, C = ui.px, ui.C
    root.title("Install Second Opinion")
    root.configure(bg=C["bg"])
    root.resizable(False, False)
    from PIL import ImageTk
    pic = ImageTk.PhotoImage(desktop.draw_icon(size=px(72)))
    root.iconphoto(True, pic)
    tk.Label(root, image=pic, bg=C["bg"]).pack(pady=(px(28), px(10)))
    ui.text(root, "Second Opinion", 20, bold=True).pack()
    ui.text(root, "Explains risky files in plain words.\nWorks next to your main antivirus. Keep that one on.", 10, C["muted"], ).pack(pady=(px(4), px(18)))
    card = ui.Card(root)
    card.pack(fill="x", padx=px(30))
    choice = {}
    for key, name, on in (("desktop", "Add a desktop shortcut", True), ("start", "Start with Windows", False)):
        f = tk.Frame(card, bg=card["bg"])
        f.pack(fill="x", padx=px(20), pady=px(11))
        choice[key] = ui.Toggle(f, on, lambda _: None)
        choice[key].pack(side="right", padx=(px(120), 0))
        ui.text(f, name, 11).pack(side="left")
    status = ui.text(root, "For your account only. No administrator rights needed.", 9, C["muted"])
    status.pack(pady=px(14))
    state = {"done": None, "busy": False}

    def install():
        try:
            desktop.closed_by_user()
            desktop.tell("quit")
            for _ in range(75):
                if not desktop.is_running() and not desktop.is_running(desktop.HELPER):
                    break
                time.sleep(.2)
            else:
                raise RuntimeError("Second Opinion is still open. Quit it and try again.")
            exe = unpack(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Second Opinion")
            register(exe, choice["desktop"].value, choice["start"].value)
            state["done"] = exe
        except Exception as e:
            state["done"] = e

    def click():
        if isinstance(state["done"], Path):
            try:
                subprocess.Popen([str(state["done"])], cwd=str(state["done"].parent), env={k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI", "TCL_", "TK_"))})
            except OSError as e:
                if getattr(e, "winerror", 0) != 4551:
                    messagebox.showerror("Could not open", str(e))
                    return
                messagebox.showwarning("Windows blocked Second Opinion", "Smart App Control in Windows blocks programs that have no paid signature and that it doesn't know yet.\n\n"
                                       "Second Opinion is installed, but it can't start on this PC. Leave Smart App Control on. You can use \"Start Second Opinion.bat\" from the project folder instead, and remove this copy in Windows Settings > Apps.")
            root.destroy()
        elif not state["busy"]:
            state["busy"] = True
            status["text"] = "Installing..."
            threading.Thread(target=install, daemon=True).start()
            root.after(200, wait)

    def wait():
        if state["done"] is None:
            root.after(200, wait)
        elif isinstance(state["done"], Exception):
            messagebox.showerror("Could not install", str(state["done"]))
            state.update(done=None, busy=False)
            status["text"] = "Nothing was changed. You can try again."
        else:
            status.configure(text="Installed. The AI part also needs Ollama.", fg=C["good"])
            button.relabel("Open Second Opinion")
    button = ui.Button(root, "Install", click, "main", 12, 220)
    button.pack(pady=(0, px(28)))
    root.mainloop()


if __name__ == "__main__":
    main()
