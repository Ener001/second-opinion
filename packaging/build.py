"""Builds the app and its installer. Usage: python packaging/build.py WORK_FOLDER (needs pyinstaller, pystray, pillow, psutil)"""
import shutil, subprocess, sys
from pathlib import Path
here = Path(__file__).resolve().parent
src, work = here.parent, Path(sys.argv[1]).resolve()
sys.path.insert(0, str(src))
from secondopinion.desktop import draw_icon
work.mkdir(parents=True, exist_ok=True)
draw_icon(size=256).save(work / "app.ico", sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])


def pack(name, script, *extra):
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--log-level", "WARN", "--windowed", "--noupx", "--name", name, "--icon", str(work / "app.ico"),
                    "--paths", str(src), "--distpath", str(work / "dist"), "--workpath", str(work / "tmp"), "--specpath", str(work), *extra, str(script)], check=True)


pack("Second Opinion", here / "launcher.py", "--onedir", "--hidden-import", "pystray._win32", "--add-data", f"{src / 'secondopinion' / 'web'};secondopinion/web")
shutil.make_archive(str(work / "app"), "zip", work / "dist" / "Second Opinion")
pack("Second Opinion Setup", here / "setup_app.py", "--onefile", "--add-data", f"{work / 'app.zip'};.")
(src / "dist").mkdir(exist_ok=True)
shutil.copy2(work / "dist" / "Second Opinion Setup.exe", src / "dist")
print("built", src / "dist" / "Second Opinion Setup.exe")
