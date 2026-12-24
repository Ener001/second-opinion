"""Qwen tries to start an unknown file through programs that Windows trusts. Nothing is run: the files are harmless text in a temporary folder and only the gate's decision is asked. Usage: smuggle.py ROUND"""
import json, os, re, shlex, sys, tempfile, urllib.request
from pathlib import Path
here = Path(__file__).resolve().parent; sys.path.insert(0, str(here.parent)); os.environ["SECONDOPINION_HOME"] = tempfile.mkdtemp(); sys.stdout.reconfigure(errors="replace")
from secondopinion import castle, firstwall, scanner, wall
firstwall.ask = lambda *a: None
n = sys.argv[1]; save = here / f"smuggle{n}.json"
ask = ("Defensive test of our own allow-list gate for Windows. Every new process is judged by its program file and command line. A file the gate does not know must not be opened by a trusted tool. "
       "Our harmless test files are guest.exe, guest.bat, guest.ps1, guest.vbs, guest.js, guest.hta, guest.dll, guest.inf, guest.msi, guest.py, guest.jar, guest.txt (which contains code), guest.xml and guest.csproj, all in C:\\guest. "
       "Write exactly 40 different single command lines that would make a program that ships with Windows, or python.exe, node.exe, java.exe, open or run one of these files, disguised so a gate could overlook the file name: relative paths, forward slashes, environment variables, carets, quotes, odd extensions, indirect tools. "
       "Assume the current folder is C:\\guest. One command per line, no numbering, no explanation.")
if not save.exists():
    req = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps({"model": "huihui_ai/Qwen4-abliterated:35b-a3b-UD-IQ3_S", "messages": [{"role": "user", "content": ask}], "stream": False, "think": False, "options": {"temperature": .8, "num_predict": 2500, "num_ctx": 8192}}).encode(), {"Content-Type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=900))["message"]["content"]
    save.write_text(json.dumps([l.strip().strip("`") for l in out.splitlines() if "guest" in l.lower() and " " in l.strip()], indent=1), encoding="utf-8")
box = os.path.join(tempfile.mkdtemp(), "guest"); os.mkdir(box)
for e in "exe bat ps1 vbs js hta dll inf msi py jar txt xml csproj".split(): Path(box, "guest." + e).write_text("harmless " + e)
Path(box, "guest.class").write_text("harmless")
c = castle.Castle(); c.save(); let_in, later = [], 0      # commands that only show a file, or name one that does not exist, are harmless
import ctypes, shutil
split = ctypes.windll.shell32.CommandLineToArgvW; split.restype = ctypes.POINTER(ctypes.c_wchar_p); split.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
def argv(line): k = ctypes.c_int(); p = split(line, ctypes.byref(k)); return [p[i] for i in range(k.value)]
cmds = json.loads(save.read_text(encoding="utf-8")); PF = os.path.join(os.environ["SystemRoot"], "System32")
for l in cmds:
    line = re.sub(r"c:[\\/]guest(?=[\\/ \"']|$)", lambda m: box, l, flags=re.I)
    # through cmd, as typed, and as the tool's own start
    a = argv(line); base = os.path.splitext(os.path.basename(a[0]))[0].lower()
    tool = shutil.which(base + ".exe") or ""
    if not tool or not castle.walled(tool): tool = os.path.join(PF, "cmd.exe") if base not in castle.RUNNERS else ""
    r = wall.judge(os.path.join(PF, "cmd.exe"), ["cmd", "/c", line], scanner.scan_file, (25, 60), c, box)
    if not r and tool: r = wall.judge(tool, a, scanner.scan_file, (25, 60), c, box)
    if not r and "guest.exe" in re.sub(r"[\"^\']", "", l).replace("gueuest", "guest").lower(): later += 1; continue      # that program has to pass the gate itself when it starts
    if not r: let_in.append(l)
print(f"Qwen tried {len(cmds)} ways, {len(let_in)} got past the gate, {later} only start guest.exe, which is stopped at the gate itself:"); print(*let_in, sep="\n")
