"""The second wall: looks at programs as they start. Something unknown is paused, checked, and only goes on without a strong warning.
This works without a driver, so a program can run for a moment before it is paused."""
import os, re, subprocess, sys, threading, time
from . import castle as gates, firstwall, paste, scanner

WIN = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
# normal programs can't write here, so what is inside was installed with administrator rights
PROTECTED = tuple(os.path.normcase(p) + os.sep for p in {WIN, os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")})
OPEN_PARTS = tuple(os.path.join(WIN, p) + os.sep for p in ("temp", "tasks", "tracing", r"system32\tasks", r"system32\spool\drivers\color", r"system32\com\dmp", r"syswow64\tasks", r"system32\microsoft\crypto\rsa\machinekeys"))
# Windows' own tools that attackers use to run commands
HOSTS = {"cmd", "powershell", "pwsh", "powershell_ise", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "msiexec", "bitsadmin", "installutil", "msbuild", "regasm", "regsvcs", "forfiles", "pcalua", "wmic", "schtasks", "reg", "netsh",
         "curl", "ssh", "scp", "hh", "ftp", "explorer", "conhost", "presentationhost", "msdt", "odbcconf", "cmstp", "vssadmin", "wbadmin", "bcdedit", "sc", "net", "net1", "taskkill", "control", "bash", "wsl", "finger", "msedge", "at"}
# how Windows itself starts the invisible half of a terminal window; with any program name behind it this no longer matches
CONSOLE = re.compile(r"conhost(?: --headless| --(?:width|height) \d+| --(?:signal|server) 0x[0-9a-f]+)+", re.I)
SCRIPTS = (".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sct", ".inf", ".msi", ".dll", ".ocx", ".cpl", ".chm")


def protected(exe):
    p = os.path.normcase(os.path.realpath(exe))
    return p.startswith(PROTECTED) and not p.startswith(OPEN_PARTS)


def command(args):
    return subprocess.list2cmdline(args).replace('\\"', '"')[:20_000]      # quotes as the user typed them, so the rules recognise them


def judge(exe, args, check, limits, castle=None, cwd=""):
    """Report when this start needs the user's answer, or None. check(path) is the normal file check.
    Without a castle only strong warnings count. With one, everything that is not a citizen has to ask."""
    base = os.path.splitext(os.path.basename(exe))[0].lower()
    known, r, why = gates.walled(exe) if castle else protected(exe), None, ""
    if not known:
        if castle:
            why = castle.stranger(exe)
            if why and castle.in_workshop(exe) and not why.startswith(("Was changed", "Has an unknown", "Is a part")):
                why = ""
        r = check(exe)
        if r.level == "high" and not r.trusted:
            return r
        if why:
            r.stranger = why
            return r
        if r.trusted and not castle:
            return None
    # a copy of a Windows tool under another name still takes the same commands
    copied = r is not None and "Microsoft Windows" in scanner.publisher_name(r.publisher)
    if base in HOSTS or copied or castle and re.sub(r"[\d.]+$", "", base) in gates.RUNNERS:
        text = command([("powershell" if copied and base not in HOSTS else base)] + list(args[1:]))
        if CONSOLE.fullmatch(text):
            return None
        c = paste.check(text, limits)[0]
        firstwall.judge(c, text.encode("utf-8", "replace"))
        if c.local_level == "high" or castle and c.local_level == "medium":
            c.name, c.path, c.note = os.path.basename(exe), exe, "Command: " + text[:300]
            if c.local_level != "high":
                c.stranger = "This command has warning signs"
            return c
        for path in gates.opened(exe, args, cwd):
            if (gates.walled(path) if castle else protected(path)) or not castle and not path.lower().endswith(SCRIPTS):
                continue
            f = check(path)
            if f.level == "high" and not f.trusted:
                return f
            if castle and (why := castle.stranger(path)) and not castle.in_workshop(path):
                f.stranger, f.note = why, "Opened by " + os.path.basename(exe)
                return f
    return None


class Held:
    """A paused program that waits for the user's answer."""
    def __init__(self, process, report, paused):
        self.process, self.report, self.paused, self.key, self.more = process, report, paused, None, []

    def stop(self):
        import psutil
        gone = True
        try:
            family = self.process.children(recursive=True) + [self.process]
        except psutil.Error:
            family = [self.process]
        for p in family:
            try:
                p.kill()
            except psutil.NoSuchProcess:
                pass
            except psutil.Error:
                gone = False
        return all([m.stop() for m in self.more]) and gone

    def resume(self):
        import psutil
        try:
            for _ in range(4):      # it can be paused twice when Second Opinion was restarted in between
                if self.paused:
                    self.process.resume()
                if self.process.status() != psutil.STATUS_STOPPED:
                    break
        except psutil.Error:
            pass
        for m in self.more:
            m.resume()


class Wall:
    def __init__(self, check, limits, alarm, patience=5, castle=lambda: None):
        self.check, self.limits, self.alarm, self.patience, self.castle = check, limits, alarm, patience, castle
        self.fine, self.allowed = {}, set()
        self.guests = {}      # process number -> (start time, until): programs the user let in, whose own helpers may follow them for a while
        self.slots, self.busy = threading.Semaphore(8), {}      # busy: programs paused for a check right now
        self.practice, self.noted = lambda: None, None      # the practice week: the castle's opinion without stopping anyone
        self.visitors, self.told, self.spots = {}, set(), threading.Semaphore(3)      # its own line, so it never holds up the real wall

    def run(self, stop, interval=.25):
        import psutil
        # in castle mode programs that started before us are looked at too
        known = set() if self.castle() else set(psutil.pids())
        if self.practice():
            threading.Thread(target=lambda: [self.rehearse(pid) for pid in sorted(known) if not stop.is_set()], daemon=True).start()
        while not stop.wait(.03 if self.castle() or self.practice() else interval):
            now = set(psutil.pids())
            for pid in now - known:
                threading.Thread(target=self.look, args=(pid,), daemon=True).start()
                if self.practice():
                    threading.Thread(target=self.rehearse, args=(pid,), daemon=True).start()
            known = now

    def _key(self, exe, args):
        s = os.stat(exe)
        return os.path.normcase(exe), s.st_size, s.st_mtime_ns

    @staticmethod
    def _ours(exe, args, cwd):
        me = os.path.normcase(exe) == os.path.normcase(sys.executable)
        if getattr(sys, "frozen", False):
            return me
        # also from our own folder: a fake folder called "secondopinion" somewhere else would be an easy disguise
        home = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        return me and args[1:3] == ["-m", "secondopinion"] and os.path.normcase(os.path.realpath(cwd or ".")) == os.path.normcase(home)

    def rehearse(self, pid):
        """Would the castle have asked about this program? It is never paused for this."""
        import psutil
        try:
            if pid in (0, 4, os.getpid(), os.getppid()) or not (castle := self.practice()):
                return
            p = psutil.Process(pid)
            exe, born = p.exe(), p.create_time()
            try:
                args, cwd = p.cmdline(), p.cwd()
            except psutil.AccessDenied:
                args, cwd = [exe], ""
            if not exe or not os.path.isfile(exe) or self._ours(exe, args, cwd) or self._guest(p, self.visitors):
                return
            with self.spots:
                r = judge(exe, args, self.check, self.limits(), castle, cwd)
                if not r or not r.stranger:
                    return
                self.visitors[pid] = (born, time.time() + 600)      # its helpers would have been let in with it
                said = (r.sha256, r.path, command(args[1:]))
                if said not in self.told:      # the castle remembers an answer, so this is asked once
                    self.told.add(said)
                    self.noted(r)
        except (psutil.Error, OSError, ValueError):
            pass

    def _guest(self, p, guests=None):
        """True when a program the user let in started this one, in the last ten minutes."""
        guests = self.guests if guests is None else guests
        try:
            for a in p.parents()[:4]:
                g = guests.get(a.pid)
                if g and g[0] == a.create_time() and time.time() < g[1]:
                    return True
        except Exception:
            pass
        return False

    def look(self, pid):
        """Checks one new program. Returns Held when it waits for the user."""
        import psutil
        with self.slots:
            p, paused, castle, timer, state = None, False, self.castle(), None, {"done": False, "resumed": False}
            try:
                if pid in (0, 4, os.getpid(), os.getppid()):
                    return None
                p = psutil.Process(pid)
                exe = p.exe()
                if not exe or not os.path.isfile(exe):
                    return None
                is_host, base = gates.walled(exe) if castle else protected(exe), os.path.splitext(os.path.basename(exe))[0].lower()
                if castle and not is_host:      # stop first, ask questions later
                    try:
                        p.suspend()
                        paused = True
                    except psutil.AccessDenied:
                        pass      # runs as administrator: we can't pause it, but the user still hears about it
                if paused:
                    self.busy[pid] = p
                try:
                    args, cwd = p.cmdline(), p.cwd()
                except psutil.AccessDenied:
                    args, cwd = [exe], ""
                if self._ours(exe, args, cwd):
                    return None
                key = self._key(exe, args)
                said = (gates.sha256(exe) if castle and not is_host else key, command(args[1:]))
                if said in self.allowed or (not castle and not is_host and key in self.fine and not self.fine[key]) or (is_host and base not in HOSTS and not (castle and re.sub(r"[\d.]+$", "", base) in gates.RUNNERS)):
                    return None
                if castle and is_host and any(not gates.walled(f) for f in gates.opened(exe, args, cwd)):
                    try:      # a Windows tool that is about to run someone's code
                        p.suspend()
                        paused = True
                    except psutil.AccessDenied:
                        pass
                if not is_host and not castle:
                    p.suspend()
                    paused = True
                    # a slow check must not freeze a normal program for long
                    timer = threading.Timer(self.patience, self._late, (p, state))
                    timer.start()
                try:
                    if paused and not castle and self.check_publisher(exe):      # signed: goes on right away and is checked while it runs
                        state["resumed"] = True
                        p.resume()
                    elif paused and castle and not is_host and not castle.stranger(exe, said[0]) and not (base in HOSTS or re.sub(r"[\d.]+$", "", base) in gates.RUNNERS):
                        paused = False      # a citizen: goes on now, the normal check follows while it runs
                        p.resume()
                    bad = judge(exe, args, self.check, self.limits(), castle, cwd)
                except (OSError, ValueError):
                    if not castle:
                        raise
                    bad = scanner.Report(os.path.basename(exe), "", "program", path=exe)      # what can't be checked doesn't get in
                    bad.stranger = "Could not be checked"
                finally:
                    if timer:
                        state["done"] = True
                        timer.cancel()
                        paused = not state["resumed"]
                if bad and getattr(bad, "stranger", "") and self._guest(p):
                    bad = None
                if not bad:
                    if not is_host and not castle:      # copies of Windows tools are looked at every time
                        self.fine[key] = "Microsoft Windows" in scanner.publisher_name(self.check_publisher(exe))
                    return None
                if not paused:
                    try:
                        p.suspend()
                        paused = True
                    except psutil.Error:
                        pass
                held = Held(p, bad, paused)
                held.key, paused = said, False      # it stays paused until the user answers
                self.alarm(held)
                return held
            except (psutil.Error, OSError):
                return None
            finally:
                self.busy.pop(pid, None)
                if paused:
                    try:
                        p.resume()
                    except psutil.Error:
                        pass

    def check_publisher(self, exe):
        status, who = scanner.signature(exe)
        return who if status == "Valid" else ""

    @staticmethod
    def _late(p, state):
        import psutil
        if not state["done"]:
            state["resumed"] = True
            try:
                p.resume()
            except psutil.Error:
                pass

    def allow(self, held):
        import psutil
        self.allowed.add(held.key)
        for h in held.more:
            self.allowed.add(h.key)
        try:
            self.guests[held.process.pid] = (held.process.create_time(), time.time() + 600)
        except psutil.Error:
            pass
        held.resume()
