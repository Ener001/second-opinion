import os, sys, unittest, uuid, winreg
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secondopinion import desktop


class T(unittest.TestCase):
    def test_single_copy_and_signals(self):
        n = "SOTest" + uuid.uuid4().hex
        a = desktop.Single(n); b = desktop.Single(n)
        self.assertTrue(a.first); self.assertFalse(b.first); b.close()
        self.assertEqual(a.pending(), []); self.assertTrue(desktop.tell("show", n))
        self.assertEqual(a.pending(), ["show"]); self.assertEqual(a.pending(), [])
        a.close(); self.assertFalse(desktop.is_running(n)); self.assertFalse(desktop.tell("quit", n))
    def test_autostart(self):
        key = r"Software\SecondOpinionTest" + uuid.uuid4().hex      # never the real startup list
        try:
            self.assertFalse(desktop.autostart(key=key, exe="C:\\a b\\x.exe"))
            self.assertTrue(desktop.autostart(True, key, "C:\\a b\\x.exe"))
            self.assertFalse(desktop.autostart(key=key, exe="C:\\other.exe"))
            self.assertFalse(desktop.autostart(False, key, "C:\\a b\\x.exe")); desktop.autostart(False, key)
        finally:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
    def test_starts_from_any_folder(self):      # what Windows does when you sign in, with a harmless option instead of --tray
        import shlex, shutil, subprocess, tempfile, time
        command = desktop.startup_command(); exe, start, option = shlex.split(command.replace("\\", "\\\\")); self.assertTrue(os.path.isfile(exe) and os.path.isfile(start)); self.assertEqual(option, "--tray")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            home = os.path.join(d, "a folder & more"); os.makedirs(os.path.join(home, "secondopinion")); shutil.copy(start, home)      # a stand-in app that only notes how it was started
            with open(os.path.join(home, "secondopinion", "__main__.py"), "w") as f: f.write("import os,sys\nopen('seen.txt','w').write(os.getcwd()+'|'+' '.join(sys.argv[1:]))")
            subprocess.Popen(command.replace(start, os.path.join(home, "start.pyw")), cwd=os.environ["SystemRoot"]); seen = os.path.join(home, "seen.txt")
            for _ in range(50):
                time.sleep(.1)
                if os.path.isfile(seen) and os.path.getsize(seen): break
            with open(seen) as f: self.assertEqual(f.read(), os.path.realpath(home) + "|--tray")
    def test_guard_only_skips_our_own_entry(self):
        import tempfile, threading, time
        os.environ.setdefault("SECONDOPINION_HOME", tempfile.mkdtemp())
        from secondopinion import config, engine, system
        ours = system.StartupItem("SecondOpinion", desktop.startup_command(), sys.executable); other = system.StartupItem("SecondOpinion", f'"{sys.executable}" C:\\x\\other.py', sys.executable)
        items, real, e, stop = [], system.startup_items, engine.Engine(dict(config.DEFAULTS, ai=False)), threading.Event(); system.startup_items = lambda: list(items); e._queue = lambda *a: None
        try:
            threading.Thread(target=e._watch_startup, args=(stop, .05), daemon=True).start(); time.sleep(.2); items.append(ours); time.sleep(.3); self.assertTrue(e.events.empty()); items.append(other)
            self.assertEqual(e.events.get(timeout=3), ("startup", other))
        finally: stop.set(); system.startup_items = real


if __name__ == "__main__": unittest.main()
