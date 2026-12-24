"""The practice week: strangers are written down, nobody is stopped."""
import os, subprocess, sys, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_castle import CMD, PY, castle, config, engine, folder, ping, psutil, scanner, write


class T(unittest.TestCase):
    def setUp(self):
        self.run = []; self.e = engine.Engine(dict(config.DEFAULTS, ai=False, wall_guard=True, practice=time.time())); self.e.rehearsal.clear(); self.e.castle = castle.Castle(castle.store.HOME / f"{self.id()}.json"); self.e.castle.save(); self.w = self.e.wall
        py = scanner.signature(PY); self.e.castle.admit_publisher(py[1]) if py[0] == "Valid" else self.e.castle.admit(castle.sha256(PY), "python")
    def tearDown(self):
        for p in self.run: p.kill(); p.wait()
    def start(self, *a, **k): p = subprocess.Popen(a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW, **k); self.run.append(p); return p
    W = ("-n", "20", "127.0.0.1")
    def test_notes_without_stopping(self):
        f = ping("new.exe"); p = self.start(f, *self.W); self.w.rehearse(p.pid); self.assertNotEqual(psutil.Process(p.pid).status(), "stopped")
        (x,) = self.e.rehearsal.seen.values(); self.assertEqual((x["name"], x["asks"], x["level"]), ("new.exe", 1, "low")); self.assertIn("no publisher", x["why"])
        p = self.start(f, *self.W); self.w.rehearse(p.pid); self.assertEqual(self.e.rehearsal.asks(), 1)      # the castle would have remembered
        p = self.start(f, "-n", "21", "127.0.0.1"); self.w.rehearse(p.pid); self.assertEqual((self.e.rehearsal.asks(), len(self.e.rehearsal.seen)), (2, 1))
    def test_citizens_and_scripts(self):
        p = self.start(CMD, "/c", "ping -n 20 127.0.0.1"); self.w.rehearse(p.pid); self.assertFalse(self.e.rehearsal.seen)
        s = write("job.bat", "ping -n 20 127.0.0.1 >nul"); p = self.start(CMD, "/c", s); self.w.rehearse(p.pid); self.assertEqual([x["name"] for x in self.e.rehearsal.seen.values()], ["job.bat"])
    def test_helpers_come_with_their_program(self):
        s = write("job.py", "import subprocess,sys,time\nsubprocess.Popen([sys.argv[1],'-n','20','127.0.0.1'])\ntime.sleep(20)"); f = ping("child.exe"); p = self.start(PY, s, f); self.w.rehearse(p.pid); time.sleep(1)
        for c in psutil.Process(p.pid).children(recursive=True): self.w.rehearse(c.pid); c.kill()
        self.assertEqual([x["name"] for x in self.e.rehearsal.seen.values()], ["job.py"])
    def test_whole_loop_and_saving(self):
        self.e.held = []; stop = threading.Event(); threading.Thread(target=self.w.run, args=(stop,), daemon=True).start(); time.sleep(.6); p = self.start(ping("late.exe"), *self.W); 
        for _ in range(100):
            if any(x["name"] == "late.exe" for x in self.e.rehearsal.seen.values()): break
            time.sleep(.1)
        stop.set()
        self.assertIn("late.exe", [x["name"] for x in self.e.rehearsal.seen.values()]); self.assertNotEqual(psutil.Process(p.pid).status(), "stopped"); self.assertFalse(self.e.held)
        time.sleep(.3); late = lambda r: [x for x in r.seen.values() if x["name"] == "late.exe"]; self.assertEqual(late(castle.Rehearsal()), late(self.e.rehearsal))
    def test_ends_after_a_week(self):
        self.e.tick(); self.assertTrue(self.e.events.empty()); self.e.cfg["practice"] -= castle.WEEK; self.e.tick(); self.assertEqual(self.e.events.get_nowait()[0], "practice-done"); self.e.tick(); self.assertTrue(self.e.events.empty())
    def test_dangerous_ones_are_still_stopped(self):
        f = ping("bad.exe"); real = self.w.check
        def check(p): r = real(p); r.add("x", 90, "test"); return r
        self.w.check = check; p = self.start(f, *self.W); h = self.w.look(p.pid); self.assertTrue(h and h.paused); h.stop()


if __name__ == "__main__":
    unittest.main()
