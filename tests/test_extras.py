import os, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_all import _tmp
from secondopinion import config, engine, extras
from secondopinion import firstwall; firstwall.ask = lambda *a: None      # samples must not alarm the real antivirus


class T(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp(dir=_tmp.name)
    def put(self, n, d):
        p = os.path.join(self.dir, n)
        with open(p, "wb") as f: f.write(d)
        return p
    def docs(self, n=6): return [self.put(f"d{i}.pdf", b"%PDF-1.7 hello") for i in range(n)]
    def test_scrambled_in_place(self):
        d = self.docs(); w = extras.RansomWatch([self.dir])
        for p in d: self.put(os.path.basename(p), os.urandom(40))
        self.assertEqual(len(w.step()), 6); self.assertEqual(w.step(), [])
    def test_renamed(self):
        d = self.docs(); w = extras.RansomWatch([self.dir])
        for p in d: os.rename(p, p + ".locked")
        self.assertEqual(len(w.step()), 6)
    def test_normal_work_is_quiet(self):
        d = self.docs(8); w = extras.RansomWatch([self.dir])
        for p in d[:3]: self.put(os.path.basename(p), b"%PDF-1.7 edited longer")
        for p in d[3:6]: os.rename(p, p[:-4] + "-final.pdf")
        for p in d[6:]: os.remove(p)
        self.assertEqual(w.step(), [])
    def test_few_changes_are_quiet(self):
        d = self.docs(); w = extras.RansomWatch([self.dir])
        for p in d[:3]: os.rename(p, p + ".bak")
        self.assertEqual(w.step(), [])
    def test_engine_raises_alarm(self):
        d = self.docs(); e = engine.Engine(dict(config.DEFAULTS, ai=False)); stop = threading.Event()
        threading.Thread(target=e._watch_documents, args=(stop, [self.dir], .1), daemon=True).start(); time.sleep(.5)
        for p in d: os.rename(p, p + ".locked")
        self.assertEqual(e.events.get(timeout=5)[0], "ransom"); stop.set()
    def test_shred(self):
        p = self.put("s.txt", b"secret"); extras.shred(p)
        self.assertEqual(os.listdir(self.dir), [])
    def test_shred_refuses(self):
        a = self.put("a.txt", b"x"); os.link(a, os.path.join(self.dir, "b.txt"))
        for p in (a, self.dir, os.path.join(os.environ["SystemRoot"], "win.ini")):
            with self.assertRaises(ValueError): extras.shred(p)
        with open(a, "rb") as f: self.assertEqual(f.read(), b"x")
    def test_views_work(self):
        extras.device_use(); extras.online_programs(); extras.remote_access(); self.assertTrue(extras.deep_roots())


if __name__ == "__main__": unittest.main()
