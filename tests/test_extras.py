import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_all import _tmp
from secondopinion import extras
from secondopinion import firstwall; firstwall.ask = lambda *a: None      # samples must not alarm the real antivirus


class T(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp(dir=_tmp.name)
    def put(self, n, d):
        p = os.path.join(self.dir, n)
        with open(p, "wb") as f: f.write(d)
        return p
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
