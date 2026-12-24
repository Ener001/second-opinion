"""Ransomware stopper. The "attackers" are small scripts that only touch dummy files in a temporary folder made here."""
import io, json, os, subprocess, sys, tempfile, threading, time, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); os.environ["SECONDOPINION_HOME"] = _tmp.name
import psutil
from secondopinion import config, engine, firstwall, shelter, store
firstwall.ask = lambda *a: None
assert str(store.HOME) == _tmp.name
PDF = b"%PDF-1.7\n" + b"text " * 4000 + b"\n%%EOF"
def docx(n=1):
    b = io.BytesIO(); z = zipfile.ZipFile(b, "w"); z.writestr("word/document.xml", "hello " * 900 * n); z.close(); return b.getvalue()
_known = {}      # signatures of running programs, looked up once for all tests
SCRIPT = r'''import os,sys,time
folder,how,pause=sys.argv[1],sys.argv[2],float(sys.argv[3])
time.sleep(1)
for n in sorted(os.listdir(folder)):
    p=os.path.join(folder,n); s=os.path.getsize(p)
    if how=="new":
        open(p+".locked","wb").write(os.urandom(s)); os.remove(p)
    elif how=="decoy":
        d=open(p,"rb").read(); open(p+".locked","wb").write(os.urandom(s)); open(p,"wb").write(d[:9]+b"clean PK\x05\x06 %%EOF")
    elif how=="mapped":
        import mmap
        f=open(p,"r+b"); m=mmap.mmap(f.fileno(),0); m[:]=os.urandom(s); m.flush(); m.close(); f.close()
    elif how=="empty":
        open(p,"wb").close()
    elif how=="rename":
        open(p,"r+b").write(os.urandom(s)); os.rename(p,os.path.splitext(p)[0]+".x7")
    elif how=="start":
        open(p,"r+b").write(os.urandom(4096))
    elif how=="keep-start":
        f=open(p,"r+b"); f.seek(200); f.write(os.urandom(s-200)); f.close()
    else:
        open(p,"wb").write(os.urandom(s))
        if how=="old-date": os.utime(p,(1e9,1e9))
    time.sleep(pause)
print("done",flush=True)
time.sleep(60)
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(dir=_tmp.name)); self.stop, self.run_ = threading.Event(), []
        self.e = engine.Engine(dict(config.DEFAULTS, ai=False)); self.e.may_pause = lambda pid: pid in self.ours(); self.e.spares = shelter.Spares(tempfile.mkdtemp(dir=_tmp.name))
    def tearDown(self):
        self.stop.set(); self.e.close_held(); self.e.spares.close()
        for p in self.run_: p.kill(); p.stdout.close(); p.wait()
    def ours(self):      # nothing else on this PC may be paused or closed by a test
        out = set()
        for p in self.run_:
            try: out |= {p.pid} | {c.pid for c in psutil.Process(p.pid).children(recursive=True)}
            except psutil.Error: pass
        return out
    def put(self, n, d):
        p = os.path.join(self.dir, n)
        with open(p, "wb") as f: f.write(d)
        return p
    def read(self, p):
        with open(p, "rb") as f: return f.read()
    def docs(self, n=60): return [self.put(f"d{i:03}" + (".pdf" if i % 2 else ".docx"), PDF if i % 2 else docx()) for i in range(n)]
    def watch(self): threading.Thread(target=self.e._watch_documents, args=(self.stop, [self.dir]), daemon=True).start(); time.sleep(.8)
    def know(self):
        self.e.signed = _known
        if not _known: s = threading.Event(); threading.Thread(target=self.e._know_programs, args=(s,), daemon=True).start(); time.sleep(9); s.set()
    def attacker(self, how, pause=.03):
        p = subprocess.Popen([sys.executable, "-c", SCRIPT, self.dir, how, str(pause)], stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW); self.run_.append(p); return p
    def alarm(self, wait=8):
        end = time.time() + wait
        while time.time() < end:
            try: k, v = self.e.events.get(timeout=.2)
            except Exception: continue
            if k == "ransom": return v
    def good(self):
        def fine(p):
            try: return not shelter.scrambled(p)
            except OSError: return False      # the paused program still holds this one
        return sum(fine(os.path.join(self.dir, n)) for n in os.listdir(self.dir) if n.endswith((".pdf", ".docx")))


class Attacks(Base):      # one at a time: two attackers at once would both be under suspicion
    def attack(self, how, pause=.03, wait=8, settle=2.5):
        self.know(); self.docs(); self.watch(); time.sleep(settle); self.attacker(how, pause); a = self.alarm(wait); self.assertTrue(a, how); time.sleep(.4)
        if self.e.spared: print("   also under suspicion:", self.e.spared)
        names = [h.report.name.lower() for h in a["held"]]; self.assertTrue(any("python" in n for n in names), (how, names, a["others"])); self.assertTrue(all(h.process.status() == "stopped" for h in a["held"]))
        left = self.good(); time.sleep(.6); self.assertEqual(self.good(), left, "it went on"); self.assertGreater(left, 0); print(f"{how:10} {60 - left} of 60 damaged before it was paused, {len(names)} paused"); return a
    def test_overwrite(self): self.attack("over")
    def test_new_file_then_delete(self): self.attack("new")
    def test_overwrite_and_rename(self): self.attack("rename")
    def test_only_the_start(self): self.attack("start")
    def test_start_left_alone(self): self.attack("keep-start")
    def test_faked_dates(self): self.attack("old-date")
    def test_clean_decoy(self): self.attack("decoy")
    def test_mapped_memory(self): self.attack("mapped", .1, settle=5)
    def test_emptied(self): self.attack("empty", .1)
    def test_very_slow(self): self.attack("over", 2.5, 25)
    def test_slow_one(self): self.attack("over", .4)
    def test_close_it(self):
        a = self.attack("over"); p = a["held"][0].process; self.assertTrue(self.e.end_attack(False)); time.sleep(.2); self.assertFalse(p.is_running()); self.assertIsNone(self.e.attack)
    def test_it_was_me(self):
        a = self.attack("over"); before = self.good(); self.e.end_attack(True); time.sleep(.3); self.e.events = __import__("queue").Queue(); time.sleep(3); self.assertLess(self.good(), before); self.assertIsNone(self.alarm(.5))      # goes on without a second alarm


class Quiet(Base):
    def test_normal_work_is_quiet(self):
        d = self.docs(24); self.watch()
        for p in d[:6]:
            with open(p, "ab") as f: f.write(b"")
            self.put(os.path.basename(p), PDF + b"\nmore %%EOF" if p.endswith("f") else docx(2))
        for p in d[6:12]: os.rename(p, os.path.splitext(p)[0] + "-final" + os.path.splitext(p)[1])
        for p in d[12:18]: os.remove(p)
        for i in range(8): self.put(f"locked{i}.docx", b"\xd0\xcf\x11\xe0" + os.urandom(900)); self.put(f"cache{i}.bin", os.urandom(5000)); self.put(f"notes{i}.txt", "Grüße, 你好\n".encode() * 60)
        for p in d[18:24]: self.put(os.path.basename(p) + ".tmp", os.urandom(99)); self.put(os.path.basename(p), PDF if p.endswith("f") else docx(3)); os.remove(p + ".tmp")
        self.assertIsNone(self.alarm(3))
    def test_backup_copies_are_quiet(self):      # report.docx.bak next to report.docx
        d = self.docs(12); self.watch()
        for p in d: self.put(os.path.basename(p) + ".bak", os.urandom(50))
        self.assertIsNone(self.alarm(4))
    def test_scrambled_text(self):
        d = [self.put(f"t{i}.txt", b"dear diary " * 90) for i in range(8)]; self.watch()
        for p in d: self.put(os.path.basename(p), os.urandom(990))
        self.assertTrue(self.alarm(4))
    def test_too_many_changes_to_report(self):
        s = shelter.Stopper([self.dir], lambda f, k: got.append(f)); got = []; d = self.docs(12); s.docs = s.look()
        for p in d: os.rename(p, p + ".locked")
        s.sweep(); self.assertGreaterEqual(len(s.waiting), 12)
        for p in list(s.waiting): s.judge(p, 0, time.monotonic())
        s.check(time.monotonic()); self.assertEqual(len(got[0]), 12)


class Copies(Base):
    def test_copies_survive_and_come_back(self):
        d = self.docs(6); s = self.e.spares; self.assertTrue(all(s.add(p) for p in d)); want = PDF
        for p in d[:5]: self.put(os.path.basename(p), os.urandom(5000))
        os.remove(d[5]); self.assertFalse(any(s.add(p) for p in d[:5]))      # damaged ones never replace the copy
        for p in d: s.put_back(s.newest(p), [self.dir])
        self.assertEqual(self.read(d[1]), want); self.assertEqual(self.good(), 6); self.assertEqual(sum("before put back" in n for n in os.listdir(self.dir)), 5)
        s.put_back(s.newest(d[0]), [self.dir]); self.assertEqual(sum("before put back" in n for n in os.listdir(self.dir)), 5)
    def test_other_programs_cannot_touch_copies(self):
        s = self.e.spares; s.add(self.docs(1)[0]); f = os.path.join(s.folder, os.listdir(s.folder)[0])
        code = "import os,sys\np=sys.argv[1]\nfor a in (lambda:open(p,'r+b'),lambda:os.remove(p),lambda:os.rename(p,p+'x'),lambda:os.rename(os.path.dirname(p),os.path.dirname(p)+'x'),lambda:os.replace(__import__('tempfile').mkstemp()[1],p)):\n  try: a(); print('WORKED')\n  except OSError: print('no')"
        self.assertEqual(subprocess.run([sys.executable, "-c", code, f], capture_output=True, text=True).stdout.split(), ["no"] * 5)
    def test_restart_keeps_copies(self):
        s = self.e.spares; d = self.docs(3); [s.add(p) for p in d]; n = s.total; s.close(); self.assertEqual(s.count(), 0); s.open(); s.open(); self.assertEqual((s.count(), s.total), (3, n))
    def test_planted_copy_cannot_place_a_program(self):
        s = self.e.spares; os.makedirs(s.folder, exist_ok=True); sha = __import__("hashlib").sha256(b"x").hexdigest(); outside = tempfile.mkdtemp(dir=_tmp.name)
        for n, p in enumerate((self.dir + "\\run.bat", outside + "\\a.pdf", self.dir + "\\..\\" + os.path.basename(outside) + "\\a.pdf", self.dir + "\\run.bat:x.pdf")):
            with open(os.path.join(s.folder, f"{n}.copy"), "wb") as f: f.write(shelter.HEAD + json.dumps(dict(path=p, sha=sha, size=1, mtime=1, time=1)).encode() + b"\nx")
        s.open(); self.assertEqual(s.count(), 4)
        for v in list(s.items.values()): self.assertRaises(ValueError, s.put_back, v[0], [self.dir])
        self.assertEqual((os.listdir(self.dir), os.listdir(outside)), ([], []))
    def test_versions_and_limits(self):
        s = self.e.spares; p = self.docs(1)[0]; s.add(p); self.put(os.path.basename(p), docx(2)); self.assertFalse(s.add(p))      # at most one an hour
        for i in range(3, 7): s.items[os.path.normcase(p)][0]["time"] -= 4000; self.put(os.path.basename(p), docx(i)); self.assertTrue(s.add(p))
        v = s.items[os.path.normcase(p)]; self.assertEqual(len(v), 3); self.assertEqual(v[-1]["size"], len(docx())); old, shelter.MAX_TOTAL = shelter.MAX_TOTAL, 60_000
        try:
            for i in range(12): s.add(self.put(f"n{i}.pdf", PDF + str(i).encode())); self.assertLessEqual(s.total, 60_000)
            self.assertEqual(s.total, sum(m["size"] for v in s.items.values() for m in v)); self.assertEqual(len(s.locks), len([f for f in os.listdir(s.folder)]))
        finally: shelter.MAX_TOTAL = old
    def test_shredding_removes_copies(self):
        d = self.docs(2); s = self.e.spares; [s.add(p) for p in d]; moved = os.path.join(self.dir, "moved.pdf"); os.rename(d[1], moved); self.e.shred(moved); self.e.shred(d[0]); self.assertEqual((s.count(), len(os.listdir(s.folder))), (0, 0))
    def test_deleted_documents_expire(self):
        s = self.e.spares; d = self.docs(2); [s.add(p) for p in d]; os.remove(d[0]); s.tidy(); self.assertEqual(s.count(), 2); s.close(); s.open(); s.tidy(time.time() + shelter.GONE + 99); self.assertEqual(s.count(), 1)
    def test_worker(self):
        d = self.docs(5); self.put("a.exe", b"MZ"); threading.Thread(target=self.e._keep_spares, args=(self.stop, [self.dir], .2), daemon=True).start(); time.sleep(1); self.assertEqual(self.e.spares.count(), 5); self.put("late.pdf", PDF); time.sleep(.7); self.assertEqual(self.e.spares.count(), 6)


if __name__ == "__main__":
    unittest.main()
