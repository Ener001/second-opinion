"""Looking inside .7z and .rar. The files inside are harmless text; the .rar files are built here byte by byte because no tool for them is installed."""
import binascii, io, os, struct, subprocess, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); os.environ["SECONDOPINION_HOME"] = _tmp.name
from secondopinion import archives, scanner
BAD = b'vssadmin delete shadows /all /quiet\r\n'      # only ever read as text
rules = lambda r: {f.rule for f in r.findings}


def sevenzip(files, *extra):
    d = tempfile.mkdtemp(dir=_tmp.name)
    for n, b in files.items():
        p = os.path.join(d, n); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f: f.write(b)
    out = os.path.join(tempfile.mkdtemp(dir=_tmp.name), "t.7z")
    subprocess.run([archives.TAR, "-a", "-cf", out, *extra, *files], cwd=d, check=True); return out
def rar4(files):
    crc = lambda b: struct.pack("<H", binascii.crc32(b) & 0xffff); out = b"Rar!\x1a\x07\0"
    h = struct.pack("<BHHHI", 0x73, 0, 13, 0, 0); out += crc(h) + h
    for n, b in files.items():
        n = n.encode(); h = struct.pack("<BHHIIBIIBBHI", 0x74, 0x8000, 32 + len(n), len(b), len(b), 2, binascii.crc32(b), 0x58000000, 20, 0x30, len(n), 0x20) + n; out += crc(h) + h + b
    h = struct.pack("<BHH", 0x7b, 0x4000, 7); return out + crc(h) + h
def rar5(files):
    def v(n):
        o = b""
        while True:
            o += bytes([n & 127 | (128 if n > 127 else 0)]); n >>= 7
            if not n: return o
    def block(b): s = v(len(b)); return struct.pack("<I", binascii.crc32(s + b)) + s + b
    out = b"Rar!\x1a\x07\x01\0" + block(v(1) + v(0) + v(0))
    for n, b in files.items():
        n = n.encode(); out += block(v(2) + v(2) + v(len(b)) + v(4) + v(len(b)) + v(0) + struct.pack("<I", binascii.crc32(b)) + v(0) + v(0) + v(len(n)) + n) + b
    return out + block(v(5) + v(0) + v(0))
def put(name, b):
    p = os.path.join(tempfile.mkdtemp(dir=_tmp.name), name)
    with open(p, "wb") as f: f.write(b)
    return p


class T(unittest.TestCase):
    def test_7z(self):
        r = scanner.scan_file(sevenzip({"notes.txt": b"hi", "sub/run.bat": BAD})); self.assertEqual(r.level, "high", r.findings); self.assertIn("run.bat", str(r.findings))
    def test_rar_old_and_new(self):
        for make in (rar4, rar5): r = scanner.scan_file(put("a.rar", make({"notes.txt": b"hi", "run.bat": BAD}))); self.assertEqual(r.level, "high", (make, r.findings))
    def test_clean_ones_are_quiet(self):
        for p in (sevenzip({"a.txt": b"hello", "b.bat": b"echo hi"}), put("a.rar", rar5({"a.txt": b"hello"}))): r = scanner.scan_file(p); self.assertEqual(r.findings, [], p)
    def test_wrong_ending(self):
        self.assertEqual(scanner.scan_file(put("holiday.dat", rar5({"run.bat": BAD}))).level, "high")
    def test_inside_each_other(self):
        with open(sevenzip({"run.bat": BAD}), "rb") as f: a = f.read()
        b = put("x.rar", rar5({"in.7z": a})); self.assertEqual(scanner.scan_file(b).level, "high")
        import zipfile; z = io.BytesIO(); zipfile.ZipFile(z, "w").writestr("in.rar", rar4({"run.bat": BAD})) ; self.assertIn("archive", scanner.analyze("in.7z", a).kind)
    def test_escaping_names_write_nothing(self):
        d = tempfile.mkdtemp(dir=_tmp.name); before = set(os.listdir(os.path.dirname(d))); r = scanner.scan_file(put("a.rar", rar5({"../../evil.bat": BAD, "C:\\evil2.bat": BAD}))); self.assertEqual(r.level, "high")
        self.assertFalse(any("evil" in n for _, _, f in os.walk(_tmp.name) for n in f)); self.assertFalse(os.path.exists("C:\\evil2.bat"))
    def test_damaged(self):
        with open(sevenzip({"a.bat": BAD}), "rb") as f: a = f.read()
        for cut in (6, 20, 60, len(a) - 5): r = scanner.scan_file(put("a.7z", a[:cut])); self.assertTrue(rules(r) & {"closed-archive", "bad-zip"}, (cut, r.findings))
    def test_time_limit(self):
        old, archives.SECONDS = archives.SECONDS, .4
        try:
            p = put("big.7z", b""); big = sevenzip({"zeros.bin": bytes(200 << 20), "zz.bat": BAD}); t = time.time(); r = scanner.scan_file(big); self.assertLess(time.time() - t, 3); self.assertTrue(rules(r) & {"zip-limit", "backup-delete"}, r.findings)
        finally: archives.SECONDS = old
    def test_box_has_no_rights(self):
        target = os.path.join(_tmp.name, "written.tar")      # the same box may not write to the user's folder
        with open(put("x", b"")) as f:
            b = archives.Boxed(archives.TAR, ["-cf", target, "-C", os.path.dirname(archives.TAR), "tar.exe"], f); b.out.read(); b.listener.join(5); said = b.said; b.close()
        self.assertFalse(os.path.exists(target)); self.assertTrue(said)
        with open(put("x", b"")) as f:      # and may not start another program
            b = archives.Boxed(os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), ["/c", "whoami"], f); out = b.out.read(); b.close()
        self.assertEqual(out.strip(), b"")
    def test_many_at_once(self):
        p, got = sevenzip({"run.bat": BAD}), []
        ts = [threading.Thread(target=lambda: got.append(scanner.scan_file(p).level)) for _ in range(12)]; t = time.time(); [x.start() for x in ts]; [x.join() for x in ts]
        self.assertEqual(got, ["high"] * 12); print("12 archives at once: %.2fs" % (time.time() - t))


if __name__ == "__main__":
    unittest.main()
