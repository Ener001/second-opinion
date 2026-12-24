import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_all import _tmp
from secondopinion import config, coverage, engine, scanner, store, system
from secondopinion import firstwall; firstwall.ask = lambda *a: None      # samples must not alarm the real antivirus
ACME, FAKE = 'CN="Acme, Inc.", O=Acme, C=US', 'CN="Acme, Inc.", O=Someone Else, C=US'


class T(unittest.TestCase):
    def setUp(self):
        self.old, self.sig = scanner.signature, ("Valid", ACME)
        scanner.signature = lambda *a: self.sig
        self.e = engine.Engine(dict(config.DEFAULTS, ai=False, sensitivity="strict"))
        self.p = os.path.join(tempfile.mkdtemp(dir=_tmp.name), "report.pdf.exe")
        self.put(b"MZ")
    def tearDown(self):
        scanner.signature = self.old
        for s in store.publishers(): store.trust_publisher(s, False)
    def put(self, d):
        with open(self.p, "wb") as f: f.write(d)
    def test_mild_warning_is_hidden_and_undone(self):
        r = self.e.check(self.p); self.assertEqual((r.level, r.trusted), ("medium", False))
        store.trust_publisher(ACME); r = self.e.check(self.p); self.assertEqual((r.trusted, r.trusted_by), (True, "publisher"))
        store.trust_publisher(ACME, False); self.assertFalse(self.e.check(self.p).trusted)
    def test_same_name_other_certificate(self):
        store.trust_publisher(ACME); self.sig = ("Valid", FAKE); self.assertFalse(self.e.check(self.p).trusted)
    def test_invalid_signatures_never_count(self):
        store.trust_publisher(ACME)
        for s in ("HashMismatch", "NotSigned", "NotTrusted", "UnknownError"):
            self.sig = (s, ACME); r = self.e.check(self.p); self.assertFalse(r.trusted, s); self.assertEqual(r.publisher, "")
        with self.assertRaises(ValueError): store.trust_publisher("")
    def test_dangerous_still_shows(self):
        store.trust_publisher(ACME); self.put(b"MZ vssadmin delete shadows")
        r = self.e.check(self.p); self.assertEqual((r.level, r.trusted), ("high", False))
    def test_startup_command_still_shows(self):
        store.trust_publisher(ACME); self.e.cfg["sensitivity"] = "relaxed"
        q = os.path.join(os.path.dirname(self.p), "tool.exe")
        with open(q, "wb") as f: f.write(b"MZ")
        self.assertTrue(self.e.check(q).trusted)
        self.assertFalse(self.e.check(q, item=system.StartupItem("x", "tool -w hidden iwr http://example.invalid", q)).trusted)
    def test_name(self):
        self.assertEqual(scanner.publisher_name(ACME), "Acme, Inc."); self.assertEqual(scanner.publisher_name("CN=Bob Ltd, C=NL"), "Bob Ltd")
    def test_page_matches_rules(self):
        md = coverage.markdown()
        for r in scanner.SCRIPT_RULES + scanner.COMBO_RULES + scanner.PE_COMBOS: self.assertIn(r[2], md)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "WHAT_IT_DETECTS.md"), encoding="utf-8") as f: self.assertEqual(f.read(), md)


if __name__ == "__main__": unittest.main()
