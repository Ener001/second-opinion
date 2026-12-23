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


if __name__ == "__main__": unittest.main()
