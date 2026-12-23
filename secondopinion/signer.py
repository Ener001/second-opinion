"""Keeps one hidden PowerShell ready to read signatures, because starting a new one for every program is slow."""
import atexit, base64, os, queue, subprocess, threading, time

LOOP = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; while($null -ne ($l=[Console]::In.ReadLine())){ $a='Unknown';$b=''; "
        "try{ $p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l)); $s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; $a=[string]$s.Status; $b=[string]$s.SignerCertificate.Subject }catch{}; "
        "[Console]::Out.WriteLine($a+\"`t\"+($b -replace '[\\r\\n\\t]',' ')); [Console]::Out.Flush() }")
IDLE = 120


class Signer:
    def __init__(self):
        self.lock, self.process, self.answers, self.used = threading.Lock(), None, None, 0

    def _start(self):
        env = {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}
        self.process = p = subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", LOOP], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                            text=True, encoding="utf-8", errors="replace", creationflags=subprocess.CREATE_NO_WINDOW)
        self.answers = answers = queue.Queue()

        def read():
            for line in p.stdout:
                answers.put(line)
            answers.put(None)
        threading.Thread(target=read, daemon=True).start()
        threading.Thread(target=self._retire, args=(p,), daemon=True).start()

    def _retire(self, p):
        while p.poll() is None:
            time.sleep(10)
            with self.lock:
                if self.process is p and time.time() - self.used > IDLE:
                    self._stop()

    def _stop(self):
        p, self.process = self.process, None
        if p:
            p.kill()
            for stream in (p.stdin, p.stdout):
                try:
                    stream.close()
                except OSError:
                    pass

    def close(self):
        self._stop()

    def ask(self, path, timeout=20):
        """(status, subject), or None when it did not work. A stuck reader is thrown away, so one bad file can't block the rest."""
        with self.lock:
            self.used = time.time()
            try:
                if not self.process or self.process.poll() is not None:
                    self._start()
                self.process.stdin.write(base64.b64encode(path.encode("utf-8", "surrogatepass")).decode() + "\n")
                self.process.stdin.flush()
                line = self.answers.get(timeout=timeout)
            except (OSError, ValueError, queue.Empty):
                line = None
            self.used = time.time()
            if line is None:
                self._stop()
                return None
            status, _, who = line.rstrip("\r\n").partition("\t")
            return status, who


# two readers, so a slow file holds up at most one of them
_pool = queue.LifoQueue()
_all = [Signer(), Signer()]
for _s in _all:
    _pool.put(_s)
atexit.register(lambda: [s.close() for s in _all])


def ask(path):
    s = _pool.get()
    try:
        return s.ask(path)
    finally:
        _pool.put(s)
