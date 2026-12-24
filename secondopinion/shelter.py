"""Ransomware stopper: spare copies of recent documents, a fast look at every changed document, and pausing the program that scrambles them.
Without a Windows driver nobody tells us which program changed a file, so we compare how much each program wrote with what was damaged."""
import collections, ctypes, hashlib, json, os, queue, random, shutil, threading, time, uuid
from ctypes import wintypes
from . import store
from .extras import MAGIC, cloud_only
from .watcher import Listener

TEXTS = (".txt", ".csv", ".md", ".rtf", ".odt", ".ods", ".odp")
KINDS = tuple(MAGIC) + TEXTS
SKIP = ("node_modules", ".git", "venv", ".venv", "site-packages", "__pycache__")
MAX_FILE, MAX_TOTAL, MIN_FREE = 50 << 20, 1 << 30, 5 << 30
VERSIONS, GAP, GONE = 3, 3600, 30 * 86400      # copies per document, seconds between two of them, how long a deleted document is kept
HEAD = b"second-opinion-spare\n"

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.CreateFileW.restype = wintypes.HANDLE
k32.CloseHandle.argtypes = [wintypes.HANDLE]
NONE = wintypes.HANDLE(-1).value


def ending(path):
    return os.path.splitext(path)[1].lower()


def scrambled(path, ext=""):
    """True when a document no longer looks like its own file type. Raises OSError when it can't be read right now."""
    ext = ext or ending(path)
    with open(path, "rb") as f:
        head = f.read(4096)
        size = f.seek(0, 2)
        f.seek(max(0, size - 66_000))
        tail = f.read() if size < 200 << 20 else b""
    if not head:
        return False
    if ext in MAGIC:
        if not head.startswith(MAGIC[ext]):
            return True
        # some ransomware leaves the start of a file alone, so the end has to fit too
        return bool(tail) and (head[:4] == b"PK\3\4" and b"PK\5\6" not in tail or ext == ".pdf" and size > 1024 and b"%%EOF" not in tail and b"startxref" not in tail)
    if ext in (".odt", ".ods", ".odp"):
        return not head.startswith(b"PK")
    if len(head) < 200 or head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return False
    return sum(b < 9 or 13 < b < 32 and b != 27 for b in head if b) > len(head) * .05


# ---- spare copies
class Spares:
    """Each copy is one file: a line about where it came from, then the contents. While we run, every copy stays open in a way
    that lets other programs read it but not change, rename or delete it."""
    def __init__(self, folder=None):
        self.folder = str(folder or store.HOME / "spare")
        self.items, self.locks, self.lock = {}, {}, threading.RLock()      # path as Windows compares it -> [copy, ...], newest first
        self.total, self.full = 0, False

    def open(self):
        """Lock the copies from last time."""
        with self.lock:
            if os.path.isdir(self.folder):
                for e in os.scandir(self.folder):
                    if e.name.endswith(".part"):
                        os.unlink(e.path)
                    elif e.name.endswith(".copy") and e.name not in self.locks:
                        try:
                            self._hold(e.path)
                            with open(e.path, "rb") as f:
                                if f.readline() != HEAD:
                                    raise ValueError
                                m = json.loads(f.readline(20_000))
                            m = {k: t(m[k]) for k, t in (("path", str), ("sha", str), ("size", int), ("mtime", int), ("time", float))}
                            self._keep(dict(m, file=e.name))
                        except (OSError, ValueError, KeyError, TypeError):
                            self._release(e.name)
        return self

    def _keep(self, m):
        got = self.items.setdefault(os.path.normcase(m["path"]), [])
        got.append(m)
        got.sort(key=lambda x: -x["time"])
        self.total += m["size"]

    def _hold(self, path):
        h = k32.CreateFileW(path, 0x80000000, 1, None, 3, 0, None)      # others may read, nothing else
        if h == NONE:
            raise ctypes.WinError(ctypes.get_last_error())
        self.locks[os.path.basename(path)] = h

    def _release(self, name):
        if h := self.locks.pop(name, None):
            k32.CloseHandle(h)

    def _drop(self, m):
        self._release(m["file"])
        key = os.path.normcase(m["path"])
        try:
            os.unlink(os.path.join(self.folder, m["file"]))
        except FileNotFoundError:
            pass
        self.items[key].remove(m)
        self.total -= m["size"]
        if not self.items[key]:
            del self.items[key]

    def close(self):
        with self.lock:
            for name in list(self.locks):
                self._release(name)
            self.items, self.total = {}, 0

    def count(self):
        return len(self.items)

    def wants(self, path, st, now=None):
        if ending(path) not in KINDS or not 0 < st.st_size <= MAX_FILE or cloud_only(st):
            return False
        old = self.items.get(os.path.normcase(path))
        return not old or (old[0]["size"], old[0]["mtime"]) != (st.st_size, st.st_mtime_ns) and (now or time.time()) - old[0]["time"] >= GAP

    def add(self, path, make_room=True):
        """Copy one document. A damaged one never replaces a good copy."""
        st = os.stat(path)
        if not self.wants(path, st) or scrambled(path):
            return False
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
        if len(data) != st.st_size or os.stat(path).st_mtime_ns != st.st_mtime_ns:
            return False      # it is being saved right now
        sha = hashlib.sha256(data).hexdigest()
        with self.lock:
            old = self.items.get(os.path.normcase(path), [])
            if old and old[0]["sha"] == sha:
                old[0]["mtime"] = st.st_mtime_ns
                return False
            os.makedirs(self.folder, exist_ok=True)
            if self.total + len(data) > MAX_TOTAL and make_room:
                self._room(len(data), st.st_mtime_ns)
            if self.total + len(data) > MAX_TOTAL or shutil.disk_usage(self.folder).free < MIN_FREE + len(data):
                self.full = True
                return False
            m = {"path": path, "sha": sha, "size": len(data), "mtime": st.st_mtime_ns, "time": time.time()}
            name = uuid.uuid4().hex + ".copy"
            spot = os.path.join(self.folder, name)
            with open(spot + ".part", "xb") as f:
                f.write(HEAD + json.dumps(m).encode() + b"\n" + data)
            os.replace(spot + ".part", spot)
            self._hold(spot)
            self._keep(dict(m, file=name))
            v = self.items[os.path.normcase(path)]
            while len(v) > VERSIONS:      # the oldest one stays for two weeks, so hourly damage can't push out every good version
                self._drop(v[-1] if time.time() - v[-1]["time"] > 14 * 86400 else v[-2])
            return True

    def _room(self, size, newer):
        """Older versions go first, then copies of documents that are still there, unchanged and older than the new one."""
        for m in sorted((m for v in self.items.values() for m in v[1:]), key=lambda m: m["time"]):
            if self.total + size <= MAX_TOTAL:
                return
            self._drop(m)
        for m in sorted((v[0] for v in self.items.values()), key=lambda m: m["mtime"]):
            if self.total + size <= MAX_TOTAL or m["mtime"] >= newer:
                return
            if self.state(m) == "same":
                self._drop(m)

    def tidy(self, now=None):
        """Copies of deleted documents go after 30 days, counted from when we noticed."""
        now, note = now or time.time(), os.path.join(self.folder, "gone.json")
        with self.lock:
            try:
                with open(note, encoding="utf-8") as f:
                    before = {str(k): min(float(t), now) for k, t in json.load(f).items()}
            except (OSError, ValueError, AttributeError, TypeError):
                before = {}
            gone = {}
            for v in list(self.items.values()):
                for m in list(v):
                    if not os.path.exists(m["path"]) and os.path.isdir(os.path.splitdrive(m["path"])[0] + "\\"):
                        since = before.get(m["file"], now)
                        if now - since > GONE:
                            self._drop(m)
                        else:
                            gone[m["file"]] = since
            if gone != before and os.path.isdir(self.folder):
                with open(note, "w", encoding="utf-8") as f:
                    json.dump(gone, f)

    def forget(self, path, sha=""):
        """Shredding a document has to remove its copies as well."""
        with self.lock:
            for v in list(self.items.values()):
                for m in list(v):
                    if os.path.normcase(m["path"]) == os.path.normcase(path) or sha and m["sha"] == sha:
                        self._drop(m)

    def clear(self):
        with self.lock:
            for v in list(self.items.values()):
                for m in list(v):
                    self._drop(m)
            self.full = False

    @staticmethod
    def state(m):
        try:
            st = os.stat(m["path"])
        except OSError:
            return "missing"
        return "same" if (st.st_size, st.st_mtime_ns) == (m["size"], m["mtime"]) else "changed"

    def newest(self, path):
        v = self.items.get(os.path.normcase(path))
        return v[0] if v else None

    def put_back(self, m, folders):
        """Writes the copy to its old place. A file that is there now is kept under another name. Returns where the document is now."""
        path = os.path.abspath(m["path"])
        # a planted copy must not be able to put a program somewhere
        real = os.path.normcase(os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)))
        if ending(path) not in KINDS or ":" in path[2:] or not any(real.startswith(os.path.normcase(os.path.realpath(f)).rstrip("\\") + os.sep) for f in folders):
            raise ValueError("This copy doesn't belong in your documents, so it was left alone.")
        with open(os.path.join(self.folder, m["file"]), "rb") as f:
            f.readline(), f.readline(20_000)
            data = f.read()
        if hashlib.sha256(data).hexdigest() != m["sha"]:
            raise ValueError("This spare copy is damaged.")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            with open(path, "rb") as f:
                if f.read(len(data) + 1) == data:
                    return path
            stem, ext = os.path.splitext(path)
            n = 1
            while os.path.exists(aside := f"{stem} (before put back{'' if n == 1 else ' ' + str(n)}){ext}"):
                n += 1
            os.rename(path, aside)
        with open(path, "xb") as f:
            f.write(data)
        return path


# ---- who did it
class _Info(ctypes.Structure):      # what Windows tells every program about all programs, in one call
    _fields_ = [("next", ctypes.c_uint32), ("a", ctypes.c_uint8 * 28), ("created", ctypes.c_int64), ("b", ctypes.c_int64 * 2), ("name", ctypes.c_uint64 * 2), ("prio", ctypes.c_int64), ("pid", ctypes.c_uint64),
                ("c", ctypes.c_uint64 * 15), ("reads", ctypes.c_int64), ("writes", ctypes.c_int64), ("others", ctypes.c_int64), ("read_bytes", ctypes.c_int64), ("write_bytes", ctypes.c_int64)]


_nt, _size = ctypes.WinDLL("ntdll"), [1 << 20]


def written():
    """{(process number, start): (times written, bytes written, other file work such as opening)} for every program. Takes a few milliseconds and needs no special rights."""
    need = ctypes.c_ulong()
    while True:
        buffer = ctypes.create_string_buffer(_size[0])
        status = _nt.NtQuerySystemInformation(5, buffer, len(buffer), ctypes.byref(need)) & 0xffffffff
        if status != 0xC0000004:
            break
        _size[0] = need.value + (1 << 18)
    out, at = {}, 0
    if status:
        return out
    while True:
        p = _Info.from_buffer(buffer, at)
        out[p.pid, p.created] = (p.writes, p.write_bytes, p.others)
        if not p.next:
            return out
        at += p.next


# Windows' own windows and services write a lot and are never paused; the tools that run other people's code are
QUIET = {"explorer", "conhost", "msedge", "openconsole", "windowsterminal"}


def suspects(ways, hits, size, base=None):
    """[(program, how well it fits: 0 best, 5 weakest)]. ways: lists of two samples (when, written()) around the damage. base: two samples from before it began. A program is under
    suspicion when it was busy with files in most of those moments, at least as often as files were damaged."""
    found, size = {}, max(size, hits * 512)      # emptied files have no size

    def before(key, what, now):
        """3 when this program was already about as busy before anything was damaged, so it is probably just a busy program."""
        if not base or key not in base[0][1] or key not in base[1][1]:      # starting up is file work too, so a new program gets no benefit
            return 0
        rate = (base[1][1][key][what] - base[0][1][key][what]) / max(.1, base[1][0] - base[0][0])
        return 3 if rate > now * .4 else 0
    for steps in ways:
        took = max(.1, sum(y[0] - x[0] for x, y in steps))
        busy = collections.defaultdict(lambda: [0, 0, 0, 0, 0])
        for (_, x), (_, y) in steps:
            for key, now in y.items():
                n, b, o = (i - j for i, j in zip(now, x.get(key, (0, 0, 0))))      # started in between: everything it did counts
                if n > 0 or o > 0:
                    t = busy[key]
                    t[0], t[1], t[2], t[3], t[4] = t[0] + n, t[1] + b, t[2] + o, t[3] + (n > 0), t[4] + (n > 0 or o > 0)
        for key, (n, b, o, wrote, moved) in busy.items():
            if key[0] in (0, 4, os.getpid(), os.getppid()):
                continue
            if n >= hits and b >= min(size * .2, hits * 4096) and wrote >= len(steps) * .75:
                found[key] = min(found.get(key, (9, 0)), ((0 if b >= size * .4 else 1) + before(key, 0, n / took), abs(b - size) / max(size, 1)))
            elif o >= hits * 2 and moved >= len(steps) * .75:      # files changed through mapped memory don't count as writing, but opening them does
                found[key] = min(found.get(key, (9, 0)), (2 + before(key, 2, o / took), -o))
    return [(k, v[0]) for k, v in sorted(found.items(), key=lambda x: x[1])][:40]


class Stopper:
    """Watches documents and says when many are being scrambled: attack(files, suspects)."""
    def __init__(self, folders, attack, need=4, window=1800):
        self.folders, self.attack, self.need, self.window = folders, attack, need, window
        self.hits, self.samples = {}, collections.deque(maxlen=40)      # path -> Hit; (when, written()) twice a second
        self.docs, self.waiting, self.was, self.gone = {}, {}, {}, set()      # known documents; path -> [look at, tries]; their size and date
        self.base, self.route, self.fine = None, [], set()      # the patrol: what it still has to visit, and what looked good last time

    def look(self):
        docs = {}
        for folder in self.folders:
            for here, dirs, files in os.walk(folder):
                dirs[:] = [d for d in dirs if d not in SKIP]
                for n in files:
                    if ending(n) in KINDS and len(docs) < 40_000:
                        p = os.path.join(here, n)
                        docs[os.path.normcase(p)] = p
                        if os.path.normcase(p) not in self.was:
                            self.remember(p)
        return docs

    def sweep(self):
        """A full look, for when Windows had too many changes to report or a folder can't be watched."""
        fresh, near = self.look(), {}
        for key, path in self.docs.items():
            if key not in fresh:
                here, name = os.path.split(path)
                if here not in near:
                    try:
                        near[here] = os.listdir(here)
                    except OSError:
                        near[here] = []
                stem = os.path.splitext(name)[0].lower() + "."
                for n in near[here]:
                    if n.lower().startswith(stem):
                        self.waiting.setdefault(os.path.join(here, n), [0, 0])
        for path in fresh.values():
            try:
                if time.time() - os.stat(path).st_mtime < 130:
                    self.waiting.setdefault(path, [0, 0])
            except OSError:
                pass
        gone = {k: p for k, p in self.docs.items() if k not in fresh} if self.docs else {}
        self.docs = {**{k: p for k, p in gone.items() if k not in self.gone}, **fresh}      # a vanished one is remembered until the next look
        self.gone = set(gone)

    def patrol(self, n=8):
        """Re-reads a few documents in random order. Files changed through mapped memory cause no change notice and keep their old date."""
        if not self.route:
            self.route = list(self.docs)
            random.shuffle(self.route)
        for _ in range(min(n, len(self.route))):
            key = self.route.pop()
            path = self.docs.get(key)
            try:
                if not path or not 0 < (st := os.stat(path)).st_size <= MAX_FILE or cloud_only(st):
                    continue
                if not scrambled(path):
                    self.fine.add(key)
                elif key in self.fine:
                    self.fine.discard(key)
                    here = os.path.dirname(key) + os.sep
                    for k in [k for k in self.fine if k.startswith(here)]:      # look at its neighbours right away
                        self.waiting.setdefault(self.docs.get(k, k), [0, 0])
                    self.waiting.setdefault(path, [0, 0])
            except OSError:
                pass

    def original(self, path):
        """The known document that this new file replaces: report.docx.locked or report.locked for report.docx."""
        key = os.path.normcase(path)
        stem = os.path.splitext(key)[0]
        if ending(key) in KINDS:
            return ""
        found = [k for k in (stem, *(stem + e for e in KINDS)) if k in self.docs]
        for k in found:
            old = self.docs[k]
            try:
                st = os.stat(old)
            except OSError:
                return old
            # a clean little file in its place doesn't help when the scrambled one lies next to it
            if self.was.get(k, (st.st_size, st.st_mtime_ns)) != (st.st_size, st.st_mtime_ns) and scrambled(path, ending(old)):
                return old
        return ""

    def hit(self, path, st, now):
        """Remembers both when the file says it was written and when we noticed, because the date of a file can be faked."""
        when = now - min(5, max(0, time.time() - st.st_mtime))
        if not self.hits:
            calm = [x for x in list(self.samples) if x[0] < min(when, now - .1) - .5]
            self.base = (calm[0], calm[-1]) if len(calm) > 3 else None
        self.hits.setdefault(os.path.normcase(path), {"path": path, "size": st.st_size, "when": (when, now - .1), "seen": now, "steps": [None, None]})

    def remember(self, path):
        try:
            st = os.stat(path)
            self.was[os.path.normcase(path)] = st.st_size, st.st_mtime_ns
        except OSError:
            pass

    def judge(self, path, tries, now):
        """Looks at one changed file. Returns the seconds to wait before another look, or None."""
        key = os.path.normcase(path)
        try:
            if ending(path) in KINDS:
                st = os.stat(path)
                if key not in self.docs:
                    self.docs[key] = path      # new documents are only remembered; downloads are often locked with a password
                    self.remember(path)
                elif not st.st_size and self.was.get(key, (0,))[0]:      # emptied; programs do that for a moment while saving
                    if tries < 8:
                        return .25
                    self.hit(path, st, now)
                elif not cloud_only(st) and scrambled(path):
                    if tries < 1:      # programs save in steps, so look again before calling it damage
                        return .06
                    self.hit(path, st, now)
                elif tries < 1:
                    return 3      # keep the old size for a moment, in case a scrambled twin shows up
                else:
                    self.remember(path)
                return None
            if old := self.original(path):
                self.hit(old, os.stat(path), now)
                return None
            if any(k in self.docs for k in (os.path.splitext(key)[0], *(os.path.splitext(key)[0] + e for e in KINDS))) and tries < 12:
                return .25      # the scrambled copy is there, the original may be deleted in a moment
        except FileNotFoundError:
            return None
        except OSError:
            return .2 if tries < 10 else None
        return None

    def around(self, when):
        """What every program had written just before and just after this moment."""
        s = self.samples
        for x, y in zip(list(s)[:-1], list(s)[1:]):
            if x[0] <= when < y[0]:
                return x, y

    def check(self, now):
        for k in [k for k, h in self.hits.items() if now - h["seen"] > self.window]:
            del self.hits[k]
        if not self.hits:
            return
        enough = len(self.hits) >= self.need
        if enough:
            self.samples.append((now, written()))
        for h in self.hits.values():      # remembered per file, so an attack that takes half an hour is still traced
            if h["seen"] is not None and (enough or now - h["seen"] < 3):
                h["steps"] = [self.around(w) or old for w, old in zip(h["when"], h["steps"])]
        if not enough:
            return
        hits = sorted(self.hits.values(), key=lambda h: h["when"][0])
        self.hits.clear()
        ways = []
        for i in (0, 1):
            steps = {h["steps"][i][0][0]: h["steps"][i] for h in hits if h["steps"][i]}
            ways.append([pair for _, pair in sorted(steps.items())])
        self.attack([h["path"] for h in hits], suspects([w for w in ways if w], len(hits), sum(h["size"] for h in hits), self.base))

    def run(self, stop, relook=120):
        changes = queue.SimpleQueue()
        listeners = [Listener(f, changes) for f in self.folders]
        self.docs = self.look()
        sampled, looked = 0, time.monotonic()
        while not stop.is_set():
            now = time.monotonic()
            if now - sampled >= .5:
                self.samples.append((now, written()))
                sampled = now
                self.patrol()
            try:
                action, path = changes.get(timeout=.05 if self.waiting else .25)
                for _ in range(2000):
                    if action == 0:
                        looked = -1e9
                    else:
                        self.waiting.setdefault(path, [time.monotonic() + .03, 0])
                    action, path = changes.get_nowait()
            except queue.Empty:
                pass
            if not all(x.ok for x in listeners):
                looked = min(looked, time.monotonic() - relook + 5)
            if time.monotonic() - looked >= relook:
                self.sweep()
                looked = time.monotonic()
            for path, w in list(self.waiting.items()):
                now = time.monotonic()
                if now < w[0]:
                    continue
                again = self.judge(path, w[1], now)
                if again is None:
                    del self.waiting[path]
                else:
                    w[0], w[1] = now + again, w[1] + 1
                self.check(now)
            self.check(time.monotonic())
        for x in listeners:
            x.stop()
