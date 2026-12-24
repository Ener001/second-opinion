"""Runs scans and guards in the background and reports through an event queue. No window code here."""
import collections, itertools, os, queue, re, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from . import castle, clipguard, config, extras, firstwall, netguard, paste, scanner, store, swarm, system, wall, watcher

RISKY = ("medium", "high")


def config_order(level):
    return scanner.LEVELS.index(level)


class Scan:
    def __init__(self, title, listed):
        self.title, self.listed = title, listed     # listed: show safe files too
        self.total = self.done = self.found = self.failed = 0
        self.current, self.cancelled, self.started = "", False, time.time()


class Engine:
    def __init__(self, cfg=None):
        self.cfg = cfg or config.load()
        self.events = queue.Queue()
        self.scan = None
        self.ai_lock = threading.Lock()      # one AI review at a time keeps the PC responsive
        self.ai_cache = {}
        self.guard_stop = self.startup_stop = self.ransom_stop = self.camera_stop = self.usb_stop = self.security_stop = self.wall_stop = self.copy_stop = self.net_stop = None
        self.castle = castle.Castle()
        self.wall = wall.Wall(lambda p: self.check(p, ai=False), lambda: config.LIMITS[self.cfg["sensitivity"]], self._held, castle=lambda: self.castle if self.cfg["castle"] and self.castle.ready else None)
        self.held_lock = threading.Lock()
        self.held = []      # programs that wait for the user
        # new files wait in order of danger, and the slow AI has its own line so it can never hold up the fixed rules
        self.waiting, self.for_ai, self.order = queue.PriorityQueue(), queue.Queue(200), itertools.count()
        self.lines, self.lines_lock = collections.Counter(), threading.Lock()
        self.arrivals, self.last_flood = collections.deque(maxlen=20_000), 0
        for work in (self._guard_worker, self._guard_worker, self._ai_worker):
            threading.Thread(target=work, daemon=True).start()

    # ---- checking one thing
    def check(self, path, bulk=False, item=None, cancelled=lambda: False, quick=False, ai=True):
        r = scanner.scan_file(path, quick)
        r.limits = config.LIMITS[self.cfg["sensitivity"]]
        if item:
            r.note = f"Starts with Windows as \"{item.name}\""
            for f in scanner.analyze("startup.cmd", item.command.encode("utf-8", "replace")).findings:
                r.add(f.rule, f.weight, f.text + " (startup command)")
                r.text = item.command
        if self.cfg["first_wall"] and not bulk:
            firstwall.judge_file(r)
        store.apply_trust(r)
        wants = swarm.needs_review(r) and not (bulk and r.kind == "program" and not r.text and r.local_level == "low")
        if ai and self.cfg["ai"] and wants and not cancelled():
            key = (r.sha256, r.text, self.cfg["model"])
            with self.ai_lock:
                if key in self.ai_cache:
                    answers = self.ai_cache[key]
                    r.ai = {"model": key[2], "agents": answers, "level": swarm.combine(r.local_level, answers)}
                elif not cancelled():
                    swarm.review(r, key[2])
                    if all("risk" in a for a in r.ai["agents"].values()):
                        self.ai_cache[key] = r.ai["agents"]
        return r

    # ---- scans
    def start(self, kind, paths=()):
        if self.scan:
            return False
        titles = {"quick": "Quick check", "startup": "Startup check", "running": "Running programs", "usb": "USB check", "deep": "Deep check", "online": "Online programs",
                  "file": "File check", "folder": "Folder check"}
        self.scan = Scan(titles[kind], kind == "file")
        threading.Thread(target=self._run, args=(self.scan, kind, list(paths)), daemon=True).start()
        return True

    def cancel(self):
        if self.scan:
            self.scan.cancelled = True

    def _targets(self, kind, paths):
        if kind == "file":
            return [(p, None) for p in paths]
        out = []
        if kind in ("startup", "quick"):
            out += [(i.target, i) for i in system.startup_items() if os.path.isfile(i.target)]
        if kind == "running":
            out += [(p, None) for p in system.running_programs()]
        if kind == "online":
            out += [(p, None) for p, _, _ in extras.online_programs() if os.path.isfile(p)]
        folders = {"deep": extras.deep_roots() if kind == "deep" else [], "quick": self.folders(), "usb": system.usb_drives(), "folder": paths}.get(kind, [])
        for folder in folders:
            for p in watcher.files(folder, depth=4 if kind == "quick" else 30 if kind == "deep" else 12):
                out.append((p, None))
                if self.scan and self.scan.cancelled:
                    return []
        return [(p, i) for p, i in dict.fromkeys(out) if not config.is_skipped(p, self.cfg)]

    def _run(self, scan, kind, paths):
        try:
            targets = self._targets(kind, paths)
            scan.total = len(targets)

            def one(t):
                if scan.cancelled:
                    return
                scan.current = os.path.basename(t[0])
                try:
                    r = self.check(t[0], kind != "file", t[1], lambda: scan.cancelled, kind == "deep")
                    if scan.cancelled:
                        return
                    self._report(r, scan)
                except Exception as e:
                    scan.failed += 1
                    if kind == "file":
                        self.events.put(("error", f"{os.path.basename(t[0])} could not be checked.\n\n{e}"))
                scan.done += 1
            with ThreadPoolExecutor(4) as pool:
                list(pool.map(one, targets))
        except Exception as e:
            self.events.put(("error", f"The check stopped early.\n\n{e}"))
        now = time.time()
        config.count(scan.done, 0, None if scan.cancelled else now)
        config.log(self.cfg, "scan", title=scan.title, checked=scan.done, found=scan.found, failed=scan.failed, cancelled=scan.cancelled)
        self.scan = None
        self.events.put(("scan_done", scan))

    def _report(self, r, scan=None, auto=False):
        risky = r.level in RISKY and not r.trusted
        locked = False
        if risky:
            if scan:
                scan.found += 1
            # automatic locking needs hard evidence, never just an AI opinion
            if auto and self.cfg["auto_lock"] and r.local_level == "high" and not r.note:
                try:
                    store.quarantine(r.path, r.sha256)
                    locked = True
                except (OSError, ValueError):
                    pass
            config.count(found=1)
            config.log(self.cfg, "file", name=r.name, path=r.path, level=r.level, locked=locked)
        if risky or auto or scan is None or scan.listed:
            self.events.put(("report", (r, auto, locked)))

    # ---- guards
    def folders(self):
        return [f for f in self.cfg["folders"] if os.path.isdir(f)] or watcher.default_folders()

    def apply_guards(self):
        """Start, stop or restart the guards so they match the settings."""
        for stop in (self.guard_stop, self.startup_stop, self.ransom_stop, self.camera_stop, self.usb_stop, self.security_stop, self.wall_stop, self.copy_stop, self.net_stop):
            if stop:
                stop.set()
        self.guard_stop = self.startup_stop = self.ransom_stop = self.camera_stop = self.usb_stop = self.security_stop = self.wall_stop = self.copy_stop = self.net_stop = None
        if self.cfg["wall_guard"]:
            self.wall_stop = threading.Event()
            threading.Thread(target=self.wall.run, args=(self.wall_stop,), daemon=True).start()
            if self.cfg["castle"] and self.castle.ready:
                threading.Thread(target=self._watch_list, args=(self.wall_stop,), daemon=True).start()
        if self.cfg["copy_guard"]:
            self.copy_stop = threading.Event()
            guard = clipguard.CopyGuard(self.check_text, lambda text, site, r: self._copied(text, site, r), lambda: self.cfg["copy_fine"])
            threading.Thread(target=guard.run, args=(self.copy_stop,), daemon=True).start()
        if self.cfg["net_guard"]:
            self.net_stop = threading.Event()
            threading.Thread(target=netguard.NetWatch().run, args=(self.net_stop, self._net), daemon=True).start()
        if self.cfg["security_guard"]:
            self.security_stop = threading.Event()
            threading.Thread(target=self._watch_security, args=(self.security_stop,), daemon=True).start()
        if self.cfg["usb_guard"]:
            self.usb_stop = threading.Event()
            threading.Thread(target=self._watch_usb, args=(self.usb_stop,), daemon=True).start()
        if self.cfg["guard"]:
            self.guard_stop = threading.Event()
            threading.Thread(target=watcher.watch, args=(self.folders(), self._new_file, self.guard_stop), daemon=True).start()
        if self.cfg["startup_guard"]:
            self.startup_stop = threading.Event()
            threading.Thread(target=self._watch_startup, args=(self.startup_stop,), daemon=True).start()

        if self.cfg["ransom_guard"]:
            self.ransom_stop = threading.Event()
            threading.Thread(target=self._watch_documents, args=(self.ransom_stop,), daemon=True).start()
        if self.cfg["camera_guard"]:
            self.camera_stop = threading.Event()
            threading.Thread(target=self._watch_camera, args=(self.camera_stop,), daemon=True).start()

    def check_text(self, text):
        r = paste.check(text, config.LIMITS[self.cfg["sensitivity"]])[0]
        return firstwall.judge(r, text[:paste.MAX_TEXT].encode("utf-8", "replace")) if self.cfg["first_wall"] else r

    def _held(self, held):
        r = held.report
        with self.held_lock:      # ten copies of one stranger are one question
            for h in self.held:
                if r.sha256 and h.report.sha256 == r.sha256 and h.report.path == r.path and h.report.note == r.note:
                    h.more.append(held)
                    return
            self.held.append(held)
        if not r.stranger:
            config.count(found=1)
        config.log(self.cfg, "wall", name=r.name, path=r.path, paused=held.paused)
        self.events.put(("held", held))

    def make_castle(self):
        """Counts who already lives here, then closes the gate."""
        def work():
            try:
                new = castle.Castle()
                new.files, new.publishers = {}, {}
                refused = castle.census(new, lambda p: self.check(p, ai=False), lambda done, total: done % 10 and done != total or self.events.put(("census", (done, total))))
                self.castle = new
                self.events.put(("castle", refused))
            except Exception as e:      # an open gate must never look closed
                self.events.put(("castle-failed", str(e)))
        threading.Thread(target=work, daemon=True).start()

    def _watch_list(self, stop):
        known, n = set(castle.helpers()), 0
        while not stop.wait(2):
            if self.castle.forged():
                config.log(self.cfg, "forged")
                self.events.put(("forged", None))
            n += 1
            if n % 3 == 0:
                now = castle.helpers()
                for key in set(now) - known:
                    self._new_helper(now[key])
                known = set(now)

    def _new_helper(self, command):
        path = system.target_of(command)
        try:
            if not os.path.isfile(path) or not (why := self.castle.stranger(path)):
                return
            r = self.check(path, ai=False)
        except OSError:
            return
        r.note = "Was just set up to be loaded by other programs"
        r.add("rides-along", 60, "Rides along inside other programs, which malware does to hide")
        r.add("stranger", 0, why)
        config.count(found=1)
        config.log(self.cfg, "file", name=r.name, path=r.path, level=r.level, locked=False)
        self.events.put(("report", (r, True, False)))

    def answer(self, held, allow, always=""):
        """The user's decision about a paused program. always: "file" or "publisher" makes it a citizen. Returns False when it could not be stopped."""
        with self.held_lock:
            if held in self.held:
                self.held.remove(held)
        r = held.report
        if allow and always == "publisher" and r.publisher:
            self.castle.admit_publisher(r.publisher)
        elif allow and always and r.sha256:
            self.castle.admit(r.sha256, r.name)
        if allow:
            self.wall.allow(held)
        config.log(self.cfg, "wall-answer", name=held.report.name, allowed=allow)
        return True if allow else held.stop()

    def close_held(self):
        """Quitting must not let a paused program continue."""
        for h in list(self.held):
            self.answer(h, False)
        for p in list(self.wall.busy.values()):      # a check that never finishes must not leave a program frozen
            wall.Held(p, None, True).resume()

    def _copied(self, text, site, r):
        config.count(found=1)
        config.log(self.cfg, "copied", site=site)      # never the text itself
        self.events.put(("copied", (text, site, r)))

    def _net(self, event):
        config.log(self.cfg, "net-" + event[0], path=event[1])
        self.events.put(("net", event))

    def _watch_security(self, stop, interval=20, probe=None, quick=None):
        """Many attacks switch the antivirus off first. The quick check runs every second; the exact one confirms it."""
        quick = quick or (system.antivirus_healthy if probe is None else (lambda: True))
        probe, was_on, misses = probe or system.main_antivirus, "", 0
        while True:
            try:
                av = probe()
            except Exception:
                av = None
            if av and av[1]:
                was_on, misses = av[0], 0
            elif was_on:
                misses += 1
                if misses == 2:      # twice in a row, so one failed reading is not an alarm
                    config.count(found=1)
                    config.log(self.cfg, "security", name=was_on)
                    self.events.put(("security", was_on))
                    was_on = ""
            remaining = 1 if misses else interval
            while True:      # always waits at least once, so stop is always seen
                if stop.wait(1 if remaining >= 1 else 0):
                    return
                remaining -= 1
                if remaining <= 0 or (was_on and quick() is False):
                    break

    def _watch_documents(self, stop, folders=None, interval=5):
        watch, took = extras.RansomWatch(folders or extras.personal_folders()), 0
        while not stop.wait(max(interval, took * 10)):      # stay under roughly a tenth of one processor core
            start = time.time()
            try:
                files = watch.step()
            except OSError:
                files = []
            took = time.time() - start
            if files:
                config.count(found=1)
                config.log(self.cfg, "alarm", files=files[:50], count=len(files))
                self.events.put(("ransom", files))

    def _watch_camera(self, stop, interval=3):
        def active():
            return {(d, a) for d, a, on, _ in extras.device_use() if on}
        known = active()
        while not stop.wait(interval):
            now = active()
            for x in now - known:
                self.events.put(("camera", x))
            known = now

    def _new_file(self, path):
        if not config.is_skipped(path, self.cfg):
            now = time.time()
            self.arrivals.append(now)
            if len(self.arrivals) >= 150 and now - self.arrivals[-150] < 10 and now - self.last_flood > 300:
                self.last_flood = now
                config.log(self.cfg, "flood", folder=os.path.dirname(path))
                self.events.put(("flood", os.path.dirname(path)))
            self._queue(path)

    def _queue(self, path, item=None):
        name = os.path.basename(path).lower()
        rank = 0 if item or "\u202e" in name or re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp[34])\s*\.\w+$", name) else 1
        ext = os.path.splitext(name)[1]
        with self.lines_lock:      # file types take turns, so a flood of one type can't bury the others
            self.lines[ext] += 1
            turn = 0 if rank == 0 else self.lines[ext]
        self.waiting.put((rank, turn, next(self.order), path, item))

    def _guard_worker(self):
        while True:
            _, _, _, path, item = self.waiting.get()
            if self.waiting.empty():
                with self.lines_lock:
                    self.lines.clear()
            try:
                self._auto(path, item)
            except Exception:      # one strange file must never stop the guard
                self.events.put(("unread", path))

    def _ai_worker(self):
        while True:
            path, item, before = self.for_ai.get()
            try:
                r = self.check(path, item=item)
                if config_order(r.level) > config_order(before.level):
                    self._report(r, auto=True)
                elif r.ai:
                    self.events.put(("explained", r))
            except Exception:      # moved, deleted or locked away in the meantime
                pass

    def _watch_usb(self, stop, interval=.5, drives=None, keyboards=None, lock=None):
        drives, keyboards = drives or system.new_drive_letters, keyboards or system.keyboards
        known, keys, turn = drives(), keyboards(), 0
        while not stop.wait(interval):
            try:
                now = keyboards()
                if new := now - keys:
                    if self.cfg["usb_lock"]:
                        (lock or system.lock_pc)()
                    config.log(self.cfg, "keyboard", count=len(new))
                    self.events.put(("keyboard", sorted(new)))
                keys = now
                turn += 1
                if turn % 4 == 0:
                    now = drives()
                    for d in now - known:
                        threading.Thread(target=self._check_drive, args=(d, stop), daemon=True).start()
                    known = now
            except OSError:
                pass

    def _check_drive(self, drive, stop=None):
        self.events.put(("drive", drive))
        if worm := extras.usb_worm(drive):
            config.log(self.cfg, "usbworm", files=worm[:50])
            self.events.put(("usbworm", worm))
        for path in watcher.files(drive, depth=12):
            if stop and stop.is_set():
                return
            if not config.is_skipped(path, self.cfg):
                self._queue(path)

    def _auto(self, path, item=None):
        for attempt in range(4):      # a fresh download may still be locked by the browser
            try:
                busy = self.waiting.qsize() > 5
                r = self.check(path, item=item, quick=busy, ai=False)      # the fixed rules answer right away
                config.count(1)
                self._report(r, auto=True)
                if self.cfg["ai"] and swarm.needs_review(r) and not r.trusted:
                    try:
                        self.for_ai.put_nowait((path, item, r))
                    except queue.Full:
                        pass
                return
            except FileNotFoundError:
                return
            except OSError:
                time.sleep((.2, .8, 2, 3)[attempt] if self.waiting.qsize() < 5 else .2)
        self.events.put(("unread", path))

    def _watch_startup(self, stop, interval=4):
        known = set(system.startup_items())
        while not stop.wait(interval):
            now = set(system.startup_items())
            for item in now - known:
                if os.path.normcase(item.target) == os.path.normcase(sys.executable):
                    continue      # our own "start with Windows" setting
                self.events.put(("startup", item))
                if os.path.isfile(item.target):
                    self._queue(item.target, item)
            known = now

    def tick(self):
        """Daily quick check, while the app is open."""
        now = time.localtime()
        today = time.strftime("%Y-%m-%d", now)
        if self.cfg["daily"] and now.tm_hour >= self.cfg["daily_hour"] and self.cfg["last_daily"] != today and self.start("quick"):
            self.cfg["last_daily"] = today
            config.save(self.cfg)

    def review_paste(self, r):
        def go():
            with self.ai_lock:
                swarm.review(r, self.cfg["model"])
            self.events.put(("pasted", r))
        threading.Thread(target=go, daemon=True).start()

    def ask(self, r, question):
        def go():
            with self.ai_lock:
                self.events.put(("answer", (r, question, swarm.answer(r, question, self.cfg["model"]))))
        threading.Thread(target=go, daemon=True).start()
