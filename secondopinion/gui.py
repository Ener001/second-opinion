"""The Second Opinion window: Home, Check, Results, Locked away, History and Settings."""
import ctypes, math, os, shutil, subprocess, threading, time, tkinter as tk, webbrowser, winsound
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk
from PIL import ImageTk
from . import castle, clipguard, config, coverage, desktop, extras, firstwall, netguard, paste, store, swarm, system, wall, watcher, widgets as ui, winter, xray
from .scanner import publisher_name
from .engine import Engine, RISKY
from .widgets import C, Button, Card, Choice, Hero, Scroller, Toggle, icon, px, text

G = dict(home="\ue80f", scan="\ue721", results="\ue9d5", lock="\ue72e", history="\ue81c", settings="\ue713", shield="\uea18", power="\ue7e8",
         ai="\ue99a", check="\ue73e", warn="\ue7ba", file="\ue8a5", folder="\ue8b7", usb="\ue88e", run="\ue950", quick="\ue945",
         tools="\uec7a", spare="\ue81c", deep="\ue9f5", online="\ue774", camera="\ue722", shred="\ue74d", junk="\ueda2", ransom="\ue8d7", back="\ue72b", detect="\ue946", paste="\ue77f", no="\ue711", usb2="\ue88e", web="\ue774", castle="\uea18", panic="\ue83d")
WORDS = {   # short label, headline, advice, colour
    "high": ("Dangerous", "This file looks dangerous", "Don't open it. Lock it away unless you are certain what it is.", "bad"),
    "medium": ("Be careful", "Be careful with this file", "Only open it if you know who made it and were expecting it.", "warn"),
    "low": ("Looks OK", "Nothing suspicious found", "No warning signs were found. Still, only open files you were expecting.", "good"),
    "trusted": ("Trusted", "You trust this file", "You marked this exact version as safe. If it changes, it is checked again.", "muted"),
}
ORDER = {"high": 0, "medium": 1, "low": 2, "trusted": 3}
PAGES = [("home", "Home"), ("scan", "Check"), ("paste", "Before you paste"), ("castle", "Castle"), ("web", "Internet"), ("results", "Results"), ("lock", "Locked away"), ("tools", "Tools"), ("history", "History"), ("detect", "What it detects"), ("settings", "Settings")]


def tag_of(r):
    return "trusted" if r.trusted else r.level


def explanation(r):
    """The AI's sentence that best matches the final verdict, or None."""
    answers = [a for a in (r.ai or {}).get("agents", {}).values() if "reason" in a]
    return ([a for a in answers if a["risk"] == r.level] or answers or [{}])[0].get("reason")


def ago(t):
    s = time.time() - t
    if not t:
        return "never"
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= size:
            n = int(s // size)
            return f"{n} {name}{'s' if n > 1 else ''} ago"
    return "just now"


def readable_site(host):
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return host


def web_folder():
    """Copies the browser add-on to the settings folder and returns that folder."""
    folder = store.HOME / "web-protector"
    shutil.copytree(os.path.join(os.path.dirname(os.path.abspath(__file__)), "web"), folder, dirs_exist_ok=True)
    return folder


def plural(n, word, many=""):
    return f"{n:,} {word if n == 1 else many or word + 's'}"


class App:
    def __init__(self, root, cfg=None, single=None, hidden=False):
        self.root, self.e = root, Engine(cfg)
        self.cfg = self.e.cfg
        self.helper_seen, self.security_window = 0, None
        self.xrays, self.recent, self.keyboard_window = {}, [], None
        self.reports, self.chats, self.picked, self.tech = [], {}, None, False
        self.models, self.antivirus, self.toast, self.page, self.spin = None, None, None, "home", 0
        self.closed, self.single, self.tray, self.pasted, self.paste_text = False, single, None, None, ""
        ui.S = root.winfo_fpixels("1i") / 96
        root.title("Second Opinion")
        w, h = min(px(1120), root.winfo_screenwidth() - 40), min(px(740), root.winfo_screenheight() - 90)
        root.geometry(f"{w}x{h}")
        root.minsize(min(px(980), w), min(px(640), h))
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.app_icon = ImageTk.PhotoImage(desktop.draw_icon(size=64))
        root.iconphoto(True, self.app_icon)
        self.build()
        self.e.apply_guards()
        if single:
            try:
                self.tray = desktop.Tray(lambda what: self.e.events.put(("tray", what)), lambda: self.cfg["guard"])
            except Exception:      # no tray support: the window simply works as before
                self.tray = None
        if hidden and self.tray:
            root.withdraw()
        threading.Thread(target=self.probe, daemon=True).start()
        self.poll()

    # ---- frame
    def build(self):
        theme = self.cfg["theme"]
        ui.use(theme if theme != "Auto" else "Christmas" if winter.in_season() else "Lagoon")
        moving = self.cfg["motion"] and winter.motion_allowed()
        for c in self.root.winfo_children():
            c.destroy()
        self.root.configure(bg=C["bg"])
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure("Treeview", background=C["card"], fieldbackground=C["card"], foreground=C["ink"], rowheight=px(38), font=ui.font(10), borderwidth=0)
        s.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        s.configure("Treeview.Heading", background=C["card"], foreground=C["muted"], font=ui.font(9), relief="flat", padding=px(6))
        s.map("Treeview.Heading", background=[("active", C["card"])])
        s.map("Treeview", background=[("selected", C["up"])], foreground=[("selected", C["ink"])])
        s.configure("Vertical.TScrollbar", background=C["up"], troughcolor=C["bg"], bordercolor=C["bg"], arrowcolor=C["muted"], lightcolor=C["up"], darkcolor=C["up"])
        s.map("Vertical.TScrollbar", background=[("disabled", C["bg"]), ("active", C["line"])])
        s.configure("TCombobox", fieldbackground=C["up"], background=C["up"], foreground=C["ink"], arrowcolor=C["ink"], bordercolor=C["line"], lightcolor=C["up"], darkcolor=C["up"], padding=px(5))
        s.map("TCombobox", fieldbackground=[("readonly", C["up"])], foreground=[("readonly", C["ink"])], selectbackground=[("readonly", C["up"])], selectforeground=[("readonly", C["ink"])])
        for k, v in (("background", C["card"]), ("foreground", C["ink"]), ("selectBackground", C["accent"]), ("selectForeground", C["on"])):
            self.root.option_add(f"*TCombobox*Listbox.{k}", v)

        if ui.SNOWY:
            winter.Lights(self.root, moving).pack(side="top", fill="x")
        side = tk.Frame(self.root, bg=C["side"], width=px(206))
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=C["side"])
        brand.pack(fill="x", padx=px(18), pady=(px(22), px(22)))
        icon(brand, G["shield"], 20).pack(side="left")
        text(brand, "Second Opinion", 12, bold=True).pack(side="left", padx=px(9))
        self.nav = {}
        for key, name in PAGES:
            f = tk.Frame(side, bg=C["side"])
            f.pack(fill="x", padx=px(10), pady=px(2))
            i = icon(f, G[key], 13, C["muted"])
            i.pack(side="left", padx=(px(12), px(11)), pady=px(11))
            t = text(f, name, 10, C["muted"], True)
            t.pack(side="left")
            badge = text(f, "", 9, C["bad"], True)
            badge.pack(side="right", padx=px(12))
            ui.clickable(f, lambda k=key: self.go(k))
            f.configure(highlightthickness=2, highlightbackground=C["side"], highlightcolor=C["ink"])
            for w in (i, t, badge):
                w.configure(cursor="hand2")
                w.bind("<Button-1>", lambda _, k=key: self.go(k))
            self.nav[key] = (f, i, t, badge)
        self.ai_label = text(side, "", 9, C["muted"])
        self.ai_label.pack(side="bottom", anchor="w", padx=px(20), pady=px(18))
        if ui.SNOWY:
            self.tree_pic = ImageTk.PhotoImage(winter.tree(px(66)))
            tree = tk.Label(side, image=self.tree_pic, bg=C["side"], bd=0)
            tree.pack(side="bottom")
            need = px(620)

            def fit(e):
                if (e.height >= need) != bool(tree.winfo_manager()):
                    tree.pack(side="bottom") if e.height >= need else tree.pack_forget()
            side.bind("<Configure>", fit)
        self.area = tk.Frame(self.root, bg=C["bg"])
        self.area.pack(side="left", fill="both", expand=True, padx=px(26), pady=px(22))
        self.go(self.page)

    def go(self, page):
        self.page = page
        for key, (f, i, t, b) in self.nav.items():
            on = key == page.split("_")[0]
            bg = C["card"] if on else C["side"]
            f.configure(bg=bg, highlightbackground=bg)
            for w in (i, t, b):
                w.configure(bg=bg)
            i.configure(fg=C["accent"] if on else C["muted"])
            t.configure(fg=C["ink"] if on else C["muted"])
        for c in self.area.winfo_children():
            c.destroy()
        getattr(self, "page_" + page)()
        self.refresh()

    def title(self, name, note=""):
        text(self.area, name, 20, bold=True).pack(anchor="w")
        if note:
            text(self.area, note, 10, C["muted"], wrap=True).pack(fill="x", pady=(px(2), 0))

    def set(self, key, value, guards=False):
        self.cfg[key] = value
        config.save(self.cfg)
        if key == "self_protect" and not value:
            desktop.closed_by_user()      # stops only the helper
        if guards:
            self.e.apply_guards()
        self.refresh()

    # ---- home
    def page_home(self):
        moving = self.cfg["motion"] and winter.motion_allowed()
        self.hero = Hero(self.area, self.main_action, self.pick_file, moving, winter.greeting() if ui.SNOWY else "")
        self.hero.pack(fill="both", expand=True)

        tiles = tk.Frame(self.area, bg=C["bg"])
        tiles.pack(fill="x", pady=px(16))
        self.tiles = {}
        for n, (key, glyph, name, cmd) in enumerate([
                ("guard", G["shield"], "New file guard", None), ("startup_guard", G["power"], "Startup guard", None),
                ("ransom_guard", G["ransom"], "Ransomware alarm", None), ("camera_guard", G["camera"], "Camera and mic alert", None),
                ("usb_guard", G["usb2"], "USB guard", None), ("ai", G["ai"], "AI experts", None)]):
            col = n % 3
            tiles.columnconfigure(col, weight=1, uniform="t")
            c = Card(tiles)
            c.grid(row=n // 3, column=col, sticky="nsew", padx=(0 if col == 0 else px(6), 0 if col == 2 else px(6)), pady=(0 if n < 3 else px(12), 0))
            top = tk.Frame(c, bg=c["bg"])
            top.pack(fill="x", padx=px(16), pady=(px(13), px(6)))
            i = icon(top, glyph, 20)
            i.pack(side="left")
            if cmd:
                Button(top, "Open", cmd, size=9).pack(side="right")
            else:
                Toggle(top, self.cfg[key], lambda v, k=key: self.set(k, v, k != "ai")).pack(side="right")
            text(c, name, 11, bold=True).pack(anchor="w", padx=px(16))
            note = text(c, "", 9, C["muted"], wrap=True)
            note.pack(fill="x", padx=px(16), pady=(px(1), px(13)))
            self.tiles[key] = (i, note)

        strip = Card(self.area)
        strip.pack(fill="x")
        self.stats = {}
        for n, (key, name) in enumerate([("checked", "Files checked"), ("found", "Warnings given"), ("last", "Last check"), ("av", "Main antivirus")]):
            strip.columnconfigure(n, weight=1, uniform="s")
            f = tk.Frame(strip, bg=strip["bg"])
            f.grid(row=0, column=n, sticky="w", padx=px(16), pady=px(13))
            text(f, name, 9, C["muted"]).pack(anchor="w")
            self.stats[key] = text(f, "", 12, bold=True)
            self.stats[key].pack(anchor="w")

    def main_action(self):
        if self.e.scan:
            self.e.cancel()
        elif self.open_risks():
            self.go("results")
        elif not self.cfg["guard"]:
            for key in ("guard", "startup_guard", "ransom_guard", "camera_guard", "usb_guard", "security_guard", "self_protect", "wall_guard", "copy_guard", "net_guard"):
                self.cfg[key] = True
            self.set("guard", True, True)
            self.go("home")
        else:
            self.start("quick")

    def open_risks(self):
        return [r for r in self.reports if not r.trusted and r.level in RISKY]

    def refresh(self):
        """Update everything that shows live state on the current page."""
        risks = self.open_risks()
        self.nav["results"][3]["text"] = str(len(risks)) if risks else ""
        ready = self.models and self.cfg["model"] in self.models
        ai_text, ai_color = (("AI is turned off", "muted") if not self.cfg["ai"] else ("Connecting to AI...", "muted") if self.models is None else
                             ("AI is ready", "good") if ready else ("Start Ollama to use AI", "warn") if not self.models else ("AI model not installed", "warn"))
        self.ai_label.configure(text="\u25cf  " + ai_text, fg=C[ai_color])
        if self.tray:
            bad = any(r.level == "high" for r in risks)
            color = "#ff7272" if bad else "#ffc857" if risks else "#38bdf8" if self.guards_on() else "#8796ad"
            self.tray.update(color, "Second Opinion: " + (f"{plural(len(risks), 'file')} to review" if risks else "guards are on" if self.guards_on() else "guards are off"))
        if self.page != "home":
            return
        s = self.e.scan
        if s:
            found = f"  \u2022  {plural(s.found, 'warning')}" if s.found else ""
            sub = f"{s.done:,} of {s.total:,}{found}\n{s.current[:48]}" if s.total else "Looking for files...\n"
            part = round(s.done / s.total, 2) if s.total and s.done else 0
            self.hero.show(s.title + " running", sub, C["accent"], None, "Stopping..." if s.cancelled else "Stop", None, part, 0 if part else self.spin)
        else:
            bad = any(r.level == "high" for r in risks)
            if risks:
                look = (f"{plural(len(risks), 'file')} need{'s' if len(risks) == 1 else ''} your attention", "See what was found and choose what to do.", "bad" if bad else "warn", G["warn"])
            elif self.cfg["guard"]:
                look = ("Guard is on, all quiet", "New files are checked, even when this window is closed." if self.tray and self.cfg["tray"] else "New files are checked while this window is open or minimized.", "good", G["check"])
            else:
                look = ("Protection is off", "One click turns on every guard and starts spare copies of your documents.", "accent", G["shield"])
            self.hero.show(look[0], look[1], C[look[2]], look[3], "Review now" if risks else "Run quick check" if self.cfg["guard"] else "Turn on protection", "Check a file")
        folders = len(self.e.folders())
        for key, note in {"guard": f"Watching {plural(folders, 'folder')}" if self.cfg["guard"] else "Off",
                          "startup_guard": "Watching what starts with Windows" if self.cfg["startup_guard"] else "Off",
                          "ransom_guard": "Off" if not self.cfg["ransom_guard"] else f"Watching, with {plural(self.e.spares.count(), 'spare copy', 'spare copies')}" if self.cfg["spare_copies"] else "Watching your documents and pictures",
                          "camera_guard": "Tells you when they turn on" if self.cfg["camera_guard"] else "Off",
                          "usb_guard": "Watching for new drives and keyboards" if self.cfg["usb_guard"] else "Off",
                          "ai": ai_text if self.cfg["ai"] else "Off, basic checks only"}.items():
            i, label = self.tiles[key]
            label["text"] = note
            i.configure(fg=C["accent"] if self.cfg[key] else C["muted"])
        t = config.totals()
        self.stats["checked"]["text"], self.stats["found"]["text"], self.stats["last"]["text"] = f"{t['checked']:,}", f"{t['found']:,}", ago(t["last"]).capitalize()
        av = self.antivirus
        self.stats["av"].configure(text="Looking..." if av is None else "None found" if av == () else f"{av[0]}: {'on' if av[1] else 'off'}",
                                   fg=C["ink"] if av is None else C["good"] if av and av[1] else C["bad"])

    # ---- check
    def page_scan(self):
        self.title("Check your PC", "Files are only read. They are never opened or uploaded.")
        grid = tk.Frame(self.area, bg=C["bg"])
        grid.pack(fill="both", expand=True, pady=(px(16), 0))
        items = [("quick", "Quick check", "Your guarded folders and everything that starts with Windows.", lambda: self.start("quick")),
                 ("deep", "Deep check", "Your files and installed programs on every drive. Can take hours.", lambda: self.start("deep")),
                 ("run", "Running programs", "Every program that is open right now, including hidden ones.", lambda: self.start("running")),
                 ("power", "Startup check", "Programs that start by themselves when you turn on your PC.", lambda: self.start("startup")),
                 ("online", "Online programs", "Only the programs using the internet right now.", lambda: self.start("online")),
                 ("usb", "USB check", "Programs and scripts on plugged-in USB drives.", self.start_usb),
                 ("folder", "Check a folder", "Pick any folder, including the ones inside it.", self.pick_folder),
                 ("file", "Check files", "Pick one or more files and get a full explanation.", self.pick_file)]
        for n, (g, name, note, cmd) in enumerate(items):
            grid.columnconfigure(n % 4, weight=1, uniform="g")
            grid.rowconfigure(n // 4, weight=1, uniform="r")
            c = Card(grid)
            c.grid(row=n // 4, column=n % 4, sticky="nsew", padx=px(6), pady=px(6))
            icon(c, G[g], 24).pack(anchor="w", padx=px(20), pady=(px(20), px(10)))
            text(c, name, 13, bold=True).pack(anchor="w", padx=px(20))
            text(c, note, 10, C["muted"], wrap=True).pack(fill="x", padx=px(20), pady=(px(3), 0))
            Button(c, "Start" if n < 6 else "Choose", cmd, "main" if n == 0 else "plain").pack(side="bottom", anchor="w", padx=px(20), pady=px(18))

    def start(self, kind, paths=()):
        if not self.e.start(kind, paths):
            messagebox.showinfo("Already checking", "Another check is running. Stop it or wait until it finishes.")
        self.go("home")

    def start_usb(self):
        if system.usb_drives():
            self.start("usb")
        else:
            messagebox.showinfo("No USB drive found", "Plug in a USB drive and try again.")

    def pick_file(self):
        if f := filedialog.askopenfilenames(title="Choose files to check"):
            self.start("file", [os.path.normpath(x) for x in f])

    def pick_folder(self):
        if d := filedialog.askdirectory(title="Choose a folder to check"):
            self.start("folder", [os.path.normpath(d)])

    # ---- results
    def page_results(self):
        top = tk.Frame(self.area, bg=C["bg"])
        top.pack(fill="x")
        text(top, "Results", 20, bold=True).pack(side="left")
        if self.reports:
            Button(top, "Clear list", self.clear_results, size=9).pack(side="right")
        box = tk.Frame(self.area, bg=C["bg"])
        box.pack(fill="both", expand=True, pady=(px(14), 0))
        box.columnconfigure(0, weight=2, uniform="m")
        box.columnconfigure(1, weight=3, uniform="m")
        box.rowconfigure(0, weight=1)
        left = Card(box)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, px(12)))
        self.tree = self.table(left, [("file", "File", 190), ("result", "Result", 96)])
        for k, v in WORDS.items():
            self.tree.tag_configure(k, foreground=C[v[3]])
        self.right = Card(box)
        self.right.grid(row=0, column=1, sticky="nsew")
        self.tree.bind("<<TreeviewSelect>>", self.select)
        self.fill_tree()

    def table(self, parent, columns):
        t = ttk.Treeview(parent, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        for n, (key, name, width) in enumerate(columns):
            t.heading(key, text=name, anchor="w")
            t.column(key, width=px(width), minwidth=px(60), stretch=n == 0)
        bar = ttk.Scrollbar(parent, command=t.yview)
        t.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y", padx=(0, px(6)), pady=px(12))
        t.pack(fill="both", expand=True, padx=(px(10), 0), pady=px(10))
        return t

    def fill_tree(self):
        self.tree.delete(*self.tree.get_children())
        self.reports.sort(key=lambda r: ORDER[tag_of(r)])
        for n, r in enumerate(self.reports):
            self.tree.insert("", "end", iid=str(n), values=(r.name, WORDS[tag_of(r)][0]), tags=(tag_of(r),))
        if self.picked not in self.reports:
            self.picked = self.reports[0] if self.reports else None
        if self.picked:
            n = str(self.reports.index(self.picked))
            self.tree.selection_set(n)
            self.tree.see(n)
        self.render()

    def select(self, _=None):
        s = self.tree.selection()
        if s and self.reports[int(s[0])] is not self.picked:
            self.picked, self.tech = self.reports[int(s[0])], False
            self.render()

    def render(self):
        for c in self.right.winfo_children():
            if c is not self.right.back:
                c.destroy()
        r = self.picked
        if not r:
            b = tk.Frame(self.right, bg=C["card"])
            b.place(relx=.5, rely=.45, anchor="center")
            icon(b, G["scan"], 30, C["muted"]).pack(pady=px(10))
            text(b, "No results yet", 14, bold=True).pack()
            text(b, "Run a check and anything worth knowing shows up here.", 10, C["muted"]).pack(pady=(px(4), px(16)))
            Button(b, "Run quick check", lambda: self.start("quick"), "main").pack()
            return
        tag = tag_of(r)
        _, head, advice, color = WORDS[tag]
        if r.trusted_by == "publisher":
            head, advice = "You trust this publisher", f"{publisher_name(r.publisher)} signed this file. Strong warnings still show."
        top = tk.Frame(self.right, bg=C["card"])
        top.pack(fill="x", padx=px(22), pady=(px(16), 0))
        Button(top, "Simple view" if self.tech else "X-ray", self.toggle_tech, size=9).pack(side="right")
        Button(top, "VirusTotal", self.virustotal, size=9).pack(side="right", padx=px(8))
        text(top, head, 16, C[color], True).pack(side="left")
        text(self.right, advice, 10, wrap=True).pack(fill="x", padx=px(22), pady=(px(2), px(8)))

        acts = tk.Frame(self.right, bg=C["card"])
        acts.pack(side="bottom", fill="x", padx=px(20), pady=(px(8), px(16)))
        if tag in RISKY:
            Button(acts, "Lock it away", self.lock, "danger" if tag == "high" else "main").pack(side="left", padx=(0, px(8)))
            Button(acts, "I trust it", lambda: self.trust(True)).pack(side="left", padx=(0, px(8)))
            if store.publisher_can_cover(r):
                Button(acts, "Trust publisher", lambda: self.trust_publisher(r.publisher, True)).pack(side="left", padx=(0, px(8)))
        elif tag == "trusted":
            Button(acts, "Stop trusting", lambda: self.trust_publisher(r.publisher, False) if r.trusted_by == "publisher" else self.trust(False)).pack(side="left", padx=(0, px(8)))
        Button(acts, "Show in folder", self.reveal).pack(side="left")

        if self.cfg["ai"]:
            ask = tk.Frame(self.right, bg=C["card"])
            ask.pack(side="bottom", fill="x", padx=px(20))
            send = Button(ask, "Ask", lambda: self.ask(entry), size=10)
            send.pack(side="right", padx=(px(8), 0))
            entry = tk.Entry(ask, bg=C["up"], fg=C["ink"], insertbackground=C["ink"], relief="flat", font=ui.font(10), highlightthickness=2,
                             highlightbackground=C["up"], highlightcolor=C["accent"])
            entry.pack(side="left", fill="x", expand=True, ipady=px(6))
            entry.bind("<Return>", lambda _: self.ask(entry))
            text(self.right, "Ask the AI about this file", 9, C["muted"]).pack(side="bottom", anchor="w", padx=px(22), pady=(px(6), px(3)))

        t = tk.Text(self.right, wrap="word", bg=C["card"], fg=C["ink"], relief="flat", bd=0, font=ui.font(10), padx=px(22), pady=px(4), spacing3=px(4),
                    height=4, cursor="arrow", highlightthickness=0)
        t.tag_configure("h", font=ui.font(10, True), spacing1=px(8))
        t.tag_configure("dim", foreground=C["muted"], font=ui.font(9))
        t.tag_configure("li", lmargin1=px(4), lmargin2=px(18))
        t.tag_configure("q", foreground=C["accent"], spacing1=px(8))
        t.insert("end", r.name + "\n", "h")
        t.insert("end", os.path.dirname(r.path) + "\n" + (r.note + "\n" if r.note else ""), "dim")
        if r.first:
            name = self.antivirus[0] if self.antivirus else "Your antivirus"
            t.insert("end", "Two walls\n", "h")
            t.insert("end", f"1.  {name}: " + ("warns about this file" if r.first == "warned" else "no warning") + "\n", "li")
            t.insert("end", "2.  Second Opinion: " + {"high": "strong warning", "medium": "some warning signs", "low": "no strong warning signs"}[r.level] + "\n", "li")
        if self.tech:
            from .__main__ import describe
            try:
                for name, lines in self.xrays.get(r.path) or [("X-ray", ["Looking inside..."])]:
                    t.insert("end", name + "\n", "h")
                    for line in lines:
                        t.insert("end", f"\u2022  {line}\n", "li")
            except Exception:
                pass
            t.insert("end", "Full report\n", "h")
            t.insert("end", describe(r) + f"\n\nSHA-256: {r.sha256}\n", "dim")
        else:
            why = explanation(r)
            if why:
                t.insert("end", "What the AI thinks\n", "h")
                t.insert("end", why + "\n")
            elif r.ai:
                t.insert("end", "The AI could not be reached, so this uses the basic checks only.\n", "dim")
            if r.findings:
                t.insert("end", "What we found\n", "h")
                for f in r.findings:
                    t.insert("end", f"\u2022  {f.text}\n", "li")
        for q, a in self.chats.get(r.sha256, []):
            t.insert("end", q + "\n", "q")
            t.insert("end", (a or "Thinking...") + "\n")
        t.configure(state="disabled")
        t.pack(fill="both", expand=True)
        if self.chats.get(r.sha256):
            t.see("end")

    def toggle_tech(self):
        self.tech = not self.tech
        r = self.picked
        self.render()
        if self.tech:
            def go():
                try:
                    found = xray.look(r.path)
                except Exception as e:
                    found = [("X-ray", [f"Could not look inside: {e}"])]
                self.e.events.put(("xray", (r, found)))
            threading.Thread(target=go, daemon=True).start()

    def ask(self, entry):
        q = entry.get().strip()
        if q and self.picked:
            self.chats.setdefault(self.picked.sha256, []).append([q, None])
            self.e.ask(self.picked, q)
            self.render()

    def clear_results(self):
        self.reports, self.picked = [], None
        self.go("results")

    def lock(self):
        r = self.picked
        if messagebox.askyesno("Lock this file away?", f"{r.name} will be moved somewhere safe where it can't run.\n\nYou can put it back at any time."):
            try:
                store.quarantine(r.path, r.sha256)
            except (OSError, ValueError) as e:
                messagebox.showerror("Could not lock it away", str(e))
                return
            self.reports.remove(r)
            self.picked = None
            self.go("results")

    def trust(self, on):
        r = self.picked
        if on and not messagebox.askyesno("Trust this file?", f"Only do this if you know where {r.name} came from.\n\nYou won't be warned about this version again."):
            return
        (store.trust if on else store.untrust)(r.sha256)
        store.apply_trust(r)
        self.go("results")

    def virustotal(self):
        """Opens the public report for this exact file. Only its fingerprint leaves the PC."""
        if not self.cfg["vt_told"]:
            if not messagebox.askyesno("Look it up on VirusTotal?", "Your browser opens VirusTotal, which shows what 70+ antivirus engines say about this exact file.\n\n"
                                       "Only the file's fingerprint (a code) is sent, never the file itself. If VirusTotal has never seen the file, it says so. That doesn't mean it is safe.\n\nOpen it?"):
                return
            self.set("vt_told", True)
        webbrowser.open("https://www.virustotal.com/gui/file/" + self.picked.sha256)

    def trust_publisher(self, subject, on):
        name = publisher_name(subject)
        if on and not messagebox.askyesno("Trust this publisher?", f"Mild warnings about programs signed by {name} will be hidden from now on.\n\n"
                                          "Dangerous files, changed files and suspicious startup commands still show."):
            return
        store.trust_publisher(subject, on)
        for r in self.reports:
            store.apply_trust(r)
        self.go("results" if self.page == "results" else self.page)

    def reveal(self):
        if os.path.exists(self.picked.path):
            subprocess.Popen(f'explorer /select,"{self.picked.path}"')
        else:
            messagebox.showinfo("File not found", "This file has been moved or deleted.")

    # ---- locked away and history
    def page_lock(self):
        self.title("Locked away", "These files are scrambled so they can't run. Only put one back if you are sure it is safe.")
        items = store.items()
        card = Card(self.area)
        if not items:
            card.pack(fill="both", expand=True, pady=(px(14), 0))
            text(card, "Nothing is locked away", 13, C["muted"], True).place(relx=.5, rely=.45, anchor="center")
            return
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(side="bottom", fill="x", pady=(px(12), 0))
        card.pack(fill="both", expand=True, pady=(px(14), 0))
        t = self.table(card, [("place", "Came from", 380), ("file", "File", 210), ("when", "Locked", 130)])
        for m in items:
            t.insert("", "end", iid=m["id"], values=(os.path.dirname(m["path"]), os.path.basename(m["path"]), ago(m["time"])))

        def act(question, what, func):
            if t.selection() and messagebox.askyesno(question[0], question[1]):
                try:
                    func(t.selection()[0])
                except FileExistsError:
                    messagebox.showerror(what, "Another file with that name is already there.")
                except (OSError, ValueError) as e:
                    messagebox.showerror(what, str(e))
                self.go("lock")
        Button(row, "Put it back", lambda: act(("Put it back?", "The file returns to its old place and can run again."), "Could not put it back", store.restore)).pack(side="left")
        Button(row, "Delete forever", lambda: act(("Delete forever?", "This permanently deletes the file. It can't be undone."), "Could not delete it", store.delete), "danger").pack(side="left", padx=px(8))

    def page_history(self):
        top = tk.Frame(self.area, bg=C["bg"])
        top.pack(fill="x")
        text(top, "History", 20, bold=True).pack(side="left")
        rows = config.history()
        if rows:
            Button(top, "Clear history", lambda: (config.clear_history(), self.go("history")), size=9).pack(side="right")
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(14), 0))
        if not rows:
            text(card, "Nothing here yet" if self.cfg["history"] else "History is turned off in Settings", 13, C["muted"], True).place(relx=.5, rely=.45, anchor="center")
            return
        t = self.table(card, [("what", "What happened", 430), ("result", "Result", 170), ("when", "When", 150)])
        for k in WORDS:
            t.tag_configure(k, foreground=C[WORDS[k][3]])
        for h in rows:
            when = time.strftime("%d %b, %H:%M", time.localtime(h["time"]))
            if h["kind"] == "scan":
                t.insert("", "end", values=(f"{h['title']}: {plural(h['checked'], 'file')} checked" + (", stopped early" if h["cancelled"] else ""),
                                            plural(h["found"], "warning") if h["found"] else "No warnings", when))
            elif h["kind"] == "alarm":
                t.insert("", "end", values=(f"Ransomware alarm: {plural(h['count'], 'file')} changed", "Paused " + h["paused"][0] if h.get("paused") else "Alarm", when), tags=("high",))
            elif h["kind"] in ("alarm-answer", "put-back"):
                t.insert("", "end", values=(f"You decided about {h['name'] or 'the ransomware alarm'}", "It was you" if h["mine"] else "Closed", when) if h["kind"] == "alarm-answer" else (f"{plural(h['count'], 'document')} put back from spare copies", "Done", when), tags=("low",))
            elif h["kind"] in ("flood", "keyboard", "usbworm", "security", "restarted"):
                what = {"flood": "Many files were created at once", "keyboard": "A new keyboard was connected", "usbworm": "A drive had folders replaced by shortcuts",
                        "security": f"{h.get('name', 'Your antivirus')} was switched off", "restarted": "Second Opinion was closed and started again"}[h["kind"]]
                t.insert("", "end", values=(what, "Alarm", when), tags=("high" if h["kind"] in ("usbworm", "security") else "medium",))
            elif h["kind"] == "forged":
                t.insert("", "end", values=("Another program changed the castle's list", "Undone", when), tags=("high",))
            elif h["kind"] in ("wall", "wall-answer", "copied", "net-new", "net-leak", "firewall"):
                name = os.path.basename(h.get("path") or "") or h.get("name", "")
                what, result, tag = {"wall": (f"Second wall stopped {h.get('name', '')}", "Paused" if h.get("paused") else "Alarm", "high"),
                                     "wall-answer": (f"You decided about {h.get('name', '')}", "Allowed" if h.get("allowed") else "Stopped", "low"),
                                     "copied": ("A dangerous command was copied" + (f" from {readable_site(h['site'])}" if h.get("site") else ""), "Warned", "high"),
                                     "net-new": (f"{name} went online for the first time", "No signature", "medium"),
                                     "net-leak": (f"{name} went online although it is blocked", "Block failed", "high"),
                                     "firewall": ("Emergency stop" if h.get("what") == "panic" else name, ("Failed" if not h.get("ok") else "Internet cut off" if h.get("on") else "Internet back on"), "low")}[h["kind"]]
                t.insert("", "end", values=(what, result, when), tags=(tag,))
            else:
                t.insert("", "end", values=(h["name"], WORDS[h["level"]][0] + (", locked away" if h["locked"] else ""), when), tags=(h["level"],))

    # ---- before you paste
    def page_paste(self):
        self.title("Before you paste", "Did a website, video or chat tell you to paste a command into Windows? Check it here first. It is never run or saved.")
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(fill="x", pady=(px(14), px(10)))
        Button(row, "Paste and check", self.paste_clipboard, "main", 11).pack(side="left")
        Button(row, "Check text below", self.check_paste, size=11).pack(side="left", padx=px(8))
        Button(row, "Clear", self.clear_paste, size=11).pack(side="left")
        box = Card(self.area)
        box.pack(fill="x")
        self.paste_box = t = tk.Text(box, height=7, wrap="char", bg=C["card"], fg=C["ink"], insertbackground=C["ink"], relief="flat", bd=0, undo=True,
                                     font=("Consolas", 11), highlightthickness=0, selectbackground=C["accent"], selectforeground=C["on"])
        t.pack(fill="x", padx=px(18), pady=px(14))
        t.tag_configure("mark", background=ui.mix(C["card"], C["bad"], .38), foreground=C["ink"])
        t.insert("1.0", self.paste_text)
        t.bind("<Control-Return>", lambda _: (self.check_paste(), "break")[1])
        t.bind("<Tab>", lambda _: (t.tk_focusNext().focus_set(), "break")[1])
        self.paste_out = Scroller(self.area)
        self.paste_out.pack(fill="both", expand=True, pady=(px(12), 0))
        if self.pasted:
            self.mark_paste()
            self.show_paste()

    def paste_clipboard(self):
        try:
            value = self.root.clipboard_get()
        except tk.TclError:
            messagebox.showinfo("Nothing to check", "Copy the command first. The clipboard has no text right now.")
            return
        self.paste_box.delete("1.0", "end")
        self.paste_box.insert("1.0", value[:paste.MAX_TEXT + 1])
        self.check_paste()

    def clear_paste(self):
        self.pasted, self.paste_text = None, ""
        self.go("paste")

    def check_paste(self):
        self.paste_text = self.paste_box.get("1.0", "end-1c")
        if not self.paste_text.strip():
            return
        self.pasted, self.marks = paste.check(self.paste_text, config.LIMITS[self.cfg["sensitivity"]])
        if self.cfg["first_wall"]:
            firstwall.judge(self.pasted, self.paste_text[:paste.MAX_TEXT].encode("utf-8", "replace"))
        self.mark_paste()
        self.show_paste()
        if self.cfg["ai"]:
            self.e.review_paste(self.pasted)

    def mark_paste(self):
        self.paste_box.tag_remove("mark", "1.0", "end")
        for a, b, _ in self.marks:
            self.paste_box.tag_add("mark", f"1.0+{a}c", f"1.0+{b}c")

    def show_paste(self):
        body, r = self.paste_out.body, self.pasted
        for w in body.winfo_children():
            w.destroy()
        head, advice, color = paste.VERDICT[r.level]
        c = Card(body)
        c.pack(fill="x")
        top = tk.Frame(c, bg=c["bg"])
        top.pack(fill="x", padx=px(20), pady=(px(16), 0))

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(paste.summary(r))
            button.relabel("Copied")
        button = Button(top, "Copy summary", copy, size=9)
        button.pack(side="right")
        text(top, head, 17, C[color], True).pack(side="left")
        text(c, advice, 10, wrap=True).pack(fill="x", padx=px(20), pady=(px(2), px(8)))
        for f in sorted(r.findings, key=lambda f: -f.weight):
            line = tk.Frame(c, bg=c["bg"])
            line.pack(fill="x", padx=px(20), pady=(px(5), 0))
            icon(line, G["warn"], 10, C[color]).pack(side="left", anchor="n", pady=px(4))
            text(line, f.text, 10, wrap=True).pack(side="left", fill="x", expand=True, padx=px(10))
        if r.addresses:
            text(c, "Where it connects", 10, bold=True).pack(anchor="w", padx=px(20), pady=(px(14), 0))
            for host, remark in r.addresses[:8]:
                text(c, host + (f"  ({remark})" if remark else ""), 10, C["warn"] if remark else C["muted"], wrap=True).pack(fill="x", padx=px(20))
        if "[decoded hidden text]" in r.text:
            text(c, "Hidden text, decoded", 10, bold=True).pack(anchor="w", padx=px(20), pady=(px(14), 0))
            text(c, r.text.split("[decoded hidden text]\n", 1)[1].strip()[:500], 9, C["muted"], wrap=True).pack(fill="x", padx=px(20))
        if self.cfg["ai"]:
            text(c, "What the AI thinks", 10, bold=True).pack(anchor="w", padx=px(20), pady=(px(14), 0))
            text(c, "Thinking..." if not r.ai else explanation(r) or "The AI could not be reached. This result uses the fixed rules only.", 10, C["muted"], wrap=True).pack(fill="x", padx=px(20))
        tk.Frame(c, bg=c["bg"], height=px(16)).pack()

    # ---- tools
    def page_tools(self):
        self.title("Tools", "Extra help for privacy and cleaning up.")
        grid = tk.Frame(self.area, bg=C["bg"])
        grid.pack(fill="both", expand=True, pady=(px(16), 0))
        for n, (g, name, note, page) in enumerate([
                ("online", "Who's online", "See which programs use the internet, and whether someone could control your PC from outside.", "online"),
                ("camera", "Camera and microphone", "See which apps used them and when.", "camera"),
                ("shred", "File shredder", "Delete private files so they are much harder to recover.", "shred"),
                ("spare", "Spare copies", "Get back documents that were ruined, changed or deleted.", "spare"),
                ("junk", "Junk finder", "See what takes up space, with real numbers and no scare tactics.", "junk")]):
            grid.columnconfigure(n % 3, weight=1, uniform="g")
            grid.rowconfigure(n // 3, weight=1, uniform="r")
            c = Card(grid)
            c.grid(row=n // 3, column=n % 3, sticky="nsew", padx=px(6), pady=px(6))
            icon(c, G[g], 26).pack(anchor="w", padx=px(22), pady=(px(22), px(10)))
            text(c, name, 14, bold=True).pack(anchor="w", padx=px(22))
            text(c, note, 10, C["muted"], wrap=True).pack(fill="x", padx=px(22), pady=(px(3), 0))
            Button(c, "Open", lambda p=page: self.go("tools_" + p)).pack(side="bottom", anchor="w", padx=px(22), pady=px(20))

    def tool(self, name, note):
        top = tk.Frame(self.area, bg=C["bg"])
        top.pack(fill="x", pady=(0, px(10)))
        Button(top, "Back", lambda: self.go("tools"), size=9).pack(side="left")
        self.title(name, note)

    def page_tools_online(self):
        self.tool("Who's online", "Programs connected to other computers right now. Most are normal.")
        rdp, tools = extras.remote_access()
        c = Card(self.area)
        c.pack(fill="x", pady=(px(12), 0))
        risky = rdp or tools
        parts = ["Windows Remote Desktop is " + ("on" if rdp else "off" if rdp is False else "unknown")]
        parts.append("Remote-control apps running: " + ", ".join(tools) if tools else "No well-known remote-control apps are running")
        text(c, "Someone could connect to this PC" if risky else "No common remote access found", 12, C["warn" if risky else "good"], True).pack(anchor="w", padx=px(18), pady=(px(12), 0))
        text(c, ". ".join(parts) + "." + (" If you didn't set this up, turn it off." if risky else ""), 10, C["muted"], wrap=True).pack(fill="x", padx=px(18), pady=(0, px(12)))
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(side="bottom", fill="x", pady=(px(12), 0))
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(12), 0))
        t = self.table(card, [("app", "Program", 260), ("n", "Connections", 110), ("a", "Different addresses", 160)])
        apps = extras.online_programs()
        for i, (p, n, a) in enumerate(apps):
            t.insert("", "end", iid=str(i), values=(os.path.basename(p), n, a))

        def check():
            if t.selection():
                p = apps[int(t.selection()[0])][0]
                if os.path.isfile(p):
                    self.start("file", [p])
                else:
                    messagebox.showinfo("Protected by Windows", "Windows doesn't let other programs look at this one.")
        Button(row, "Check selected", check, "main").pack(side="left")
        Button(row, "Refresh", lambda: self.go("tools_online")).pack(side="left", padx=px(8))

    def page_tools_camera(self):
        self.tool("Camera and microphone", "From Windows' own records. Some protected apps may be missing.")
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(side="bottom", fill="x", pady=(px(12), 0))
        Button(row, "Refresh", lambda: self.go("tools_camera")).pack(side="left")
        Button(row, "Camera permissions", lambda: os.startfile("ms-settings:privacy-webcam")).pack(side="left", padx=px(8))
        Button(row, "Microphone permissions", lambda: os.startfile("ms-settings:privacy-microphone")).pack(side="left")
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(12), 0))
        t = self.table(card, [("app", "App", 330), ("d", "Used", 130), ("when", "When", 170)])
        t.tag_configure("on", foreground=C["warn"])
        for d, app, on, last in extras.device_use():
            t.insert("", "end", values=(os.path.basename(app), d, "In use now" if on else ago(last).capitalize()), tags=("on",) if on else ())

    def page_tools_shred(self):
        self.tool("File shredder", "Overwrites files with random data before deleting them. Their spare copies are deleted too.")
        c = Card(self.area)
        c.pack(fill="x", pady=(px(14), 0))
        text(c, "This can't be undone", 13, C["warn"], True).pack(anchor="w", padx=px(20), pady=(px(18), 0))
        text(c, "Shredded files don't go to the Recycle Bin. On an SSD, and for files synced to OneDrive or backed up elsewhere, other copies may still exist. "
                "Files that belong to Windows or installed programs are refused.", 10, C["muted"], wrap=True).pack(fill="x", padx=px(20), pady=(px(3), px(14)))
        Button(c, "Choose files to shred", self.shred, "danger").pack(anchor="w", padx=px(20), pady=(0, px(20)))

    def shred(self):
        files = filedialog.askopenfilenames(title="Choose files to shred")
        if not files:
            return
        names = "\n".join(os.path.basename(f) for f in files[:8]) + (f"\n...and {len(files) - 8} more" if len(files) > 8 else "")
        if not messagebox.askyesno("Shred forever?", f"Permanently destroy {plural(len(files), 'file')}? This can't be undone.\n\n{names}", icon="warning", default="no"):
            return

        def go():
            failed = []
            for f in files:
                try:
                    self.e.shred(f)
                except (OSError, ValueError) as e:
                    failed.append(f"{os.path.basename(f)}: {e}")
            self.e.events.put(("shredded", (len(files) - len(failed), failed)))
        threading.Thread(target=go, daemon=True).start()

    def page_tools_junk(self):
        self.tool("Junk finder", "Only measures. Cleaning is done by Windows' own tool, where you choose what goes.")
        self.junk_card = Card(self.area)
        self.junk_card.pack(fill="x", pady=(px(14), 0))
        text(self.junk_card, "Measuring...", 12, C["muted"]).pack(anchor="w", padx=px(20), pady=px(20))
        threading.Thread(target=lambda: self.e.events.put(("junk", extras.junk())), daemon=True).start()

    def show_junk(self, items):
        c = self.junk_card
        for w in c.winfo_children():
            if w is not c.back:
                w.destroy()

        def gb(n):
            return f"{n / 1e9:.1f} GB" if n >= 1e8 else f"{n / 1e6:.0f} MB"
        total = sum(n for _, n in items)
        text(c, gb(total) + " could probably be cleaned", 15, bold=True).pack(anchor="w", padx=px(20), pady=(px(18), px(8)))
        for name, n in items:
            f = tk.Frame(c, bg=c["bg"])
            f.pack(fill="x", padx=px(20), pady=px(4))
            text(f, gb(n), 10, bold=True).pack(side="right")
            text(f, name, 10, C["muted"]).pack(side="left")
        Button(c, "Open Windows cleanup", lambda: os.startfile("ms-settings:storagesense"), "main").pack(anchor="w", padx=px(20), pady=(px(14), px(20)))

    # ---- spare copies
    def page_tools_spare(self):
        self.tool("Spare copies", "Copies of your recent documents, for when ransomware or a mistake ruins the originals.")
        sp = self.e.spares
        try:
            sp.open()
        except OSError:
            pass
        on = self.cfg["ransom_guard"] and self.cfg["spare_copies"]
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(side="bottom", fill="x", pady=(px(12), 0))
        c = Card(self.area)
        c.pack(fill="x", pady=(px(12), 0))
        with sp.lock:
            rows = [(m, sp.state(m)) for v in sp.items.values() for m in v]
            size, full = sp.total, sp.full
        text(c, f"{plural(sp.count(), 'document')} copied" if rows else "No copies yet" if on else "Spare copies are off", 14, C["good"] if rows else C["ink"], True).pack(anchor="w", padx=px(18), pady=(px(12), 0))
        note = f"{size / (1 << 20):,.0f} MB used, at most 1 GB. " + ("There is no room for more right now. " if full else "")
        text(c, (note if rows else "" if on else "Turn on the ransomware alarm to start. ") + "Other programs can't change these copies while Second Opinion runs. They are not a full backup: malware that closes Second Opinion first can reach them.", 10, C["muted"], wrap=True).pack(fill="x", padx=px(18), pady=(px(2), px(12)))
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(12), 0))
        rows.sort(key=lambda x: ({"missing": 0, "changed": 1, "same": 2}[x[1]], -x[0]["time"]))
        if not rows:
            text(card, "Copies appear here a few minutes after you turn it on" if not on else "Making the first copies...", 12, C["muted"], True).place(relx=.5, rely=.45, anchor="center")
        else:
            t = self.table(card, [("doc", "Document", 250), ("where", "Folder", 220), ("state", "The original", 130), ("when", "Copied", 130)])
            t.configure(selectmode="extended")
            t.tag_configure("missing", foreground=C["warn"])
            for i, (m, state) in enumerate(rows[:3000]):
                t.insert("", "end", iid=str(i), values=(os.path.basename(m["path"]), os.path.basename(os.path.dirname(m["path"])), {"same": "Unchanged", "changed": "Changed since", "missing": "Gone"}[state], ago(m["time"]).capitalize()), tags=(state,))
            Button(row, "Put selected back", lambda: self.put_back([rows[int(i)][0] for i in t.selection()]), "main").pack(side="left")
        Button(row, "Refresh", lambda: self.go("tools_spare")).pack(side="left", padx=px(8) if rows else 0)

        def clear():
            if messagebox.askyesno("Delete all spare copies?", "Your own documents stay where they are. Only the copies are deleted, and this can't be undone." + ("\n\nNew copies are made while spare copies are on in Settings." if on else ""), icon="warning", default="no"):
                try:
                    sp.clear()
                except OSError as e:
                    messagebox.showwarning("Spare copies", str(e))
                self.go("tools_spare")
        if rows:
            Button(row, "Delete all copies", clear).pack(side="right")

    def put_back(self, copies, ask=True):
        copies = list({os.path.normcase(m["path"]): m for m in reversed(copies)}.values())
        if not copies:
            return
        if ask and not messagebox.askyesno("Put these back?", f"{plural(len(copies), 'document')} will be put back as they were when copied. What is there now is kept under another name, so nothing is lost."):
            return
        threading.Thread(target=lambda: self.e.events.put(("put-back", self.e.put_back(copies))), daemon=True).start()

    # ---- ransomware alarm
    attack_window = None

    def alarm(self, a):
        """Shown even when pop-ups are off: every second counts. More damage updates the same window."""
        if a is not self.e.attack:
            return      # already answered
        if self.attack_window and self.attack_window.winfo_exists():
            self.attack_window.destroy()
        files, stopped, loose = a["files"], [h for h in a["held"] if h.paused], [h for h in a["held"] if not h.paused]
        w = self.attack_window = self.alarm_box("Ransomware alarm", "bad")

        def say(what, size=11, color="ink", gap=0):
            tk.Label(w, text=what, bg=C["card"], fg=C[color], font=ui.font(size), wraplength=px(540), justify="left").pack(anchor="w", padx=px(24), pady=(px(gap), 0))
        text(w, "Your documents were being scrambled", 18, C["bad"], True).pack(anchor="w", padx=px(24), pady=(px(20), px(4)))
        names = ", ".join(dict.fromkeys(h.report.name for h in stopped))
        if stopped:
            text(w, f"{names} was paused", 12, bold=True).pack(anchor="w", padx=px(24))
            say("It wrote at the same time as the damage happened, so it is the most likely cause. That is strong evidence, not proof.", 10, "muted")
            for h in stopped[:3]:
                say((h.report.note or h.report.path)[:200], 9, "muted", 4)
        else:
            text(w, "No program was paused", 12, C["warn"], True).pack(anchor="w", padx=px(24))
            say((f"{loose[0].report.name} is the most likely cause, but Windows didn't let us pause it. " if loose else "We couldn't tell which program did it. ") +
                "Turn off Wi-Fi now. If files keep changing, hold the power button to shut down.", 11)
            if not loose and a["others"]:
                say("Known programs that were writing at that moment: " + ", ".join(a["others"]), 9, "muted", 4)
        say(f"{plural(len(files), 'document')} changed so far: " + ", ".join(os.path.basename(f)[:40] for f in files[:4]) + ("..." if len(files) > 4 else ""), 10, "ink", 10)
        kept = [m for f in files if (m := self.e.spares.newest(f))]
        if kept:
            say(f"There is a spare copy of {len(kept)} of them.", 10, "good", 2)
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))

        def close():
            ok = self.e.end_attack(False)
            w.destroy()
            if not ok:
                messagebox.showwarning("Could not close it", "Windows didn't let us close this program. Restart your PC and run a full scan with your main antivirus.")
            # look again: more files may have been hit while the window was open
            copies = [m for f in a["files"] if (m := self.e.spares.newest(f))]
            if copies and messagebox.askyesno("Put your documents back?", f"There is a spare copy of {plural(len(copies), 'damaged document')}. Put them back now?\n\nWhat is there now is kept under another name. After this, run a full scan with your main antivirus."):
                self.put_back(copies, False)
        Button(row, "Close it" if stopped else "Get my files back" if kept else "I understand", close, "danger").pack(side="left")
        Button(row, "It was me", lambda: (w.destroy(), self.e.end_attack(True))).pack(side="left", padx=px(10))
        if stopped:
            say("\"It was me\" lets it continue. Choose that only if you just converted or encrypted these files yourself.", 9, "muted")
            tk.Frame(w, bg=C["card"], height=px(16)).pack()

        def later():
            w.destroy()
            self.notify(None, "Ransomware alarm", (names + " stays paused. Click to decide") if stopped else "Click to see it again", "bad", "attack", urgent=True)
        w.protocol("WM_DELETE_WINDOW", later)
        self.alarm_ready(w)

    # ---- what it detects
    def page_detect(self):
        self.title("What it detects", "An honest list of what Second Opinion looks for, and what it can't do.")
        s = Scroller(self.area)
        s.pack(fill="both", expand=True, pady=(px(12), 0))

        def block(name, items, glyph, color, note=""):
            c = Card(s.body)
            c.pack(fill="x", pady=(0, px(12)))
            text(c, name, 13, bold=True).pack(anchor="w", padx=px(20), pady=(px(16), px(2)))
            if note:
                text(c, note, 9, C["muted"], wrap=True).pack(fill="x", padx=px(20))
            for i in items:
                f = tk.Frame(c, bg=c["bg"])
                f.pack(fill="x", padx=px(20), pady=(px(7), 0))
                icon(f, glyph, 10, C[color]).pack(side="left", anchor="n", pady=px(4))
                text(f, i, 10, wrap=True).pack(side="left", fill="x", expand=True, padx=px(10))
            tk.Frame(c, bg=c["bg"], height=px(16)).pack()
        block("What it can't do", coverage.LIMITS, G["no"], "warn", "Keep your main antivirus on. Second Opinion works next to it.")
        # the first part shows at once, the rest follows while you read
        rest = list(enumerate(coverage.sections().items()))

        def more():
            if not rest or not s.winfo_exists():
                return
            n, (name, items) = rest.pop(0)
            block(name, items, G["check"], "good", "One sign alone is often harmless. More signs together give a stronger warning." if n == 0 else "")
            self.root.after(15, more)
        self.root.after(30, more)

    # ---- settings
    def page_settings(self):
        self.title("Settings", "Changes are saved right away.")
        s = Scroller(self.area)
        s.pack(fill="both", expand=True, pady=(px(12), 0))
        cfg, body = self.cfg, s.body

        def group(name):
            text(body, name, 12, bold=True).pack(anchor="w", pady=(px(14), px(7)))
            c = Card(body)
            c.pack(fill="x")
            tk.Frame(c, bg=c["bg"], height=px(7)).pack()
            tk.Frame(c, bg=c["bg"], height=px(7)).pack(side="bottom")
            return c

        def row(card, name, note, make):
            f = tk.Frame(card, bg=card["bg"])
            f.pack(fill="x", padx=px(18), pady=px(8))
            make(f).pack(side="right", padx=(px(16), 0))
            text(f, name, 10, bold=True).pack(anchor="w")
            text(f, note, 9, C["muted"], wrap=True).pack(fill="x")

        def switch(card, key, name, note, guards=False):
            row(card, name, note, lambda f: Toggle(f, cfg[key], lambda v: self.set(key, v, guards)))

        def combo(f, values, current, cmd, width=8):
            c = ttk.Combobox(f, values=values, state="readonly", width=width, font=ui.font(10))
            c.set(current)
            c.bind("<<ComboboxSelected>>", lambda _: cmd(c.current()))
            c.bind("<MouseWheel>", lambda _: "break")      # scrolling the page must not change a setting
            return c

        def folders(card, key, name, note, fallback=()):
            f = tk.Frame(card, bg=card["bg"])
            f.pack(fill="x", padx=px(18), pady=px(8))
            top = tk.Frame(f, bg=f["bg"])
            top.pack(fill="x")
            shown = cfg[key] or list(fallback)

            def change(new):
                self.set(key, new, True)
                y = s.canvas.yview()[0]
                self.go("settings")
                self.root.update_idletasks()
                self.area.winfo_children()[-1].canvas.yview_moveto(y)

            def add():
                if d := filedialog.askdirectory(title=name):
                    d = os.path.normpath(d)
                    change(shown + [d] if d not in shown else shown)
            Button(top, "Add folder", add, size=9).pack(side="right")
            text(top, name, 10, bold=True).pack(anchor="w")
            text(top, note, 9, C["muted"], wrap=True).pack(fill="x")
            for p in shown:
                line = tk.Frame(f, bg=f["bg"])
                line.pack(fill="x", pady=(px(6), 0))
                icon(line, G["folder"], 11, C["muted"]).pack(side="left")
                text(line, p, 9).pack(side="left", padx=px(8))
                if cfg[key]:
                    Button(line, "Remove", lambda p=p: change([x for x in shown if x != p]), size=8).pack(side="right")

        g = group("Protection")
        switch(g, "guard", "New file guard", "Checks new and changed programs, scripts, shortcuts, documents, mods and zips in the folders below.", True)
        switch(g, "startup_guard", "Startup guard", "Tells you when something new is set to start with Windows.", True)
        switch(g, "ransom_guard", "Ransomware alarm", "Notices when many documents are scrambled at once and pauses the unknown program that is most likely doing it.", True)
        switch(g, "spare_copies", "Spare copies", "Keeps copies of your recent documents, up to 1 GB. Needs the ransomware alarm. Copies of deleted documents stay for 30 days; see Tools > Spare copies.", True)
        switch(g, "wall_guard", "Second wall", "Pauses an unknown program when it starts, checks it, and asks you if it looks dangerous. Your main antivirus stays the first wall.", True)
        switch(g, "first_wall", "Ask my main antivirus too", "New files are also shown to the antivirus on this PC, so you see what both walls think.")
        switch(g, "copy_guard", "Copy guard", "Warns you when a dangerous command is copied, before you paste it. Copied text is never saved, and password managers are skipped.", True)
        switch(g, "net_guard", "Online watch", "Tells you when a program without a signature goes online for the first time.", True)
        switch(g, "camera_guard", "Camera and microphone alert", "Tells you which app turned on your camera or microphone.", True)
        switch(g, "security_guard", "Antivirus watch", "Warns you when your main antivirus is switched off. Attackers often do that first.", True)
        switch(g, "self_protect", "Restart if something closes it", "A small helper starts Second Opinion again if another program closes it. Quit in the tray menu still works.")
        switch(g, "usb_guard", "USB guard", "Checks new USB drives and disk images, and tells you when a new keyboard is connected.", True)
        switch(g, "usb_lock", "Lock the PC when a new keyboard appears", "Stops a fake USB keyboard from typing commands. You sign in again to continue. Needs the USB guard.")
        switch(g, "auto_lock", "Lock dangerous files automatically", "Only for new files with strong evidence, never on the AI's opinion alone. You can put them back.")
        folders(g, "folders", "Guarded folders", "The guard and Quick check look here.", watcher.default_folders())

        g = group("Background")
        switch(g, "tray", "Keep running when closed", "Closing the window keeps the guards on. Quit from the icon next to the clock.")
        row(g, "Start with Windows", "Starts quietly next to the clock when you sign in." + ("" if desktop.installed() else " If you move or delete the app's folder, turn this on again from the new place."), lambda f: Toggle(f, desktop.autostart(), self.start_with_windows))

        g = group("Checking")
        row(g, "How strict", "Strict catches more but gives more false alarms.", lambda f: Choice(f, [("relaxed", "Relaxed"), ("balanced", "Balanced"), ("strict", "Strict")], cfg["sensitivity"], lambda v: self.set("sensitivity", v)))
        switch(g, "daily", "Daily quick check", "Runs once a day while Second Opinion is running.")
        row(g, "Daily check time", "Runs at this time or as soon as possible after it.", lambda f: combo(f, [f"{h:02d}:00" for h in range(24)], f"{cfg['daily_hour']:02d}:00", lambda i: self.set("daily_hour", i)))
        folders(g, "skip", "Folders to skip", "Never checked, unless you pick a file there yourself.")

        g = group("AI experts")
        switch(g, "ai", "Use local AI", "Two AI experts review unclear files: one looks for harm, one for innocent explanations. Everything stays on this PC.")
        names = self.models or [cfg["model"]]
        row(g, "AI model", "Smaller models answer faster. Larger ones can be more accurate but may slow down your PC.", lambda f: combo(f, names, cfg["model"], lambda i: self.set("model", names[i]), 34))

        g = group("Alerts")
        switch(g, "popups", "Pop-up alerts", "Shows a small alert in the corner when a guard finds something.")
        switch(g, "sound", "Sound", "Plays a sound with alerts.")
        switch(g, "quiet_fullscreen", "Stay quiet during games", "Holds pop-ups and sounds back while a full-screen app is open.")

        g = group("Look")
        row(g, "Colours", "Auto turns on Christmas from 1 December to 6 January.", lambda f: Choice(f, [("Auto", "Auto")] + [(k, k) for k in ui.THEMES], cfg["theme"], self.theme))
        switch(g, "motion", "Snow and twinkling lights", "Moving decorations in the Christmas style. Also off when Windows animations are off.")

        g = group("Privacy")
        switch(g, "history", "Keep history", "Saves checks and warnings on this PC only.")
        n = len(store.trusted())

        def forget():
            if n and messagebox.askyesno("Forget trusted files?", "These files will be checked and can be flagged again."):
                for sha in store.trusted():
                    store.untrust(sha)
                self.go("settings")
        people = sorted(store.publishers(), key=publisher_name)
        f = tk.Frame(g, bg=g["bg"])
        f.pack(fill="x", padx=px(18), pady=px(8))
        text(f, "Trusted publishers", 10, bold=True).pack(anchor="w")
        text(f, "Hides mild warnings for programs they signed. Add one from a result with \"Trust publisher\".", 9, C["muted"], wrap=True).pack(fill="x")
        for subject in people:
            line = tk.Frame(f, bg=f["bg"])
            line.pack(fill="x", pady=(px(6), 0))
            Button(line, "Remove", lambda x=subject: self.trust_publisher(x, False), size=8).pack(side="right")
            text(line, publisher_name(subject), 9).pack(side="left")
        row(g, "Trusted files", f"You trust {plural(n, 'file')}." if n else "You haven't trusted any files.", lambda f: Button(f, "Forget all", forget, size=9))
        tk.Frame(body, bg=C["bg"], height=px(20)).pack()

    def start_with_windows(self, on):
        if on and len(desktop.startup_command()) > 260:
            messagebox.showwarning("Folder name too long", "Windows can't start the app from this folder because its path is too long. Move the app's folder somewhere shorter, such as Documents, and turn this on there.")
            self.root.after(10, lambda: self.go("settings"))
            return
        desktop.autostart(on)

    def theme(self, name):
        self.set("theme", name)
        self.root.after(10, self.build)

    # ---- live updates
    def probe(self):
        self.e.events.put(("av", system.main_antivirus() or ()))
        while not self.closed:
            self.e.events.put(("models", swarm.models() or []))
            time.sleep(15)

    def poll(self):
        if self.closed:
            return
        changed = False
        for _ in range(60):      # a flood of events must not freeze the window
            if self.e.events.empty():
                break
            kind, v = self.e.events.get()
            changed = True
            if kind == "tray":
                self.tray_action(v)
                if self.closed:
                    return
            elif kind == "models":
                self.models = v
            elif kind == "av":
                self.antivirus = v
            elif kind == "error":
                messagebox.showwarning("Could not check", v)
            elif kind == "startup":
                self.notify(None, "New startup program", f"{v.name} now starts with Windows", "warn")
            elif kind == "camera":
                self.notify(None, f"{v[0]} turned on", os.path.basename(v[1]), "warn", "tools_camera")
            elif kind == "security":
                self.security_alarm(v)
            elif kind == "held":
                self.held_alarm(v)
            elif kind == "census":
                if self.page == "castle" and self.census_note.winfo_exists():
                    self.census_note.configure(text=f"Counting who lives here: {v[0]} of {v[1]} programs")
            elif kind == "castle":
                self.castle_done(*v)
            elif kind == "practice-done":
                self.notify(None, "Your practice week is over", "See who would have waited at the gate", "accent", "castle", urgent=True)
            elif kind == "put-back":
                messagebox.showinfo("Spare copies", (f"{plural(len(v[0]), 'document')} put back." if v[0] else "Nothing was put back.") + ("\n\nProblems:\n" + "\n".join(v[1][:8]) if v[1] else ""))
                if self.page == "tools_spare":
                    self.go("tools_spare")
            elif kind == "castle-failed":
                self.counting = False
                messagebox.showerror("The gate is not closed", "Counting your programs didn't work, so castle mode stays off.\n\n" + v)
                if self.page == "castle":
                    self.go("castle")
            elif kind == "forged":
                self.notify(None, "Someone changed your castle's list", "The change was undone. Run a full check now.", "bad", "castle", urgent=True)
            elif kind == "copied":
                self.copy_alarm(*v)
            elif kind == "net":
                self.net_alarm(*v)
            elif kind == "webpage":
                if self.page == "web":
                    self.fill_web(*v)
            elif kind == "webdone":
                self.web_done(*v)
            elif kind == "keyboard":
                self.keyboard_alarm()
            elif kind == "drive":
                self.notify(None, "Checking new drive", f"{v} was connected", "accent")
            elif kind == "usbworm":
                self.notify(None, "This drive may have a USB worm", f"{plural(len(v), 'folder')} replaced by shortcuts. Don't open them.", "bad", urgent=True)
            elif kind == "flood":
                self.notify(None, "Many files are being created", os.path.basename(v), "warn", urgent=True)
            elif kind == "unread":
                self.notify(None, "A new file could not be checked", os.path.basename(v), "warn")
            elif kind == "explained":
                old = next((x for x in self.reports if x.path == v.path and x.note == v.note), None)
                if old:
                    self.reports[self.reports.index(old)] = v
                    if self.picked is old:
                        self.picked = v
                        if self.page == "results":
                            self.render()
            elif kind == "xray":
                self.xrays[v[0].path] = v[1]
                if self.page == "results" and self.tech and self.picked is v[0]:
                    self.render()
            elif kind == "pasted":
                if self.page == "paste" and v is self.pasted:
                    self.show_paste()
            elif kind == "shredded":
                messagebox.showinfo("Shredder", f"{plural(v[0], 'file')} destroyed." + ("\n\nLeft alone:\n" + "\n".join(v[1][:8]) if v[1] else ""))
            elif kind == "ransom":
                self.alarm(v)
            elif kind == "junk":
                if self.page == "tools_junk":
                    self.show_junk(v)
            elif kind == "answer":
                r, q, a = v
                for c in self.chats.get(r.sha256, []):
                    if c[0] == q and c[1] is None:
                        c[1] = a
                        break
                if self.page == "results" and self.picked and self.picked.sha256 == r.sha256:
                    self.render()
            elif kind == "report":
                self.add(*v)
            elif kind == "scan_done":
                if v.title == "File check" and not v.cancelled and v.done:
                    self.go("results")
                elif not v.cancelled and self.page == "home" and not v.found:
                    self.notify(None, v.title + " finished", f"{plural(v.done, 'file')} checked, no warnings", "good")
        for s in self.single.pending() if self.single else ():
            self.tray_action(s)
            if self.closed:
                return
        self.e.tick()
        if self.cfg["self_protect"] and time.time() - self.helper_seen > 5:
            self.helper_seen = time.time()
            desktop.ensure_helper()
        self.spin = (self.spin + 24) % 360
        if changed or self.e.scan or (self.page == "home" and self.spin == 0):
            self.refresh()
        self.root.after(150, self.poll)

    def add(self, r, auto, locked):
        old = next((x for x in self.reports if x.path == r.path and x.note == r.note), None)
        if old:
            self.reports.remove(old)
        if not locked:
            self.reports.insert(0, r)
            if len(self.reports) > 500:      # drop the least serious, oldest result first
                worst = max(ORDER[tag_of(x)] for x in self.reports)
                self.reports.remove(next(x for x in reversed(self.reports) if ORDER[tag_of(x)] == worst))
            if self.picked is old or not auto:
                self.picked = r if not self.picked or self.picked is old or ORDER[tag_of(r)] < ORDER[tag_of(self.picked)] or not self.e.scan or self.e.scan.listed else self.picked
        if self.page == "results":
            self.fill_tree()
        if auto and tag_of(r) in RISKY:
            word = WORDS[r.level]
            self.notify(r, "Dangerous file locked away" if locked else word[1], r.name, word[3])

    def security_alarm(self, name):
        """Shown even when pop-ups are off, because attackers switch the antivirus off first."""
        if self.security_window and self.security_window.winfo_exists():
            return
        w = self.security_window = tk.Toplevel(self.root, bg=C["card"], highlightthickness=3, highlightbackground=C["bad"])
        w.title("Antivirus switched off")
        w.attributes("-topmost", True)
        text(w, f"{name} was switched off", 18, C["bad"], True).pack(anchor="w", padx=px(24), pady=(px(20), px(4)))
        text(w, "If you did this yourself, or it is updating, this is fine.\n\nIf you didn't:\n1.  Turn off Wi-Fi or unplug the network cable.\n2.  Don't sign in to anything.\n3.  Turn your antivirus back on and run a full scan with it.", 11).pack(anchor="w", padx=px(24))
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))
        Button(row, "Check running programs", lambda: (w.destroy(), self.show(), self.start("running")), "danger").pack(side="left")
        Button(row, "It was me", w.destroy).pack(side="left", padx=px(10))
        w.update_idletasks()
        w.geometry(f"+{(w.winfo_screenwidth() - w.winfo_reqwidth()) // 2}+{(w.winfo_screenheight() - w.winfo_reqheight()) // 3}")
        if self.cfg["sound"]:
            winsound.MessageBeep(winsound.MB_ICONHAND)

    def alarm_box(self, title, color):
        w = tk.Toplevel(self.root, bg=C["card"], highlightthickness=3, highlightbackground=C[color])
        w.title(title)
        w.attributes("-topmost", True)
        w.resizable(False, False)
        return w

    def alarm_ready(self, w):
        w.update_idletasks()
        w.geometry(f"+{(w.winfo_screenwidth() - w.winfo_reqwidth()) // 2}+{(w.winfo_screenheight() - w.winfo_reqheight()) // 3}")
        if self.cfg["sound"]:
            winsound.MessageBeep(winsound.MB_ICONHAND)

    def reasons(self, w, r, n=4):
        for f in sorted((f for f in r.findings if f.weight > 0), key=lambda f: -f.weight)[:n]:
            tk.Label(w, text="\u2022  " + f.text, bg=C["card"], fg=C["ink"], font=ui.font(11), wraplength=px(520), justify="left").pack(anchor="w", padx=px(24), pady=px(2))

    def held_alarm(self, held):
        """The second wall. Closing the window keeps the program paused, so nothing dangerous continues by accident."""
        r = held.report
        if held not in self.e.held:
            return
        if r.stranger:
            return self.stranger_alarm(held)
        w = self.alarm_box("Second Opinion stopped a program", "bad")
        text(w, "This program was paused" if held.paused else "This program looks dangerous", 18, C["bad"], True).pack(anchor="w", padx=px(24), pady=(px(20), px(2)))
        text(w, r.name, 12, bold=True).pack(anchor="w", padx=px(24))
        tk.Label(w, text=(r.note or r.path)[:260], bg=C["card"], fg=C["muted"], font=ui.font(9), wraplength=px(520), justify="left").pack(anchor="w", padx=px(24), pady=(0, px(10)))
        self.reasons(w, r)
        said = {"warned": "Your main antivirus warns about it too.", "quiet": "Your main antivirus had no warning. It may have run for a moment already."}.get(r.first, "It may have run for a moment already.")
        if not held.paused:
            said = "Windows didn't let us pause it, so it is still running."
        tk.Label(w, text=said, bg=C["card"], fg=C["muted"], font=ui.font(10), wraplength=px(520), justify="left").pack(anchor="w", padx=px(24), pady=(px(10), 0))
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))

        def stop():
            w.destroy()
            if not self.e.answer(held, False):
                messagebox.showwarning("Could not stop it", "Windows didn't let us close this program. Restart your PC and run a full scan with your main antivirus.")
            elif os.path.isfile(r.path) and not wall.protected(r.path):
                self.add(r, False, False)
                self.show()
                self.picked = r
                self.go("results")

        def later():
            w.destroy()
            self.notify(None, "Still paused", r.name + " waits for your answer", "warn", "web", urgent=True)
        Button(row, "Stop it", stop, "danger").pack(side="left")
        Button(row, "Let it run", lambda: (w.destroy(), self.e.answer(held, True))).pack(side="left", padx=px(10))
        w.protocol("WM_DELETE_WINDOW", later)
        self.alarm_ready(w)

    def stranger_alarm(self, held):
        """Castle mode: not proven dangerous, but not a citizen either."""
        r = held.report
        risky = r.local_level != "low"
        w = self.alarm_box("A stranger is at the gate", "warn")
        text(w, "A stranger is at the gate", 18, C["warn"], True).pack(anchor="w", padx=px(24), pady=(px(20), px(2)))
        text(w, r.name, 12, bold=True).pack(anchor="w", padx=px(24))
        tk.Label(w, text=(r.note + "\n" if r.note else "") + r.path[:200], bg=C["card"], fg=C["muted"], font=ui.font(9), wraplength=px(540), justify="left").pack(anchor="w", padx=px(24), pady=(0, px(10)))
        tk.Label(w, text="\u2022  " + r.stranger, bg=C["card"], fg=C["ink"], font=ui.font(11), wraplength=px(540), justify="left").pack(anchor="w", padx=px(24), pady=px(2))
        self.reasons(w, r, 3)
        said = "It is paused until you decide." if held.paused else "Windows didn't let us pause it, so it is still running."
        said += " Only let it in if you started it yourself and know where it came from." if not risky else " It has warning signs. If you didn't start it, turn it away."
        tk.Label(w, text=said, bg=C["card"], fg=C["muted"], font=ui.font(10), wraplength=px(540), justify="left").pack(anchor="w", padx=px(24), pady=(px(10), 0))
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))

        def decide(allow, always=""):
            w.destroy()
            if not self.e.answer(held, allow, always) and not allow:
                messagebox.showwarning("Could not stop it", "Windows didn't let us close this program. Restart your PC and run a full scan with your main antivirus.")
            if self.page == "castle":
                self.go("castle")

        def later():
            w.destroy()
            self.notify(None, "Waiting at the gate", r.name + " stays paused until you decide", "warn", "castle", urgent=True)
        Button(row, "Turn away", lambda: decide(False), "main").pack(side="left")
        Button(row, "Let in once", lambda: decide(True)).pack(side="left", padx=px(10))
        if r.sha256 and not r.note.startswith("Command:"):
            Button(row, "Make it a citizen", lambda: decide(True, "file")).pack(side="left")
            if r.stranger.startswith("Its publisher is new"):
                Button(w, "Accept everything from " + publisher_name(r.publisher)[:40], lambda: decide(True, "publisher"), size=9).pack(anchor="w", padx=px(24), pady=(0, px(20)))
        w.protocol("WM_DELETE_WINDOW", later)
        self.alarm_ready(w)

    # ---- castle
    counting = False

    def page_castle(self):
        self.title("Castle", "Only programs you know get in. Everyone else waits at the gate, even if nothing looks wrong with them.")
        on, c = self.cfg["castle"] and self.cfg["wall_guard"] and self.e.castle.ready, self.e.castle
        week = bool(self.cfg["practice"]) and not on and self.cfg["wall_guard"] and c.ready
        left = max(0, min(7, math.ceil((self.cfg["practice"] + castle.WEEK - time.time()) / 86400)))
        top = Card(self.area)
        top.pack(fill="x", pady=(px(14), 0))
        side = tk.Frame(top, bg=top["bg"])
        side.pack(side="right", padx=px(20), pady=px(18))
        if self.counting:
            text(side, "Please wait", 11, C["muted"]).pack()
        elif on:
            Button(side, "Open the gate", self.castle_off).pack()
        elif week:
            Button(side, "Close the gate now", self.practice_end, "main", 11).pack()
            Button(side, "Stop practising", self.practice_off, size=9).pack(pady=(px(6), 0))
        else:
            Button(side, "Try it for a week", self.practice_on, "main", 11).pack()
            Button(side, "Close the gate now", self.castle_on, size=9).pack(pady=(px(6), 0))
        text(top, "Counting your citizens" if self.counting else "The gate is closed" if on else ("Practice week is over" if left <= 0 else f"Practice week, day {8 - left} of 7") if week else "The gate is open", 15, C["good"] if on else C["ink"], True).pack(anchor="w", padx=px(20), pady=(px(16), px(2)))
        self.census_note = text(top, "This takes about a minute." if self.counting else f"{plural(len(c.publishers), 'publisher')} and {plural(len(c.files), 'single program')} may come in, plus Windows itself." if on else
                                self.practice_sum() if week else "Practice first: nothing is stopped, you only see who would have to ask.", 10, C["muted"])
        self.census_note.pack(anchor="w", padx=px(20), pady=(0, px(16)))
        if self.e.held:
            h = Card(self.area)
            h.pack(fill="x", pady=(px(12), 0))
            text(h, f"{plural(len(self.e.held), 'program')} waiting at the gate", 12, C["warn"], True).pack(side="left", padx=px(20), pady=px(12))
            Button(h, "Decide now", lambda: self.e.held and self.held_alarm(self.e.held[0]), "main", 9).pack(side="right", padx=px(20), pady=(px(16), px(10)))
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(side="bottom", fill="x", pady=(px(12), 0))
        if week:
            return self.practice_table(row)
        rows = [(k, v, "Publisher", "Everything it signed") for k, v in sorted(c.publishers.items(), key=lambda x: x[1].lower())]
        rows += [(k, v, "Single program", "Only this exact file") for k, v in sorted(c.files.items(), key=lambda x: x[1].lower())]
        rows += [("work:" + w, w, "Work folder", "Stopped only when dangerous") for w in c.workshops]
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(12), 0))
        if not rows:
            text(card, "Nobody has been counted yet", 13, C["muted"], True).place(relx=.5, rely=.45, anchor="center")
            return
        t = self.table(card, [("who", "Citizen", 330), ("kind", "Kind", 150), ("what", "What gets in", 230)])
        for i, (_, name, kind, what) in enumerate(rows):
            t.insert("", "end", iid=str(i), values=(name, kind, what))

        def remove():
            if s := t.selection():
                key = rows[int(s[0])][0]
                if key.startswith("work:"):
                    c.set_workshops([w for w in c.workshops if w != key[5:]])
                else:
                    c.remove(key)
                self.go("castle")

        Button(row, "Remove selected", remove).pack(side="left")
        Button(row, "Add work folder", self.add_workshop).pack(side="left", padx=px(8))
        text(row, "For your own code: new files there only stop when they look dangerous.", 9, C["muted"]).pack(side="left")

    # ---- the practice week
    def practice_sum(self):
        n, days = self.e.rehearsal.asks(), max(1, (min(time.time(), self.cfg["practice"] + castle.WEEK) - self.cfg["practice"]) / 86400)
        return f"The castle would have asked you {plural(n, 'time')}" + (f", about {n / days:.0f} a day" if n and days > 1.5 else "") + ". Nothing was stopped."

    def practice_table(self, row):
        seen = sorted(self.e.rehearsal.seen.values(), key=lambda x: (x["level"] == "low", -x["last"]))
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(12), 0))
        if not seen:
            text(card, "Nobody would have had to ask so far", 13, C["muted"], True).place(relx=.5, rely=.45, anchor="center")
            text(row, "Use your PC as usual. New programs and scripts will show up here.", 9, C["muted"]).pack(side="left")
            return
        t = self.table(card, [("who", "Who would have waited", 210), ("why", "Why", 320), ("n", "Times", 60), ("when", "Last seen", 120)])
        t.configure(selectmode="extended")
        t.tag_configure("risky", foreground=C["warn"])
        for i, x in enumerate(seen):
            t.insert("", "end", iid=str(i), values=(x["name"], x["why"], x["asks"], ago(x["last"]).capitalize()), tags=("risky",) if x["level"] != "low" else ())

        def picked():
            return [seen[int(i)] for i in t.selection()]

        def admit():
            some = [x for x in picked() if x["sha"] and not x["note"].startswith("Command:")]
            if not some:
                return messagebox.showinfo("Choose who may come in", "Select one or more programs or scripts first. Commands with warning signs always have to ask.")
            text_ = "\n".join(x["name"] + ("  (has warning signs)" if x["level"] != "low" else "") for x in some[:10]) + ("\n..." if len(some) > 10 else "")
            if messagebox.askyesno("Make them citizens?", f"Only these exact files get in. When one changes, it has to ask again.\n\n{text_}\n\nDo you know all of them?"):
                for x in some:
                    self.e.castle.admit(x["sha"], x["name"])
                    self.e.rehearsal.drop(x["id"])
                self.go("castle")

        def accept():
            who = {x["publisher"]: publisher_name(x["publisher"]) for x in picked() if x["publisher"] and x["why"].startswith("Its publisher is new")}
            if not who:
                return messagebox.showinfo("No new publisher selected", "Select a program whose publisher is new here. Files without a signature have no publisher to accept.")
            if messagebox.askyesno("Accept these publishers?", "Everything they signed may come in, now and later:\n\n" + "\n".join(who.values())):
                for subject in who:
                    self.e.castle.admit_publisher(subject)
                for x in seen:
                    if x["publisher"] in who:
                        self.e.rehearsal.drop(x["id"])
                self.go("castle")

        def check():
            if files := [x["path"] for x in picked() if os.path.isfile(x["path"])]:
                self.start("file", files)
        Button(row, "Make selected citizens", admit, "main").pack(side="left")
        Button(row, "Accept their publisher", accept).pack(side="left", padx=px(8))
        Button(row, "Check selected", check).pack(side="left")
        Button(row, "Add work folder", self.add_workshop).pack(side="left", padx=px(8))

    def add_workshop(self):
        if d := filedialog.askdirectory(title="Folder with your own code"):
            if castle.bad_workshop(d):
                messagebox.showwarning("Not this folder", "Downloads and malware often land here, so it can't be a work folder. Choose the folder of one project.")
                return
            self.e.castle.set_workshops(self.e.castle.workshops + [d])
            self.go("castle")

    def practice_on(self):
        if not messagebox.askyesno("Start a practice week?", "Your current programs are counted first, as when you close the gate. If your PC may already be infected, scan it with your main antivirus before you start.\n\nFor 7 days nothing is stopped by the castle. You only see who would have had to ask. The second wall still stops what looks dangerous.\n\nStart?"):
            return
        self.counting = True
        self.e.make_castle(practice=True)
        self.go("castle")

    def practice_end(self):
        n = len(self.e.rehearsal.seen)
        if messagebox.askyesno("Close the gate?", "From now on, every new program waits until you let it in." + (f"\n\n{plural(n, 'program or script', 'programs and scripts')} in the list did not become a citizen and will have to ask." if n else "") + "\n\nContinue?"):
            self.cfg["practice"] = 0.0
            self.set("castle", True, True)
            self.go("castle")

    def practice_off(self):
        if messagebox.askyesno("Stop practising?", "The gate stays open. Your list of citizens is kept."):
            self.set("practice", 0.0, True)
            self.go("castle")

    def castle_on(self):
        if not messagebox.askyesno("Close the gate?", "Programs that are on this PC now become citizens, unless they have warning signs. If your PC may already be infected, scan it with your main antivirus first.\n\nFrom then on, every new program waits until you let it in. Continue?"):
            return
        self.counting = True
        self.e.make_castle()
        self.go("castle")

    def castle_done(self, refused, practice=False):
        self.counting = False
        self.cfg["wall_guard"] = True
        self.cfg["practice"], self.cfg["practice_told"] = time.time() if practice else 0.0, False
        self.set("castle", not practice, True)
        if refused:
            for r in refused:
                self.add(r, False, False)
            messagebox.showinfo("Practice has started" if practice else "The gate is closed", f"{plural(len(refused), 'program')} on this PC had warning signs and did not become a citizen. See Results.")
        if self.page == "castle":
            self.go("castle")

    def castle_off(self):
        if messagebox.askyesno("Open the gate?", "Unknown programs can run again. The second wall still stops the ones that look dangerous.\n\nOpen it?"):
            self.set("castle", False, True)
            self.go("castle")

    def copy_alarm(self, copied, site, r):
        if getattr(self, "copy_window", None) and self.copy_window.winfo_exists():
            self.copy_window.destroy()
        w = self.copy_window = self.alarm_box("Don't paste this", "bad")
        text(w, "Don't paste this command", 18, C["bad"], True).pack(anchor="w", padx=px(24), pady=(px(20), px(2)))
        text(w, ("It was copied from " + readable_site(site) + "." if site else "A dangerous command was just copied."), 11).pack(anchor="w", padx=px(24), pady=(0, px(10)))
        self.reasons(w, r)
        text(w, "Real websites don't ask you to paste commands to prove you are human.", 10, C["muted"]).pack(anchor="w", padx=px(24), pady=(px(10), 0))
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))

        def clear():
            w.destroy()
            try:
                if self.root.clipboard_get().strip() == copied.strip():      # never wipe something newer
                    self.root.clipboard_clear()
                    self.root.clipboard_append("")
            except tk.TclError:
                pass

        def why():
            w.destroy()
            self.show()
            self.go("paste")
            self.paste_box.delete("1.0", "end")
            self.paste_box.insert("1.0", copied[:paste.MAX_TEXT + 1])
            self.check_paste()

        def fine():
            w.destroy()
            self.set("copy_fine", (self.cfg["copy_fine"] + [clipguard.mark(copied)])[-300:])
        Button(row, "Clear it", clear, "danger").pack(side="left")
        Button(row, "See why", why).pack(side="left", padx=px(10))
        Button(row, "I know this command", fine).pack(side="left")
        self.alarm_ready(w)

    def net_alarm(self, kind, path):
        if kind == "leak":
            messagebox.showwarning("The block doesn't work", f"{os.path.basename(path)} still goes online.\n\nAnother firewall, such as the one in your antivirus, is probably in charge. Block the program there instead.")
        else:
            self.notify(None, "New program went online", os.path.basename(path) + " has no signature", "warn", "web")
        if self.page == "web":
            self.go("web")

    # ---- internet
    def page_web(self):
        self.title("Internet", "Blocks scam sites in your browser and shows which programs go online.")
        cards = tk.Frame(self.area, bg=C["bg"])
        cards.pack(fill="x", pady=(px(14), 0))
        for n in (0, 1):
            cards.columnconfigure(n, weight=1, uniform="w")
        a, b = Card(cards), Card(cards)
        a.grid(row=0, column=0, sticky="nsew", padx=(0, px(6)))
        b.grid(row=0, column=1, sticky="nsew", padx=(px(6), 0))
        text(a, "Web protector", 13, bold=True).pack(anchor="w", padx=px(20), pady=(px(16), px(2)))
        text(a, "A browser add-on that blocks known scam sites and warns about lookalike addresses.", 10, C["muted"], wrap=True).pack(fill="x", padx=px(20))
        Button(a, "Add to my browser", self.web_setup, "main").pack(anchor="w", padx=px(20), pady=px(16))
        self.panic_head = text(b, "Emergency stop", 13, bold=True)
        self.panic_head.pack(anchor="w", padx=px(20), pady=(px(16), px(2)))
        self.panic_note = text(b, "Think you've been hacked? This cuts off the internet for every program on this PC.", 10, C["muted"], wrap=True)
        self.panic_note.pack(fill="x", padx=px(20))
        self.panic_button = Button(b, "Cut off internet", self.panic, "danger")
        self.panic_button.pack(anchor="w", padx=px(20), pady=px(16))
        if self.e.held:
            c = Card(self.area)
            c.pack(fill="x", pady=(px(12), 0))
            text(c, f"{plural(len(self.e.held), 'program')} paused", 12, C["warn"], True).pack(side="left", padx=px(20), pady=px(12))
            Button(c, "Decide now", lambda: self.held_alarm(self.e.held[0]), "main", 9).pack(side="right", padx=px(20))
        row = tk.Frame(self.area, bg=C["bg"])
        row.pack(side="bottom", fill="x", pady=(px(12), 0))
        Button(row, "Check selected", self.web_check, "main").pack(side="left")
        self.block_button = Button(row, "Block selected", self.web_block)
        self.block_button.pack(side="left", padx=px(8))
        Button(row, "Refresh", lambda: self.go("web")).pack(side="left")
        self.web_status = text(row, "", 9, C["muted"])
        self.web_status.pack(side="right")
        card = Card(self.area)
        card.pack(fill="both", expand=True, pady=(px(12), 0))
        self.web_table = self.table(card, [("app", "Program", 220), ("who", "Made by", 230), ("n", "Connections", 100), ("state", "Internet", 110)])
        self.web_table.tag_configure("unsigned", foreground=C["warn"])
        self.web_table.tag_configure("blocked", foreground=C["bad"])
        self.web_table.insert("", "end", values=("Looking...", "", "", ""))
        self.web_table.bind("<<TreeviewSelect>>", lambda _: self.block_label(), add="+")
        self.web_rows = []

        def load():
            stopped = netguard.blocked()
            now, panic = netguard.online(), netguard.panic_on()
            rows = [(p, len(l), os.path.normcase(p) in stopped) for p, l in now.items()]
            here = {os.path.normcase(p) for p in now}
            rows += [(p, 0, True) for p in stopped if p not in here]
            # the list shows at once, the slower signatures follow
            self.e.events.put(("webpage", ([(p, None, n, b) for p, n, b in sorted(rows, key=lambda r: (not r[2], -r[1]))], panic)))
            with ThreadPoolExecutor(2) as pool:
                names = list(pool.map(lambda r: netguard.signer(r[0]) if os.path.isfile(r[0]) else "", rows))
            self.e.events.put(("webpage", (sorted(((p, w, n, b) for (p, n, b), w in zip(rows, names)), key=lambda r: (not r[3], bool(r[1]), -r[2])), panic)))
        threading.Thread(target=load, daemon=True).start()

    def fill_web(self, rows, panic):
        before, t = self.web_picked(), self.web_table
        self.web_rows = rows
        t.delete(*t.get_children())
        for i, (p, who, n, stop) in enumerate(rows):
            t.insert("", "end", iid=str(i), values=(os.path.basename(p), "Checking..." if who is None else who or "Unknown, no signature", n, "Blocked" if stop else "Allowed"), tags=("blocked",) if stop else () if who or who is None else ("unsigned",))
            if before and before[0] == p:
                t.selection_set(str(i))
        self.panic_is = panic
        self.panic_head.configure(text="Internet is cut off" if panic else "Emergency stop", fg=C["bad"] if panic else C["ink"])
        self.panic_button.relabel("Turn internet back on" if panic else "Cut off internet")
        self.block_label()

    def web_picked(self):
        s = self.web_table.selection()
        return self.web_rows[int(s[0])] if s and self.web_rows else None

    def block_label(self):
        r = self.web_picked()
        self.block_button.relabel("Unblock selected" if r and r[3] else "Block selected")

    def web_check(self):
        if (r := self.web_picked()) and os.path.isfile(r[0]):
            self.start("file", [r[0]])

    def web_block(self):
        r = self.web_picked()
        if not r:
            return
        name = os.path.basename(r[0])
        if not r[3] and wall.protected(r[0]) and "Microsoft" in (r[1] or "Microsoft") and not messagebox.askyesno("Block a part of Windows?", f"{name} belongs to Windows. Blocking it can stop updates or other things from working.\n\nBlock it anyway?"):
            return
        try:
            args = netguard.unblock_args(r[0]) if r[3] else netguard.block_args(r[0])
        except ValueError:
            return
        self.web_status.configure(text="Windows asks for permission...")
        threading.Thread(target=lambda: self.e.events.put(("webdone", ("block", r[0], not r[3], netguard.as_admin(args)))), daemon=True).start()

    def panic(self):
        on = not getattr(self, "panic_is", False)
        if on and not messagebox.askyesno("Cut off the internet?", "Every program on this PC goes offline, including calls and downloads. You can turn it back on here.\n\nCut it off?"):
            return
        self.web_status.configure(text="Windows asks for permission...")

        def work():
            code = netguard.as_admin(netguard.panic_args(on))
            self.e.events.put(("webdone", ("panic", "", on, code, netguard.internet_works() if on and code == 0 else None)))
        threading.Thread(target=work, daemon=True).start()

    def web_done(self, what, path, on, code, still=None):
        if code is None:
            messagebox.showinfo("Nothing changed", "Windows needs your permission to change the firewall.")
        elif what == "panic" and (netguard.panic_on() != on):
            messagebox.showwarning("It didn't work", "Windows didn't change the firewall. To cut off the internet, turn off Wi-Fi or unplug the cable.")
        elif what == "panic" and still:
            messagebox.showwarning("The internet still works", "Another firewall, such as the one in your antivirus, is in charge. Turn off Wi-Fi or unplug the cable instead.")
        elif what == "block" and (os.path.normcase(path) in netguard.blocked()) != on:
            messagebox.showwarning("It didn't work", "Windows didn't change the firewall.")
        elif what == "block" and on:
            self.notify(None, "Blocked", os.path.basename(path) + " can't go online", "good", "web")
        config.log(self.cfg, "firewall", what=what, path=path, on=on, ok=code == 0)
        if self.page == "web":
            self.go("web")

    def web_setup(self):
        """The browser needs a folder that stays in place, so the add-on is copied next to the settings."""
        try:
            folder = web_folder()
        except OSError as e:
            messagebox.showerror("Could not prepare the add-on", str(e))
            return
        w = self.alarm_box("Add the web protector", "accent")
        text(w, "Add it to Chrome or Edge", 17, bold=True).pack(anchor="w", padx=px(24), pady=(px(20), px(8)))
        for n, step in enumerate(["Open a new tab and go to chrome://extensions (in Edge: edge://extensions).", "Turn on \"Developer mode\".", "Click \"Load unpacked\".", "Paste the folder path into the \"Folder\" box and choose \"Select Folder\"."], 1):
            text(w, f"{n}.  {step}", 11).pack(anchor="w", padx=px(24), pady=px(3))
        text(w, "Your browser asks to let it see the sites you visit. It needs that to check addresses. They stay on your PC.", 9, C["muted"]).pack(anchor="w", padx=px(24), pady=(px(10), 0))
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(str(folder))
            button.relabel("Copied")
        button = Button(row, "Copy folder path", copy, "main")
        button.pack(side="left")
        Button(row, "Done", w.destroy).pack(side="left", padx=px(10))
        self.alarm_ready(w)

    def keyboard_alarm(self):
        """A bad USB stick types commands by pretending to be a keyboard, so this shows even when pop-ups are off."""
        if self.keyboard_window and self.keyboard_window.winfo_exists():
            return
        w = self.keyboard_window = tk.Toplevel(self.root, bg=C["card"], highlightthickness=3, highlightbackground=C["warn"])
        w.title("New keyboard")
        w.attributes("-topmost", True)
        text(w, "A new keyboard was connected", 18, C["warn"], True).pack(anchor="w", padx=px(24), pady=(px(20), px(4)))
        text(w, "Did you just connect a keyboard, mouse or controller? Then this is fine.\n\nIf you only plugged in a USB stick or cable, unplug it now.\nIt may be pretending to be a keyboard to type commands.", 11).pack(anchor="w", padx=px(24))
        row = tk.Frame(w, bg=C["card"])
        row.pack(anchor="w", padx=px(24), pady=px(20))
        Button(row, "It's mine", w.destroy, "main").pack(side="left")
        Button(row, "Lock my PC", lambda: (w.destroy(), system.lock_pc()), "danger").pack(side="left", padx=px(10))
        w.update_idletasks()
        w.geometry(f"+{(w.winfo_screenwidth() - w.winfo_reqwidth()) // 2}+{(w.winfo_screenheight() - w.winfo_reqheight()) // 3}")
        if self.cfg["sound"]:
            winsound.MessageBeep(winsound.MB_ICONHAND)

    def notify(self, r, head, line, color, page="home", urgent=False):
        """Small alert in the screen corner. It does not steal the keyboard."""
        if not self.cfg["popups"] or (not urgent and self.cfg["quiet_fullscreen"] and system.fullscreen_app()):
            return
        # several warnings in a few seconds become one pop-up
        now = time.time()
        self.recent = [t for t in self.recent if now - t < 8] + [now]
        if len(self.recent) > 3 and not urgent:
            if len(self.recent) > 4 and self.toast and self.toast.winfo_exists():
                return
            r, head, line, page = None, "Several warnings", "Open Results to see all of them", "results"
        if self.toast and self.toast.winfo_exists():
            self.toast.destroy()
        t = self.toast = tk.Toplevel(self.root, bg=C["card"], highlightthickness=1, highlightbackground=C[color])
        t.overrideredirect(True)
        t.attributes("-topmost", True)
        text(t, head, 12, C[color], True).pack(anchor="w", padx=px(18), pady=(px(14), 0))
        text(t, line[:52], 10).pack(anchor="w", padx=px(18))
        row = tk.Frame(t, bg=C["card"])
        row.pack(anchor="w", padx=px(16), pady=px(12))

        def look():
            t.destroy()
            self.show()
            if page == "attack":
                if self.e.attack:
                    self.alarm(self.e.attack)
                return
            if r in self.reports:
                self.picked = r
            self.go("results" if r in self.reports else "lock" if r else page)
        Button(row, "See why" if r else "Open", look, "main", 9).pack(side="left")
        Button(row, "Close", t.destroy, size=9).pack(side="left", padx=px(8))
        t.update_idletasks()
        t.geometry(f"+{t.winfo_screenwidth() - t.winfo_reqwidth() - px(20)}+{t.winfo_screenheight() - t.winfo_reqheight() - px(70)}")
        t.after(12000, lambda: t.winfo_exists() and t.destroy())
        if self.cfg["sound"] and color != "good":
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)

    def close(self):
        if self.tray and self.cfg["tray"]:
            self.root.withdraw()
            if not self.cfg["tray_told"]:
                self.set("tray_told", True)
                self.notify(None, "Still running", "Find Second Opinion next to the clock. Right-click it to quit.", "accent")
            return
        if self.guards_on() and not messagebox.askyesno("Close Second Opinion?", "The guards stop when you close this window. To keep them on, minimize it instead, or turn on \"Keep running\" in Settings.\n\nClose anyway?"):
            return
        self.quit()

    def guards_on(self):
        return any(self.cfg[k] for k in ("guard", "startup_guard", "ransom_guard", "camera_guard", "usb_guard", "security_guard", "wall_guard", "copy_guard", "net_guard"))

    def show(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def tray_action(self, what):
        if what == "show":
            self.show()
        elif what == "quick":
            self.show()
            self.start("quick")
        elif what == "guard":
            self.set("guard", not self.cfg["guard"], True)
            self.go(self.page)
        elif what == "quit":
            self.quit()

    def quit(self):
        if self.e.held and not messagebox.askyesno("Quit Second Opinion?", "Some programs are waiting for your answer. Quitting closes them.\n\nQuit anyway?"):
            return
        self.e.close_held()
        desktop.closed_by_user()
        self.closed = True
        self.e.cancel()
        if self.tray:
            self.tray.stop()
        self.root.destroy()


def run(hidden=False, restarted=False):
    single = desktop.Single()
    if not single.first:
        if not hidden:
            desktop.tell("show")
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)     # sharp text on high-resolution screens
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SecondOpinion")
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    app = App(root, single=single, hidden=hidden)
    if restarted:
        config.log(app.cfg, "restarted")
        app.notify(None, "Second Opinion was closed", "Something closed it, so it started again.", "warn", "history", urgent=True)
    root.mainloop()
    os._exit(0)      # do not wait for a check that is still finishing
