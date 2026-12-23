"""Small set of rounded, themed widgets drawn with Pillow."""
import tkinter as tk
from PIL import Image, ImageDraw, ImageTk

THEMES = {   # bg, side, card, raised, line, ink, muted, accent, on-accent
    "Lagoon": dict(bg="#0c1626", side="#0a1220", card="#14233a", up="#1e3150", line="#26395a", ink="#eef4ff", muted="#9db0cc", accent="#38bdf8", on="#06202e"),
    "Ember": dict(bg="#1a1412", side="#140f0e", card="#29201d", up="#3a2d28", line="#483831", ink="#fff4ec", muted="#c9b1a4", accent="#ff9d5c", on="#2b1204"),
    "Orchid": dict(bg="#17121f", side="#110d18", card="#241c31", up="#342846", line="#413356", ink="#f7f0ff", muted="#b9a9cf", accent="#d88cff", on="#250638"),
    "Christmas": dict(bg="#0c211c", side="#081814", card="#14332b", up="#1f4a3e", line="#2c5e50", ink="#fdf8ee", muted="#a9c6ba", accent="#f4cf72", on="#2b1d02"),
    "Daylight": dict(bg="#eef2f8", side="#e2e8f2", card="#ffffff", up="#e6ecf6", line="#d3dbe8", ink="#18222f", muted="#53627a", accent="#1565d8", on="#ffffff"),
}
DARK_STATUS = dict(good="#5fe0b0", warn="#ffc857", bad="#ff7272")
LIGHT_STATUS = dict(good="#13714b", warn="#8a5200", bad="#b8232a")
C = {}
S = 1.0
SNOWY = False
_cache = {}


def use(theme):
    global SNOWY
    SNOWY = theme == "Christmas"
    C.clear()
    C.update(THEMES.get(theme, THEMES["Lagoon"]))
    C.update(LIGHT_STATUS if theme == "Daylight" else DARK_STATUS)
    if SNOWY:
        C["warn"] = "#ff9d4d"      # the gold accent is too close to the usual yellow
    _cache.clear()


def px(n):
    return max(1, round(n * S)) if n else 0


def mix(a, b, t):
    pa, pb = ([int(c[i:i + 2], 16) for i in (1, 3, 5)] for c in (a, b))
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(pa, pb))


def rounded(w, h, r, fill, bg, outline=None, width=0, snow=False):
    key = (w, h, r, fill, bg, outline, width, snow)
    if key not in _cache:
        if len(_cache) > 400:
            _cache.clear()
        k = 3
        im = Image.new("RGB", (w * k, h * k), bg)
        ImageDraw.Draw(im).rounded_rectangle((0, 0, w * k - 1, h * k - 1), r * k, fill=fill, outline=outline, width=width * k)
        if snow:
            from .winter import snow_cap
            snow_cap(im, k, r * k)
        _cache[key] = ImageTk.PhotoImage(im.resize((w, h), Image.LANCZOS))
    return _cache[key]


def font(size, bold=False):
    return ("Segoe UI Semibold" if bold else "Segoe UI", size)


def text(parent, value="", size=10, color=None, bold=False, wrap=False, **kw):
    w = tk.Label(parent, text=value, bg=parent["bg"], fg=color or C["ink"], font=font(size, bold), anchor="w", justify="left", bd=0, padx=0, pady=0, **kw)
    if wrap:
        w.bind("<Configure>", lambda e: w.configure(wraplength=max(80, e.width)))
    return w


def icon(parent, glyph, size=16, color=None):
    return tk.Label(parent, text=glyph, bg=parent["bg"], fg=color or C["accent"], font=("Segoe Fluent Icons", size), bd=0, padx=0, pady=0)


class Card(tk.Frame):
    """Frame with a rounded background."""
    def __init__(self, parent, fill=None, radius=14):
        self.fill, self.radius, self.outer = fill or C["card"], radius, parent["bg"]
        super().__init__(parent, bg=self.fill)
        self.back = tk.Label(self, bd=0, bg=self.outer)
        self.back.place(x=0, y=0, relwidth=1, relheight=1)
        self.bind("<Configure>", self.draw)

    def draw(self, _=None):
        w, h = self.winfo_width(), self.winfo_height()
        if w > 4 and h > 4:
            self.back.image = rounded(w, h, px(self.radius), self.fill, self.outer, snow=SNOWY)
            self.back.configure(image=self.back.image)


def clickable(w, cmd):
    w.configure(takefocus=1, cursor="hand2")
    w.bind("<Button-1>", lambda _: (w.focus_set(), cmd()))
    w.bind("<Return>", lambda _: cmd())
    w.bind("<space>", lambda _: cmd())


class Button(tk.Label):
    def __init__(self, parent, label, cmd, kind="plain", size=10, wide=0):
        fill, fg = {"main": (C["accent"], C["on"]), "danger": (C["bad"], "#2a0505" if C["bg"] < "#8" else "#ffffff"), "plain": (C["up"], C["ink"])}[kind]
        super().__init__(parent, text=label, bg=parent["bg"], fg=fg, font=font(size, True), compound="center", bd=0, padx=0, pady=0)
        self.fill, self.wide = fill, wide
        self.relabel(label)
        clickable(self, cmd)
        for ev in ("<Enter>", "<FocusIn>", "<Leave>", "<FocusOut>"):
            self.bind(ev, self.state)
        self.hover = self.focused = False

    def relabel(self, label):
        import tkinter.font as tkfont
        f = tkfont.Font(font=self["font"])
        self.w, self.h = max(px(self.wide), f.measure(label) + px(34)), f.metrics("linespace") + px(18)
        self.configure(text=label)
        self.paint(self.fill)

    def paint(self, fill, ring=None):
        self.image = rounded(self.w, self.h, self.h // 2, fill, self.master["bg"], ring, px(2) if ring else 0)
        self.configure(image=self.image)

    def state(self, e):
        name = str(e.type)
        self.hover = name == "Enter" or (self.hover and name != "Leave")
        self.focused = name == "FocusIn" or (self.focused and name != "FocusOut")
        self.paint(mix(self.fill, C["ink"], .16) if self.hover else self.fill, C["ink"] if self.focused else None)


class Toggle(tk.Label):
    def __init__(self, parent, value, cmd):
        super().__init__(parent, bg=parent["bg"], bd=0)
        self.value, self.cmd = value, cmd
        clickable(self, self.flip)
        self.bind("<FocusIn>", lambda _: self.paint(True))
        self.bind("<FocusOut>", lambda _: self.paint())
        self.paint()

    def flip(self):
        self.value = not self.value
        self.paint(True)
        self.cmd(self.value)

    def paint(self, focus=False):
        w, h, k = px(44), px(24), 3
        im = Image.new("RGB", (w * k, h * k), self.master["bg"])
        d = ImageDraw.Draw(im)
        d.rounded_rectangle((0, 0, w * k - 1, h * k - 1), h * k // 2, fill=C["accent"] if self.value else mix(C["card"], C["muted"], .45),
                            outline=C["ink"] if focus else None, width=px(2) * k if focus else 0)
        r, x = h * k // 2, (w - h) * k if self.value else 0
        m = px(4) * k
        d.ellipse((x + m, m, x + 2 * r - m, 2 * r - m), fill=C["on"] if self.value else C["ink"])
        self.image = ImageTk.PhotoImage(im.resize((w, h), Image.LANCZOS))
        self.configure(image=self.image)


class Choice(tk.Frame):
    """Row of options where one is active."""
    def __init__(self, parent, options, value, cmd):
        super().__init__(parent, bg=parent["bg"])
        self.cmd, self.items = cmd, {}
        for key, label in options:
            b = Button(self, label, lambda k=key: self.pick(k))
            b.pack(side="left", padx=(0, px(6)))
            self.items[key] = b
        self.show(value)

    def show(self, value):
        for k, b in self.items.items():
            b.fill = C["accent"] if k == value else C["up"]
            b.configure(fg=C["on"] if k == value else C["ink"])
            b.paint(b.fill)

    def pick(self, key):
        self.show(key)
        self.cmd(key)


class Hero(tk.Canvas):
    """The big panel on Home: status ring, headline and two buttons, over a plain or winter background."""
    def __init__(self, parent, main, second, moving=False, corner_text=""):
        super().__init__(parent, bg=parent["bg"], highlightthickness=0, bd=0, takefocus=1, height=px(230))
        self.commands, self.active, self.hover, self.state_now, self.pictures = (main, second), 0, None, None, {}
        self.back = self.create_image(0, 0, anchor="nw")
        if SNOWY and moving:
            from .winter import Snow
            self.after(50, lambda: self.winfo_exists() and (Snow(self), self.tag_raise("front")))
        self.ring = self.create_image(0, 0, tags="front")
        self.mid = self.create_text(0, 0, tags="front")
        self.head = self.create_text(0, 0, anchor="sw", fill=C["ink"], font=font(23, True), tags="front")
        self.sub = self.create_text(0, 0, anchor="nw", fill=mix(C["muted"], C["ink"], .45 if SNOWY else 0), font=font(11), tags="front")
        self.corner = self.create_text(0, 0, anchor="nw", text=corner_text, fill=C["accent"], font=font(11, True), tags="front")
        self.buttons = [(self.create_image(0, 0, tags=("front", f"b{i}")), self.create_text(0, 0, font=font(12, True), tags=("front", f"b{i}"))) for i in (0, 1)]
        for i in (0, 1):
            self.tag_bind(f"b{i}", "<Enter>", lambda _, i=i: self.point(i))
            self.tag_bind(f"b{i}", "<Leave>", lambda _: self.point(None))
            self.tag_bind(f"b{i}", "<Button-1>", lambda _, i=i: self.commands[i]())
        for key in ("<Return>", "<space>"):
            self.bind(key, lambda _: self.commands[self.active]())
        for key in ("<Left>", "<Right>"):
            self.bind(key, self.switch)
        self.bind("<FocusIn>", lambda _: self.paint_buttons())
        self.bind("<FocusOut>", lambda _: self.paint_buttons())
        self.bind("<Configure>", self.arrange)
        self.job = None

    def point(self, i):
        self.hover = i
        self.configure(cursor="hand2" if i is not None else "")
        self.paint_buttons()

    def switch(self, _):
        self.active = 1 - self.active if self.state_now and self.state_now[5] else 0
        self.paint_buttons()

    def arrange(self, _=None):
        if self.job:
            self.after_cancel(self.job)
        self.job = self.after(60, self.paint_back)
        w, h = self.winfo_width(), self.winfo_height()
        self.n = max(px(110), min(px(190), h - px(36)))
        self.y = round(h * (.45 if SNOWY else .5))
        self.y = max(self.n // 2 + px(12), self.y)
        self.x = px(30) + self.n + px(30)
        self.coords(self.ring, px(30) + self.n / 2, self.y)
        self.coords(self.mid, px(30) + self.n / 2, self.y)
        self.coords(self.head, self.x, self.y - px(18))
        self.coords(self.sub, self.x, self.y - px(16))
        self.coords(self.corner, self.x, px(18))
        for item in (self.head, self.sub):
            self.itemconfigure(item, width=max(px(200), w - self.x - px(24)))
        now, self.state_now = self.state_now, None
        if now:
            self.show(*now)

    def paint_back(self):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 10 or h < 10:
            return
        if SNOWY:
            from .winter import scene
            self.pictures["back"] = ImageTk.PhotoImage(scene(w, h, px(20), self["bg"]))
        else:
            self.pictures["back"] = rounded(w, h, px(20), C["card"], self["bg"])
        self.itemconfigure(self.back, image=self.pictures["back"])

    def show(self, head, sub, color, glyph, main, second, part=None, spin=0):
        now = (head, sub, color, glyph, main, second, part, spin)
        if now == self.state_now or not hasattr(self, "n"):
            self.state_now = now
            return
        old, self.state_now = self.state_now, now
        self.itemconfigure(self.head, text=head)
        self.itemconfigure(self.sub, text=sub)
        if not old or (old[2], old[3], old[6], old[7]) != (color, glyph, part, spin):
            self.paint_ring(color, glyph, part, spin)
        self.paint_buttons()

    def paint_ring(self, color, glyph, part, spin):
        n, k = self.n, 2
        im = Image.new("RGBA", (n * k, n * k), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        rgb = tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))
        base = tuple(int(C["card"][i:i + 2], 16) for i in (1, 3, 5))
        tint = lambda t: tuple(round(b + (c - b) * t) for b, c in zip(base, rgb))
        pad, wide = px(12) * k, px(9) * k
        d.ellipse((0, 0, n * k - 1, n * k - 1), fill=(*rgb, 26))
        box = (pad, pad, n * k - pad, n * k - pad)
        d.ellipse(box, fill=(*tint(.14), 235))
        d.arc(box, 0, 360, fill=(*tint(.34), 255), width=wide)
        if part is None:
            d.arc(box, 0, 360, fill=(*rgb, 255), width=wide)
        elif part > 0:
            d.arc(box, -90, -90 + 360 * min(1, part), fill=(*rgb, 255), width=wide)
        else:
            d.arc(box, spin, spin + 80, fill=(*rgb, 255), width=wide)
        im = im.resize((n, n), Image.LANCZOS)
        if SNOWY:
            from .winter import santa_hat
            santa_hat(im, n)
        self.pictures["ring"] = ImageTk.PhotoImage(im)
        self.itemconfigure(self.ring, image=self.pictures["ring"])
        if part is None:
            self.itemconfigure(self.mid, text=glyph, fill=color, font=("Segoe Fluent Icons", 42))
        else:
            self.itemconfigure(self.mid, text=f"{part * 100:.0f}%" if part > 0 else "...", fill=C["ink"], font=font(25, True))

    def paint_buttons(self):
        if not self.state_now or not hasattr(self, "n"):
            return
        import tkinter.font as tkfont
        f, x = tkfont.Font(font=font(12, True)), self.x
        low = self.bbox(self.sub)
        y = (low[3] if low else self.y) + px(34)
        for i, ((pic, label), words) in enumerate(zip(self.buttons, self.state_now[4:6])):
            state = "normal" if words else "hidden"
            self.itemconfigure(pic, state=state)
            self.itemconfigure(label, state=state)
            if not words:
                continue
            w, h = max(px(170 if i == 0 else 0), f.measure(words) + px(40)), f.metrics("linespace") + px(20)
            fill = C["accent"] if i == 0 else C["up"]
            fill = mix(fill, C["ink"], .16) if self.hover == i else fill
            ring = self.focus_get() is self and self.active == i
            k = 3
            im = Image.new("RGBA", (w * k, h * k), (0, 0, 0, 0))
            ImageDraw.Draw(im).rounded_rectangle((0, 0, w * k - 1, h * k - 1), h * k // 2, fill=fill, outline=C["ink"] if ring else None, width=px(2) * k if ring else 0)
            self.pictures[i] = ImageTk.PhotoImage(im.resize((w, h), Image.LANCZOS))
            self.itemconfigure(pic, image=self.pictures[i])
            self.itemconfigure(label, text=words, fill=C["on"] if i == 0 else C["ink"])
            for item in (pic, label):
                self.coords(item, x + w / 2, y)
            x += w + px(10)


class Scroller(tk.Frame):
    """Scrolling area. Put content in .body."""
    def __init__(self, parent):
        super().__init__(parent, bg=parent["bg"])
        from tkinter import ttk
        self.canvas = tk.Canvas(self, bg=parent["bg"], highlightthickness=0, bd=0)
        bar = ttk.Scrollbar(self, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.body = tk.Frame(self.canvas, bg=parent["bg"])
        win = self.canvas.create_window(0, 0, anchor="nw", window=self.body)
        self.body.bind("<Configure>", lambda _: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(win, width=e.width - px(12)))
        self.bind("<Enter>", lambda _: self.bind_all("<MouseWheel>", self.wheel))
        self.bind("<Leave>", lambda _: self.unbind_all("<MouseWheel>"))
        self.bind("<Destroy>", lambda _: self.unbind_all("<MouseWheel>"))

    def wheel(self, e):
        if self.body.winfo_height() > self.canvas.winfo_height():
            self.canvas.yview_scroll(-e.delta // 120 * 2, "units")
