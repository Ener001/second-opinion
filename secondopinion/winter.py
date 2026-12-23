"""The Christmas pack: snowy scene, falling snow, twinkling lights and snow on the cards. All drawn here, no image files."""
import ctypes, datetime, math, random, tkinter as tk
from PIL import Image, ImageDraw, ImageFilter, ImageTk
from .widgets import C, px

BULBS = ("#ff5a5f", "#ffd166", "#5fe0b0", "#6cc5ff", "#ff9ad5")


def in_season(day=None):
    d = day or datetime.date.today()
    return d.month == 12 or (d.month == 1 and d.day <= 6)


def greeting(day=None):
    d = day or datetime.date.today()
    if d.month == 12 and d.day < 24:
        n = 25 - d.day
        return f"{n} days until Christmas"
    if d.month == 12 and d.day <= 26:
        return "Merry Christmas!"
    return "Happy New Year!" if in_season(d) else "Winter mode"


def motion_allowed():
    """Respects Windows' own "Animation effects" setting."""
    on = ctypes.c_int(1)
    ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(on), 0)
    return bool(on.value)


def _pine(d, x, base, h, body, snow):
    for i in range(4):
        top, w = base - h + i * h * .2, h * (.15 + .075 * i)
        low = top + h * .36
        d.polygon([(x, top), (x - w, low), (x + w, low)], fill=body)
        d.polygon([(x, top), (x - w * .5, top + (low - top) * .5), (x - w * .18, top + (low - top) * .42), (x + w * .1, top + (low - top) * .55), (x + w * .42, top + (low - top) * .42)], fill=snow)
    d.rectangle((x - h * .035, base - h * .06, x + h * .035, base + h * .03), fill="#3a2a22")


def scene(w, h, corner, outside):
    """Winter night for behind the status ring."""
    k = 2
    W, H = w * k, h * k
    rnd = random.Random(24)
    im = Image.new("RGB", (W, H))
    d = ImageDraw.Draw(im)
    for y in range(H):
        t = y / H
        d.line((0, y, W, y), fill=(round(9 + 17 * t), round(26 + 42 * t), round(38 + 36 * t)))
    for _ in range(90):
        x, y, r = rnd.random() * W, rnd.random() * H * .6, rnd.choice((1, 1, 2, 3))
        d.ellipse((x, y, x + r, y + r), fill="#c9dbe8")
    glow = Image.new("L", (W, H), 0)
    mx, my, mr = W * .9, H * .2, H * .075
    ImageDraw.Draw(glow).ellipse((mx - mr * 1.9, my - mr * 1.9, mx + mr * 1.9, my + mr * 1.9), fill=75)
    im.paste("#f5edcf", mask=glow.filter(ImageFilter.GaussianBlur(mr * .8)))
    d = ImageDraw.Draw(im)
    d.ellipse((mx - mr, my - mr, mx + mr, my + mr), fill="#f7f0d6")

    def hill(base, amp, wave, shift, color):
        pts = [(x, H * base - H * amp * math.sin(x / W * wave + shift)) for x in range(0, W + 9, 8)]
        d.polygon([(0, H), *pts, (W, H)], fill=color)
        return lambda x: H * base - H * amp * math.sin(x / W * wave + shift)
    far = hill(.82, .035, 5, .6, "#33596a")
    for x in range(int(W * .02), W, int(W * .043)):
        _pine(d, x + rnd.randint(-14, 14), far(x) + 6, H * rnd.uniform(.09, .15), "#1d4147", "#6f97a6")
    mid = hill(.89, .03, 4, 2.4, "#a9c6d3")
    for f in (.70, .75, .955):
        _pine(d, W * f, mid(W * f) + 8, H * rnd.uniform(.24, .32), "#1c5140", "#e9f3f8")
    # cabin with lit windows
    cx, cb, s = W * .85, mid(W * .85) + H * .025, H * .13
    d.rectangle((cx - s * .8, cb - s * .75, cx + s * .8, cb), fill="#5a3527")
    d.rectangle((cx + s * .38, cb - s * 1.6, cx + s * .6, cb - s), fill="#44281e")
    d.polygon([(cx - s * 1.05, cb - s * .7), (cx, cb - s * 1.5), (cx + s * 1.05, cb - s * .7)], fill="#f1f7fb")
    d.rectangle((cx - s * .15, cb - s * .5, cx + s * .15, cb), fill="#a63a3a")
    for o in (-.52, .52):
        d.rectangle((cx + (o - .16) * s, cb - s * .5, cx + (o + .16) * s, cb - s * .2), fill="#ffd67a")
    hill(.965, .018, 5, 4.2, "#e8f2f7")
    im = im.resize((w, h), Image.LANCZOS)
    mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, W - 1, H - 1), corner * k, fill=255)
    out = Image.new("RGB", (w, h), outside)
    out.paste(im, mask=mask.resize((w, h), Image.LANCZOS))
    return out


def snow_cap(im, k, corner):
    """Adds a soft edge of snow along the top of a card image that is k times too large."""
    w, _ = im.size
    d, rnd, x = ImageDraw.Draw(im), random.Random(w), corner * .55
    end = w - corner * .55
    d.rounded_rectangle((x, 0, end, px(4) * k), px(2) * k, fill="#eef6fa")
    while x < end - px(10) * k:
        size = rnd.uniform(9, 24) * k * px(10) / 10
        size = min(size, end - x)
        depth = rnd.uniform(3, 8) * k * px(10) / 10
        d.ellipse((x, px(2) * k - depth, x + size, px(2) * k + depth), fill="#eef6fa")
        x += size * .72


def santa_hat(im, n):
    """Puts a hat on the upper right of the status ring (n is the image size)."""
    k = 3
    s = round(n * .40)
    hat = Image.new("RGBA", (s * k, s * k), (0, 0, 0, 0))
    d = ImageDraw.Draw(hat)
    u = s * k
    d.polygon([(u * .1, u * .72), (u * .3, u * .3), (u * .55, u * .13), (u * .8, u * .26), (u * .93, u * .52), (u * .76, u * .42), (u * .86, u * .72)], fill="#d93a43")
    d.polygon([(u * .55, u * .13), (u * .8, u * .26), (u * .93, u * .52), (u * .76, u * .42), (u * .66, u * .33)], fill="#b52a33")
    d.rounded_rectangle((u * .03, u * .66, u * .93, u * .85), u * .09, fill="#f6fafc")
    d.ellipse((u * .82, u * .46, u * .99, u * .63), fill="#f6fafc")
    hat = hat.rotate(-24, Image.BICUBIC, expand=True)
    hat = hat.resize((hat.width // k, hat.height // k), Image.LANCZOS)
    im.alpha_composite(hat, (min(n - hat.width, round(n * .53)), 0))


def tree(size):
    """Small decorated tree for the sidebar."""
    k = 3
    n = size * k
    im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    _pine(d, n / 2, n * .93, n * .84, "#2a7a5c", "#e9f3f8")
    for i, (x, y) in enumerate(((.5, .36), (.42, .5), (.6, .53), (.36, .66), (.53, .68), (.67, .71), (.31, .82), (.47, .84), (.62, .85), (.74, .84))):
        d.ellipse((n * (x - .025), n * (y - .025), n * (x + .025), n * (y + .025)), fill=BULBS[i % 5])
    pts = [(n / 2 + n * r * math.sin(a * math.pi / 5), n * .085 - n * r * math.cos(a * math.pi / 5)) for a in range(10) for r in ((.08,) if a % 2 == 0 else (.035,))]
    d.polygon(pts, fill="#ffd166")
    return im.resize((size, size), Image.LANCZOS)


class Lights(tk.Canvas):
    """String of lights along the top of the window."""
    def __init__(self, parent, moving):
        super().__init__(parent, height=px(30), bg=C["side"], highlightthickness=0, bd=0)
        self.moving, self.step, self.bulbs = moving, 0, []
        self.bind("<Configure>", self.draw)
        if moving:
            self.after(700, self.blink)

    def draw(self, _=None):
        self.delete("all")
        self.bulbs, w, gap = [], self.winfo_width(), px(150)
        for s in range(0, w + gap, gap):
            pts = [(s + gap * t / 12, px(3) + px(11) * math.sin(math.pi * t / 12)) for t in range(13)]
            self.create_line(*[v for p in pts for v in p], fill=C["line"], width=px(2), smooth=True)
            for t in (1.5, 4.5, 7.5, 10.5):
                x, y = s + gap * t / 12, px(3) + px(11) * math.sin(math.pi * t / 12)
                self.create_rectangle(x - px(2), y - px(1), x + px(2), y + px(3), fill=C["muted"], width=0)
                glow = self.create_oval(x - px(6), y, x + px(6), y + px(14), width=0)
                self.bulbs.append((glow, self.create_oval(x - px(3), y + px(2), x + px(3), y + px(11), width=0)))
        self.color()

    def color(self):
        from .widgets import mix
        for i, (glow, bulb) in enumerate(self.bulbs):
            c = BULBS[i % 5]
            on = not self.moving or (i + self.step) % 3 != 0
            self.itemconfigure(bulb, fill=c if on else mix(C["side"], c, .45))
            self.itemconfigure(glow, fill=mix(C["side"], c, .28) if on else C["side"])

    def blink(self):
        if self.winfo_exists():
            self.step += 1
            self.color()
            self.after(700, self.blink)


class Snow:
    """Falling snow on a canvas. Sleeps while the window is hidden."""
    def __init__(self, canvas, count=60):
        self.c, rnd = canvas, random.Random()
        self.flakes = []
        for _ in range(count):
            r = rnd.choice((1, 1, 1.5, 2, 2.6)) * px(10) / 10
            i = canvas.create_oval(0, 0, 2 * r, 2 * r, width=0, fill="#ffffff" if r > px(10) * .19 else "#b9cfdb", tags="snow")
            self.flakes.append([i, rnd.random(), rnd.random(), r, rnd.random() * 6.3])
        self.tick()

    def tick(self):
        c = self.c
        if not c.winfo_exists():
            return
        if not c.winfo_viewable():
            c.after(600, self.tick)
            return
        w, h = c.winfo_width(), c.winfo_height()
        for f in self.flakes:
            f[2] += f[3] * .55 / max(h, 1)
            f[4] += .03
            if f[2] > 1:
                f[1], f[2] = random.random(), -.02
            x, y = f[1] * w + math.sin(f[4]) * px(9), f[2] * h
            c.coords(f[0], x, y, x + 2 * f[3], y + 2 * f[3])
        c.after(45, self.tick)
