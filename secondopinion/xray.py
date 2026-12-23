"""A deeper look inside a file, for people who want the facts. Only reads."""
import datetime, io, ipaddress, os, re, struct, zipfile
from . import scanner

URL = re.compile(r"\b(https?|ftp)://([a-z0-9.\-\[\]:]{3,200})(/[^\s\"'<>|)\\]*)?", re.I)
SHORT = {"bit.ly", "tinyurl.com", "is.gd", "t.co", "cutt.ly", "rb.gy", "shorturl.at", "goo.su", "t.ly"}
DROPS = ("pastebin.com", "paste.ee", "rentry.co", "transfer.sh", "cdn.discordapp.com", "file.io", "gofile.io", "catbox.moe", "ngrok", "trycloudflare.com")
BORING = ("schemas.microsoft.com", "www.w3.org", "schemas.openxmlformats.org", "crl.", "ocsp.", "cacerts.", "ns.adobe.com", "purl.org")
ABILITIES = {"Reads or changes other programs": (b"WriteProcessMemory", b"ReadProcessMemory", b"CreateRemoteThread"), "Uses the internet": (b"InternetOpen", b"WinHttpOpen", b"URLDownloadToFile", b"WSAStartup", b"getaddrinfo"),
             "Can watch the keyboard": (b"GetAsyncKeyState", b"SetWindowsHookEx", b"GetRawInputData"), "Can take screenshots": (b"BitBlt", b"PrintWindow"),
             "Uses the clipboard": (b"GetClipboardData", b"SetClipboardData"), "Changes the registry": (b"RegSetValue", b"RegCreateKey"), "Starts other programs": (b"CreateProcess", b"ShellExecute", b"WinExec"),
             "Encrypts or decrypts data": (b"CryptEncrypt", b"BCryptEncrypt", b"CryptUnprotectData"), "Checks whether it is being watched": (b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent")}


def addresses(text, limit=25):
    """[(host, remark or '')], most suspicious first."""
    found = {}
    for m in URL.finditer(text):
        host = m.group(2).lower().strip(".")
        name = host if host.startswith("[") else host.split(":")[0]
        remark = ""
        try:
            ip = ipaddress.ip_address(name.strip("[]"))
            remark = "" if ip.is_loopback or ip.is_private else "a bare number instead of a name"
        except ValueError:
            if name in SHORT:
                remark = "a short link that hides the real address"
            elif any(name == d or name.endswith("." + d) or (d == "ngrok" and "ngrok" in name) for d in DROPS):
                remark = "a file or text sharing site that anyone can use"
            elif "xn--" in name:
                remark = "special letters that can imitate a known name"
        if "." in name or ":" in name:
            found[host] = found.get(host) or remark
    return sorted(((h, r) for h, r in found.items() if r or not h.startswith(BORING)), key=lambda x: (not x[1], x[0]))[:limit]


def _address_lines(text):
    return [h + (f"  ({r})" if r else "") for h, r in addresses(text)] or ["None found"]


def look(path):
    """[(heading, [lines])]"""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(scanner.MAX_READ)
    ext = os.path.splitext(path)[1].lower()
    changed = datetime.datetime.fromtimestamp(os.path.getmtime(path)).strftime("%d %B %Y, %H:%M")
    out = [("File", [f"{size:,} bytes, last changed {changed}", f"Randomness {scanner.entropy(data[:4 << 20]):.1f} of 8 (above 7.2 usually means packed, compressed or encrypted)"])]
    if data[:2] == b"MZ":
        out += _program(data)
        text = data[:32 << 20].decode("latin-1") + "\n" + data[:32 << 20].decode("utf-16-le", "ignore")
        out.append(("Web addresses inside", _address_lines(text)))
    elif ext in scanner.SCRIPT_EXT:
        text = scanner.decode_text(data[:scanner.MAX_SCRIPT])
        hidden = scanner.expand(text)[1]
        out.append(("Script", [f"{text.count(chr(10)) + 1:,} lines, longest line {max(map(len, text.split(chr(10)))):,} characters"]))
        out.append(("Web addresses inside", _address_lines("\n".join([text, *hidden]))))
        if hidden:
            out.append(("Hidden text, decoded", [h.strip()[:600] for h in hidden[:4]]))
    elif data[:4] == b"PK\x03\x04":
        try:
            names = [i for i in zipfile.ZipFile(io.BytesIO(data)).infolist() if not i.is_dir()]
            run = [i for i in names if os.path.splitext(i.filename)[1].lower() in scanner.WATCH_EXT]
            out.append(("Zip", [f"{len(names):,} files, {sum(i.file_size for i in names):,} bytes unpacked"]))
            out.append(("Files that can run", [f"{i.filename}  ({i.file_size:,} bytes)" + ("  locked with a password" if i.flag_bits & 1 else "") for i in run[:25]] or ["None"]))
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            out.append(("Zip", ["Damaged, could not be opened"]))
    return out


def _program(data):
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError
        machine, count, stamp = struct.unpack_from("<HHI", data, pe + 4)
        opt = struct.unpack_from("<H", data, pe + 20)[0]
        admin = b"requireAdministrator" in data
        kind = {0x14C: "32-bit", 0x8664: "64-bit", 0xAA64: "ARM 64-bit"}.get(machine, "unknown type")
        year = 1970 + stamp / 31556952
        now = datetime.datetime.now().year + 1
        built = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%d %B %Y") if 1995 < year < now else "not recorded"
        parts = []
        for i in range(min(count, 24)):
            name, _, _, size, start = struct.unpack_from("<8sIIII", data, pe + 24 + opt + 40 * i)
            e = scanner.entropy(data[start:start + min(size, 4 << 20)])
            parts.append(f"{name.rstrip(bytes(1)).decode('latin-1')}: {size:,} bytes, randomness {e:.1f}" + ("  (packed or encrypted?)" if e > 7.2 and size > 4096 else ""))
        info = [f"{kind} program, build date {built} (can be faked)", "Asks for administrator rights" if admin else "Doesn't ask for administrator rights"]
    except (struct.error, ValueError):
        info, parts = ["Damaged or unusual program file"], []
    can = [name for name, calls in ABILITIES.items() if any(c in data for c in calls)]
    return [("Program", info), ("What it could do", can or ["Nothing notable found, or it hides its functions"])] + ([("Parts", parts)] if parts else [])
