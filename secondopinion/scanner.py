"""Static evidence collection. Files are only ever read, never executed."""
import base64, hashlib, io, math, os, re, struct, subprocess, zipfile
from collections import Counter
from dataclasses import dataclass, field
from . import archives
from .unfold import unfold

SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"}
PE_EXT = {".exe", ".dll", ".scr", ".com", ".sys", ".cpl", ".pif", ".xll", ".ocx"}
from .filetypes import EXTRA_EXT, look
WATCH_EXT = SCRIPT_EXT | PE_EXT | EXTRA_EXT | {".zip"}
MAX_READ = 64 * 1024 * 1024
MAX_SCRIPT = 1024 * 1024
MAX_ZIP_TOTAL = 128 * 1024 * 1024
MAX_ZIP_FILES = 200
LEVELS = ["low", "medium", "high"]


@dataclass
class Finding:
    rule: str
    weight: int
    text: str


@dataclass
class Report:
    name: str
    sha256: str
    kind: str
    findings: list = field(default_factory=list)
    text: str = ""          # script text handed to the AI as untrusted data
    path: str = ""
    ai: dict = None
    trusted: bool = False
    limits: tuple = (25, 60)   # medium from, high from
    note: str = ""
    publisher: str = ""        # full certificate subject, only when the signature is valid
    trusted_by: str = ""       # "file" or "publisher"
    first: str = ""            # what the main antivirus says: "warned", "quiet" or "" when it was not asked

    stranger: str = ""         # castle mode: why this is not a citizen

    def add(self, rule, weight, text):
        if all(f.rule != rule for f in self.findings):
            self.findings.append(Finding(rule, weight, text))

    @property
    def score(self):
        return max(0, min(100, sum(f.weight for f in self.findings)))

    @property
    def local_level(self):
        return "high" if self.score >= self.limits[1] else "medium" if self.score >= self.limits[0] else "low"

    @property
    def level(self):
        return self.ai["level"] if self.ai and self.ai.get("level") else self.local_level


# (id, weight, description, regex)
AV_NAMES = r"(?:second\s?opinion|msmpeng|windefend|securityhealth\w*|wscsvc|mpssvc|wdnissvc|webthreatdef\w*|mssense|\bsense\b|smartscreen|avgui|avgnt|avgsvc|\bavg\b|avast\w*|\bavp\b|avpui|kavfs|kaspersky|ekrn|egui|nod32|\beset\b|mcshield|mcafee|masvc|mfemms|mbam\w*|malwarebytes|bdagent|bdservicehost|bitdefender|vsserv|savservice|sophos\w*|norton|ccsvchst|symantec|webroot|\bwrsa\b|f-secure|drweb|comodo|cmdagent|cylance|sentinelone|sentinelagent|carbonblack|trendmicro|ntrtscan)"
KILL_SECURITY = (r"(?:taskkill|tskill|stop-process|\bspps\b|pskill|pssuspend|ntsd\s+-c|wmic[^\n]{0,80}process)[^\n]{0,160}@AV@|@AV@[^\n]{0,160}(?:stop-process|\bspps\b|taskkill|\.kill\(\)|\.terminate\(\)|invoke-cimmethod[^\n]{0,60}terminate)").replace("@AV@", AV_NAMES)
DISABLE_SECURITY = (r"(?:\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:stop|delete|pause)|\bnet1?(?:\.exe)?\s+stop|stop-service|remove-service|suspend-service)[^\n]{0,80}@AV@|(?:\bsc(?:\.exe)?\s+config|set-service)[^\n]{0,80}@AV@[^\n]{0,80}disabled|set-service[^\n]{0,80}disabled[^\n]{0,80}@AV@|"
                    r"@AV@[^\n]{0,80}\|\s*(?:stop-service|set-service|remove-service)|services\\+@AV@[^\n]{0,120}\bstart\b[^\n]{0,40}\b(?:0x)?0*4\b|(?:reg\s+delete|remove-item)[^\n]{0,120}services\\+@AV@|"
                    r"(?:set|add)-mppreference[^\n]{0,200}-(?:disable\w+(?!\w*[\s:]+(?:\$?false|0)\b)|exclusion|mapsreporting\s+(?:0|disabled)|submitsamplesconsent\s+(?:2|neversend))|windows defender\\+exclusions|"
                    r"(?:disableantispyware|disableantivirus|disablerealtimemonitoring|disablebehaviormonitoring|disableioavprotection|tamperprotection)\b[^\n]{0,60}(?:/d|-value|dword:)[^\n]{0,20}\d|mpcmdrun[^\n]{0,60}-removedefinitions|\bdisable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|antispyware)\s*[=(]\s*(?:\$?true|1)|disable-windowsoptionalfeature[^\n]{0,80}defender|smartscreen\w*\b[^\n]{0,60}(?:/d|-value)\s+[\"']?(?:0|off)\b|"
                    r"wmic[^\n]{0,40}service[^\n]{0,200}(?:@AV@|defend)[^\n]{0,200}(?:stopservice|changestartmode|pauseservice|\bdelete\b)|wmic[^\n]{0,60}product[^\n]{0,80}(?:@AV@|defender)[^\n]{0,80}uninstall|uninstall-(?:package|windowsfeature)[^\n]{0,60}(?:@AV@|defender)|"
                    r"firewall\s+set[^\n]{0,60}\b(?:off|disable)\b|set-netfirewallprofile[^\n]{0,80}-enabled\s+(?:\$?false|0)|bcdedit[^\n]{0,80}safeboot\s+(?:minimal|network)").replace("@AV@", AV_NAMES)
SECURITY_RULES = {"kill-security", "disable-security", "block-security"}
# every word one of those three slow rules needs. A quick look for these saves most of the time.
SECURITY_WORDS = ("second", "mpeng", "defend", "security", "wscsvc", "mpssvc", "wdnissvc", "webthreat", "sense", "smartscreen", "avg", "avast", "avp", "kav", "kasper", "ekrn", "egui", "nod32", "eset", "mcs", "mcafee", "masvc", "mfemms",
                  "mbam", "malwareb", "bdagent", "bdservice", "vsserv", "savserv", "sophos", "norton", "ccsvc", "symantec", "webroot", "wrsa", "secure", "drweb", "comodo", "cmdagent", "cylance", "sentinel", "carbon", "trend", "ntrt",
                  "mppref", "mpcmdrun", "firewall", "safeboot", "disable", "hosts", "tamper", "uninstall", "route")
UPDATES = r"(?:" + AV_NAMES + r"|windowsupdate|[\w.-]+\.microsoft\.com|virustotal|clamav)"
BLOCK_SECURITY = (r"(?:0\.0\.0\.0|127\.0\.0\.1)[^\n]{0,80}@UP@[^\n]{0,160}etc\\+hosts|etc\\+hosts[^\n]{0,200}(?:0\.0\.0\.0|127\.0\.0\.1)[^\n]{0,80}@UP@|"
                  r"advfirewall[^\n]{0,200}\bblock\b[^\n]{0,200}@UP@|advfirewall[^\n]{0,200}@UP@[^\n]{0,200}\bblock\b|new-netfirewallrule[^\n]{0,200}(?:@UP@[^\n]{0,200}\bblock\b|\bblock\b[^\n]{0,200}@UP@)|route\s+add[^\n]{0,60}@UP@").replace("@UP@", UPDATES)

SCRIPT_RULES = [(i, w, d, re.compile(p, re.I | re.S)) for i, w, d, p in [
    ("download", 20, "Downloads something from the internet",
     r"invoke-webrequest|\biwr\b|\bcurl(\.exe)?\s|\bwget\s|downloadfile|downloadstring|downloaddata|start-bitstransfer|bitsadmin|msxml2\.(server)?xmlhttp|urldownloadtofile|certutil[^\n]*-urlcache"),
    ("run-text", 20, "Runs text as code, which can hide what it does",
     r"invoke-expression|\biex\b|\beval\s*\(|\bexecute(global)?\b\s*\(?\s*\w"),
    ("hidden-window", 20, "Runs with a hidden window",
     r"-w(in(dowstyle)?)?\s+hidden|windowstyle\s*=\s*['\"]?hidden|\.run\s*\(?[^\n]{0,200},\s*0\s*(,|\)|\n|$)"),
    ("startup", 25, "Makes something run automatically at startup or on a schedule",
     r"currentversion\\run|schtasks[^\n]*/create|register-scheduledtask|start menu\\programs\\startup|shell:startup|new-service|\bsc(\.exe)?\s+create"),
    ("hide-file", 15, "Hides a file", r"attrib\s+[^\n]*\+[hs]\b"),
    ("kill-security", 60, "Tries to shut down your antivirus or security software",
     KILL_SECURITY),
    ("disable-security", 60, "Tries to turn off antivirus or Windows security",
     DISABLE_SECURITY),
    ("block-security", 45, "Blocks your antivirus from getting updates",
     BLOCK_SECURITY),
    ("backup-delete", 70, "Deletes backups or recovery options, as ransomware does",
     r"vssadmin[^\n]*delete|shadowcopy[^\n]*delete|wbadmin\s+delete|recoveryenabled\s+no"),
    ("amsi", 60, "Tries to bypass Windows script scanning", r"amsiutils|amsiinitfailed|amsiscanbuffer"),
    ("mass-delete", 45, "Deletes or formats whole folders or drives",
     r"\bformat\s+[a-z]:|\b(del|rd|rmdir)\s(?=[^\n]{0,200}/s)[^\n]{0,200}(%userprofile%|%systemroot%|c:\\(\s|\"|\*|windows|users|$))|remove-item(?=[^\n]{0,200}-recurse)[^\n]{0,200}(\$home|\$env:userprofile|c:\\(\s|\"|'|windows|users|$))"),
    ("credentials", 40, "Touches saved passwords or browser login data",
     r"login data|logins\.json|\blsass\b|mimikatz|sekurlsa|vaultcmd|discord[^\n]*leveldb"),
    ("lolbin", 25, "Uses a built-in Windows tool in a way malware often does",
     r"mshta(\.exe)?\s+[\"']?(http|javascript|vbscript)|regsvr32[^\n]*/i:http|rundll32[^\n]*javascript|certutil[^\n]*-decode"),
    ("exec-bypass", 5, "Skips the PowerShell script safety policy", r"-e(xecutionpolicy|p)\s+bypass"),
    ("remote-code", 45, "Downloads code from the internet and runs it",
     r"\bjava\b[^\n]{0,40}-jar\s+[\"']?(?:https?|ftp)://|(?:include|require|require_once)\s*\(?\s*[\"']?(?:https?|ftp)://|(?:include|require|require_once)[^\n]{0,30}(?:file_get_contents|fopen|curl_exec)[^\n]{0,80}https?://|"
     r"\bopen\s*\([^\n]{0,30}[\"'](?:https?|ftp)://[^\n]{0,200}(?:system|exec|eval|`)|(?:net::http|open-uri|lwp::simple|uri\.open|urllib|requests\.get|httparty|file_get_contents)[^\n]{0,200}\b(?:system|exec|eval|instance_eval|popen|iex)\b|"
     r"\b(?:system|exec|eval|popen|instance_eval)\b[^\n]{0,120}(?:net::http|open-uri|uri\.open|file_get_contents|urllib|requests\.get)"),
    ("talks-to-ai", 35, "Contains text that tries to influence an AI scanner",
     r"ignore (all |any )?(previous|prior|above) instructions|\b(ai|llm|assistant|scanner|antivirus)\b[^\n]{0,60}\b(this|file|script)\b[^\n]{0,30}\b(is )?(safe|benign|harmless|clean)\b"),
]]

# behaviours that only mean something when several signs appear together: (id, weight, description, all of these patterns)
COMBO_RULES = [(i, w, d, [re.compile(p, re.I) for p in ps]) for i, w, d, ps in [
    ("registry-code", 40, "Runs code that was hidden in the Windows registry",
     [r"get-itemproperty(value)?|\bgp\b|regread|getvalue\(", r"\bhk(cu|lm):|hkey_|registry::", r"invoke-expression|\biex\b|\bexecute(global)?\b|scriptblock\]::create"]),
    ("wmi-persist", 60, "Installs a hidden Windows event trigger that keeps running it",
     [r"commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding"]),
    ("memory-load", 40, "Loads a program straight into memory, without saving a file", [r"assembly\]?::load\s*\("]),
    ("com-task", 30, "Creates a scheduled task", [r"schedule\.service", r"registertaskdefinition|registertask\b"]),
    ("bulk-encrypt", 60, "Scrambles many files at once, as ransomware does",
     [r"(get-childitem|\bgci\b|\bdir\b|\bls\b)[^\n]{0,200}-r(ec(urse)?)?\b|getfiles\(|enumeratefiles\(|subfolders",
      r"-bxor|createencryptor|rijndael|cryptostream|gpg[^\n]{0,80}(-c|--symmetric)", r"writeallbytes|set-content|openwrite|io\.filestream|cryptostream"]),
    ("clipboard-swap", 60, "Watches the clipboard and swaps crypto wallet addresses",
     [r"get-clipboard|clipboard\]::gettext", r"set-clipboard|clipboard\]::settext", r"\bbc1|\(bc1|0x\)?\[|\[13\]\["]),
    ("steals-files", 50, "Collects files and sends them to a chat service",
     [r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot", r"-infile|-form\b|uploadfile|multipart/form-data|curl[^\n]{0,200}\s-F\s",
      r"appdata|%temp%|env:temp|cookies|login data|wallet|userprofile|\$home|\\documents|\\desktop"]),
    ("uac-bypass", 60, "Tries to get administrator rights without asking you", [r"ms-settings\\+shell\\+open|mscfile\\+shell\\+open"]),
    ("keylogger", 45, "Can record what you type", [r"getasynckeystate|setwindowshookex|getkeyboardstate"]),
]]


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def decode_text(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:200].count(0) > len(data[:200]) // 4:
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8-sig", "replace")


def expand(text, depth=2):
    """Original text, plus versions with the disguises undone, plus decoded base64."""
    parts = [text, re.sub(r"[\^`]|(['\"])\s*\+\s*\1", "", text)]
    if (clear := unfold(text)) not in parts:
        parts.append(clear)
    decoded = []
    if depth:
        for blob in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text)[:20]:
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
            except ValueError:
                continue
            inner = decode_text(raw)
            if inner and sum(c.isprintable() or c.isspace() for c in inner) / len(inner) > 0.95 and inner.isascii():
                decoded += [inner] + expand(inner, depth - 1)[1]
    return "\n".join([text] + [new_lines(p, text) for p in parts[1:]] + decoded), decoded


def new_lines(text, original):
    """Only the lines of text that are not in the original, with the lines around them, because some signs span lines."""
    old, lines = set(original.split("\n")), text.split("\n")
    keep = {j for i, line in enumerate(lines) if line not in old for j in (i - 1, i, i + 1)}
    return "\n".join(lines[i] for i in sorted(keep) if 0 <= i < len(lines))


def split_long_lines(text, size=2000, overlap=300):
    """Very long lines make the patterns extremely slow, which malware could abuse to stall a scan."""
    return "\n".join(line if len(line) <= size else "\n".join(line[i:i + size] for i in range(0, len(line), size - overlap))
                     for line in text.split("\n"))


def scan_script(r, data):
    if len(data) > MAX_SCRIPT:
        r.add("partial", 10, "Is unusually large for a script, so only the first 1 MB was checked")
    text = decode_text(data[:MAX_SCRIPT])
    full, decoded = expand(text)
    full = split_long_lines(re.sub(r"[ \t]{2,}", " ", full))
    low = full.lower()
    r.text = text + ("\n[decoded hidden text]\n" + "\n".join(decoded) if decoded else "")
    for rule, weight, desc, rx in SCRIPT_RULES:
        if rule in SECURITY_RULES and not any(w in low for w in SECURITY_WORDS):
            continue
        if rx.search(full):
            r.add(rule, weight, desc)
    # a web page script can only touch the PC through these, so words alone (as in help files) prove nothing
    web_only = r.name.lower().endswith((".js", ".jse")) and not re.search(r"activexobject|wscript|getobject\s*\(|child_process", full, re.I)
    for rule, weight, desc, patterns in COMBO_RULES:
        if not web_only and all(rx.search(full) for rx in patterns):
            r.add(rule, weight, desc)
    if not web_only and not r.name.startswith("pasted."):
        from .paste import file_findings
        for finding in file_findings(text + "\n" + "\n".join(decoded)):
            if finding[0] == "fetch" and any(f.rule == "download" for f in r.findings):
                continue
            if finding[0] not in ("fetch-run", "fetch-program") or not {"download", "run-text"} <= {f.rule for f in r.findings}:
                r.add(*finding)
    if decoded or re.search(r"powershell[^\n]*\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", text, re.I):
        r.add("encoded", 25, "Contains encoded, hidden commands")
    escapes = r.name.lower().endswith((".bat", ".cmd", ".ps1", ".psm1")) and len(re.findall(r"\w[\^`]\w", text)) > 8
    if escapes or len(re.findall(r"\bchrw?\s*\(|\[char\]", text, re.I)) > 8:
        r.add("obfuscated", 25, "Is written in a deliberately scrambled way")
    ids = {f.rule for f in r.findings}
    if "download" in ids and ids & {"hidden-window", "startup", "encoded", "obfuscated", "memory-load", "com-task"}:
        r.add("dropper-combo", 20, "Combines downloading with hiding or auto-starting")
    elif {"download", "run-text"} <= ids:      # real installers do this too, so medium on its own
        r.add("download-run", 10, "Downloads code and runs it")


PE_COMBOS = [
    ("injection", 40, "Can insert code into other running programs", (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread")),
    ("hollowing", 40, "Can replace the contents of another program in memory", (b"NtUnmapViewOfSection", b"WriteProcessMemory")),
    ("keylogger", 25, "Can record keystrokes and send data out", (b"GetAsyncKeyState", b"SetWindowsHookEx", b"Internet")),
    ("downloader", 20, "Can download a file and launch it", (b"URLDownloadToFile", b"ShellExecute")),
]


def scan_pe(r, data):
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError
        count, optional = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
        for i in range(min(count, 96)):
            name, _, _, size, start = struct.unpack_from("<8sIIII", data, pe + 24 + optional + 40 * i)
            flags = struct.unpack_from("<I", data, pe + 24 + optional + 40 * i + 36)[0]
            if name.startswith(b"UPX"):
                r.add("packed", 15, "Is compressed with a packer (UPX)")
            if flags & 0x20000000 and size > 4096 and entropy(data[start:start + min(size, 4 << 20)]) > 7.2:
                r.add("packed", 25, "Its code is encrypted or packed, hiding what it does")
    except (struct.error, ValueError):
        r.add("broken-pe", 15, "Is damaged or not a normal Windows program")
    for rule, weight, desc, names in PE_COMBOS:
        # injection and hollowing share the same functions, so count only one of them
        if all(n in data for n in names) and not (rule == "hollowing" and any(f.rule == "injection" for f in r.findings)):
            r.add(rule, weight, desc)
    low = data.lower() + data.replace(b"\0", b"").lower()
    if b"vssadmin" in low and b"delete shadows" in low:
        r.add("backup-delete", 60, "Contains commands that delete backups, as ransomware does")
    if b"login data" in low and b"cryptunprotectdata" in low:
        r.add("credentials", 40, "Can read saved browser passwords")


def scan_zip(r, data, depth, budget):
    """budget is shared by all nested zips, so a zip bomb runs out of it quickly."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in z.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        r.add("bad-zip", 10, "Is a damaged zip that could not be checked")
        return
    if len(infos) > MAX_ZIP_FILES or sum(i.file_size for i in infos) > MAX_ZIP_TOTAL:
        r.add("zip-limit", 10, "Zip is too large to check completely")
    worst = None
    # look at runnable files first so padding cannot push them past the limit
    infos.sort(key=lambda i: os.path.splitext(i.filename)[1].lower() not in WATCH_EXT)
    for i in infos[:MAX_ZIP_FILES]:
        if budget[0] <= 0 or budget[1] <= 0:
            r.add("zip-limit", 10, "Zip is too large to check completely")
            break
        budget[1] -= 1
        if i.flag_bits & 1:
            r.add("zip-password", 25, "Has password-protected contents that cannot be checked")
            continue
        try:
            with z.open(i) as f:
                body = f.read(min(budget[0], MAX_READ))
        except Exception:
            r.add("bad-zip", 10, "Has contents that could not be read")
            continue
        budget[0] -= len(body)
        child = analyze(i.filename, body, depth + 1, budget)
        if worst is None or child.score > worst.score:
            worst = child
    if worst and worst.findings:
        for f in worst.findings:
            r.add(f.rule, f.weight, f"{f.text} (inside: {worst.name})")
        r.text = worst.text


def analyze(name, data, depth=0, budget=None, source=None):
    """Analyze bytes. source is the file they came from, if there is one."""
    base = re.split(r"[\\/]", name)[-1]
    ext = os.path.splitext(base)[1].lower()
    r = Report(name, hashlib.sha256(data).hexdigest(), "other")
    if data.startswith(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR"):
        r.add("eicar", 100, "Is the standard harmless antivirus test file")
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp[34])\s*\.\w+$", base, re.I) and ext in SCRIPT_EXT | PE_EXT | {".lnk", ".url", ".jar", ".msi", ".iso"}:
        r.add("double-extension", 45, "Pretends to be a document or picture but is a program")
    if "\u202e" in base:
        r.add("reversed-name", 60, "Uses a hidden character to disguise its real file type")
    if data[:2] == b"MZ":
        r.kind = "program"
        if ext and ext not in PE_EXT and data[:4096].find(b"PE\0\0") > 0:
            r.add("disguised", 30, f"Is a Windows program using the unusual file type {ext}")
        scan_pe(r, data)
    elif ext in SCRIPT_EXT:
        r.kind = "script"
        scan_script(r, data)
    elif data[:4] == b"PK\x03\x04" or ext == ".zip":
        r.kind = "zip"
        if depth < 3:
            scan_zip(r, data, depth, budget or [MAX_ZIP_TOTAL, 1000])
        else:
            r.add("deep-zip", 20, "Has zips nested too deeply to check")
    elif data[:2] != b"MZ" and archives.is_archive(base, data):
        archives.look(r, data, source, depth, budget or [MAX_ZIP_TOTAL, 1000])
    if data[:2] != b"MZ" and ext not in SCRIPT_EXT:
        look(r, ext, data)
    return r


def publisher_name(subject):
    m = re.search(r'CN=(?:"([^"]+)"|([^,]+))', subject)
    return (m.group(1) or m.group(2)).strip() if m else subject


_known = {}


def signature(path, sha256=""):
    """(status, signer) from Windows. The same file content is only looked up once."""
    if sha256 and sha256 in _known:
        return _known[sha256]
    from . import signer
    found = signer.ask(str(path)) or _signature_once(path)
    if sha256 and found[0] in ("Valid", "NotSigned", "HashMismatch"):
        if len(_known) > 5000:
            _known.clear()
        _known[sha256] = found
    return found


def _signature_once(path):
    """Slower way with a new PowerShell. The path goes in by env var, so it cannot inject code."""
    cmd = "$s=Get-AuthenticodeSignature -LiteralPath $env:SO_PATH; $s.Status; $s.SignerCertificate.Subject"
    env = {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                             env={**env, "SO_PATH": str(path)}, capture_output=True, text=True, timeout=20,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.strip().splitlines()
        return (out[0] if out else "Unknown"), (out[1] if len(out) > 1 else "")
    except (OSError, subprocess.TimeoutExpired):
        return "Unknown", ""


def scan_file(path, quick=False):
    """quick skips the slow signature lookup when it could not change the result."""
    path = os.path.abspath(path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        data = f.read(MAX_READ)
        h.update(data)
        while chunk := f.read(1 << 20):
            h.update(chunk)
        size = f.tell()
    r = analyze(os.path.basename(path), data, source=path)
    r.path, r.sha256 = path, h.hexdigest()
    if size > MAX_READ:
        r.add("partial", 10, "Is very large, so only the first 64 MB was checked")
    try:
        with open(path + ":Zone.Identifier", errors="replace") as f:
            if re.search(r"ZoneId=[34]", f.read(4096)):
                r.add("from-internet", 5, "Was downloaded from the internet")
    except OSError:
        pass
    if r.kind == "program" and not (quick and r.score < 15):
        status, who = signature(path, r.sha256)
        if status == "Valid":
            r.publisher = who
            # browsers and other known apps use these functions too, so they mean little in a properly signed program
            for f in r.findings:
                if f.rule in {c[0] for c in PE_COMBOS} | {"packed"}:
                    f.weight = 5
            r.add("signed", -20, "Has a valid signature: " + publisher_name(who))
        elif status == "HashMismatch":
            r.add("tampered", 60, "Was changed after its publisher signed it")
        elif status == "NotSigned":
            r.add("unsigned", 10, "Has no publisher signature")
    return r
