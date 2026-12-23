"""Checks for file types other than programs, scripts and zips that attackers like to use. Only reads bytes."""
import io, re, zipfile

TEXT_EXT = {".reg", ".inf", ".url", ".scf", ".wsh"}
IMAGE_EXT = {".iso", ".img", ".vhd", ".vhdx"}
OFFICE_EXT = {".doc", ".docm", ".docx", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlsb", ".xlam", ".ppt", ".pptm", ".pptx", ".ppam", ".rtf"}
PAGE_EXT = {".html", ".htm", ".svg"}
EXTRA_EXT = TEXT_EXT | IMAGE_EXT | OFFICE_EXT | PAGE_EXT | {".lnk", ".jar", ".msi", ".chm", ".pdf", ".rar", ".7z", ".msix", ".appx"}
LAUNCH = re.compile(r"\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|forfiles|conhost|bitsadmin|certutil|curl)(\.exe)?\b[\s\S]{0,400}?(\s/c\b|\s/r\b|\s-(c|command|e|ec|enc\w*|w|win\w*|nop\w*|ep|ex\w*)\s|https?:|javascript:|\\\\[\w.-]+[\\@])", re.I)
# ordinary shortcuts also open cmd or PowerShell with a local script, so a second sign is needed
SNEAKY = re.compile(r"\b(mshta|wscript|cscript|regsvr32|bitsadmin|certutil|curl|forfiles)\b|https?:|\\\\[\w-]+(\.[\w-]+)+[\\@]|\s-w\w*\s+(h|1)|\s-e(nc\w*|c)?\s+[a-z0-9+/=]{16}|\b(iex|irm|iwr|invoke-)|/c\s[^\n]{0,80}\b(start|copy|xcopy|attrib)\b|/c\s[^\n]{0,120}&", re.I)
DESCRIPTIONS = ["Is a shortcut that secretly runs commands", "Is a link that opens a file on another computer", "Starts a program by itself when a drive is opened",
                "Is a Java mod that downloads code and runs it", "Is a Java mod that starts other programs and uses the internet", "Is a Java mod that reads saved logins or game accounts",
                "Is a Java mod that sends data to a Discord webhook", "Is a Java mod that makes itself start with Windows", "Contains macros, which are small programs inside a document",
                "Its macros start by themselves and run other programs", "Loads a hidden template from the internet", "Contains an embedded object that can start programs",
                "Is a PDF that tries to start a program", "Is a disk image with a program or shortcut inside", "Is a web page that builds a hidden download",
                "Is a help file format that can run code", "Is an archive type that can't be checked inside"]
D = DESCRIPTIONS


def strings(data):
    """Readable text in a binary file, both normal and wide characters."""
    data = data[:2 << 20]
    wide = [m.group().decode("utf-16-le", "ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\0){4,}", data)]
    return "\n".join([m.group().decode("latin-1") for m in re.finditer(rb"[\x20-\x7e]{5,}", data)] + wide)


def _rules(r, text):
    for rule, weight, desc, rx in scanner.SCRIPT_RULES:
        if rx.search(text):
            r.add(rule, weight, desc)
    from .paste import file_findings
    for finding in file_findings(text):
        r.add(*finding)


def look(r, ext, data):
    if ext == ".lnk" or data[:20] == b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F":
        r.kind, r.text = "script", strings(data)
        if LAUNCH.search(r.text) and SNEAKY.search(r.text):
            r.add("lnk-command", 40, D[0])
        _rules(r, r.text)
    elif ext in TEXT_EXT:
        r.kind, r.text = "script", scanner.decode_text(data[:scanner.MAX_SCRIPT])
        if ext in (".url", ".scf") and re.search(r"(url|iconfile|command)\s*=\s*(file:/{2,}(?![a-z]:|/)|\\\\)[\w.-]+", r.text, re.I):
            r.add("remote-link", 45, D[1])
        if ext == ".url" and re.search(r"url\s*=\s*\S+\.(exe|hta|js|vbs|bat|cmd|lnk|scr|msi|jar|ps1)\s*$", r.text, re.I | re.M):
            r.add("remote-link", 45, D[1])
        if r.name.lower().endswith("autorun.inf") and re.search(r"^\s*(open|shellexecute|shell\\[^=\n]*command)\s*=", r.text, re.I | re.M):
            r.add("autorun", 45, D[2])
        _rules(r, r.text)
    elif ext == ".jar":
        _jar(r, data)
    elif ext in OFFICE_EXT:
        _office(r, ext, data)
    elif ext == ".pdf" and re.search(rb"/S\s*/Launch\b|/Launch\s*<<", data):
        r.add("pdf-launch", 60, D[12])
    elif ext in IMAGE_EXT:
        r.kind = "disk image"
        names = re.findall(r"[\w \-().]{1,60}\.(lnk|exe|scr|js|jse|vbs|vbe|bat|cmd|hta|ps1|dll)\b", strings(data[:8 << 20]), re.I)
        if names:
            r.add("disk-image", 45 if {n.lower() for n in names} & {"lnk", "js", "jse", "vbs", "vbe", "hta", "ps1", "scr"} else 25, D[13])
    elif ext in PAGE_EXT:
        text = scanner.decode_text(data[:scanner.MAX_SCRIPT * 4])
        if re.search(r"\batob\s*\(|frombase64|uint8array", text, re.I) and re.search(r"new\s+blob|mssaveoropenblob", text, re.I) and re.search(r"\.download\s*=|\bdownload\s*=|mssave", text, re.I) and re.search(r"[A-Za-z0-9+/]{2000,}", text):
            r.add("html-drop", 45, D[14])
        clear = text[:200_000]
        if re.search(r"clipboard\.writetext|execcommand\(\s*['\"]copy", clear, re.I) and re.search(r"\b(powershell|mshta|cmd(\.exe)?\s*/c|win(dows)?\s*(key)?\s*\+\s*r)\b", clear, re.I):
            r.add("paste-trap", 60, "Is a web page that tries to make you paste a command into Windows")
    elif ext == ".chm":
        r.add("help-file", 25, D[15])
    elif ext in (".rar", ".7z"):
        r.kind = "archive"
        r.add("closed-archive", 10, D[16])
    elif ext == ".msi":
        r.kind, r.text = "program", ""      # signature is checked like any program
        _rules(r, strings(data))


def _members(data, want, limit=48 << 20):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        for i in z.infolist()[:20_000]:
            if want(i.filename.lower()) and limit > 0:
                with z.open(i) as f:
                    body = f.read(min(limit, 16 << 20))
                limit -= len(body)
                yield i.filename, body
    except Exception:      # damaged zips are reported by the zip check
        return


def _jar(r, data):
    blob = b"\0".join(b for _, b in _members(data, lambda n: n.endswith(".class")))
    r.kind = "mod"
    has = lambda *names: any(n in blob for n in names)
    net = has(b"java/net/URL", b"java/net/http/HttpClient", b"HttpURLConnection", b"java/net/Socket")
    runs = (has(b"java/lang/Runtime") and has(b"exec")) or has(b"java/lang/ProcessBuilder")
    if net and has(b"URLClassLoader", b"defineClass"):
        r.add("jar-loader", 10, D[3])
    if net and runs:
        r.add("jar-run", 10, D[4])
    if has(b"launcher_accounts", b"launcher_profiles", b"Login Data", b"cookies.sqlite", b"Local Storage/leveldb", b"Local Storage\\leveldb", b"accounts.json"):
        r.add("jar-steal", 45, D[5])
    if has(b"/api/webhooks/"):
        r.add("jar-webhook", 40, D[6])
    if has(b"CurrentVersion\\Run", b"Start Menu\\Programs\\Startup", b"schtasks"):
        r.add("jar-startup", 40, D[7])


def _office(r, ext, data):
    r.kind = "document"
    macros = b"\0".join(b for n, b in _members(data, lambda n: n.endswith("vbaproject.bin"))) if data[:2] == b"PK" else data if b"_\0V\0B\0A\0" in data else b""
    if macros:
        r.add("macros", 30, D[8])
        if re.search(rb"auto_?open|document_open|workbook_open|auto_?exec", macros, re.I) and re.search(rb"shell|createobject|urldownload|powershell|wscript", macros, re.I):
            r.add("macro-run", 40, D[9])
    if data[:2] == b"PK":
        rels = b"".join(b for _, b in _members(data, lambda n: n.endswith(".rels"), 4 << 20))
        if re.search(rb"(attachedTemplate|oleObject|frame)\"[^>]{0,400}TargetMode=\"External\"", rels) or re.search(rb"TargetMode=\"External\"[^>]{0,400}(attachedTemplate|oleObject)", rels):
            r.add("remote-template", 50, D[10])
    if ext == ".rtf" or data[:5] == b"{\\rtf":
        if re.search(rb"\\objdata|\\objupdate", data):
            r.add("embedded-object", 40, D[11])


from . import scanner      # last, because scanner also imports from this file
