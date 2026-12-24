"""Checks a command or script before it is pasted into Windows. The text is never run or saved."""
import re
from .unfold import full_addresses, plain, unfold
from .xray import URL, addresses
from .scanner import COMBO_RULES, SCRIPT_RULES, Report, analyze, new_lines, split_long_lines

MAX_TEXT = 50_000
FETCH = r"\b(irm|iwr|curl(\.exe)?|wget|invoke-restmethod|invoke-webrequest|certutil|bitsadmin|finger|downloadstring|downloadfile|start-bitstransfer)\b"
# signs that matter in a pasted one-liner but would be too noisy for ordinary files: (id, weight, description, pattern)
PASTE_RULES = [(i, w, d, re.compile(p, re.I)) for i, w, d, p in [
    ("fake-check", 60, "Pretends to be a robot check or verification. Real websites never ask you to paste a command",
     r"not a robot|captcha|verify (that )?you('| a)re human|human verification|verification (id|code|hash)|cloudflare (id|verif)"),
    ("remote-page", 60, "Opens a web page as a program", r"\bmshta(\.exe)?\b[^\n]{0,300}(https?:|\\\\|activexobject|getobject\s*\()|\|\s*mshta\b"),
    ("remote-install", 45, "Installs something straight from the internet", r"\bmsiexec(\.exe)?\b[^\n]{0,80}https?:"),
    ("remote-dll", 60, "Runs code from another computer", r"\b(rundll32|regsvr32)(\.exe)?\b[^\n]{0,80}(\\\\[\w.-]+[\\@]|https?:)"),
    ("fetch-run", 35, "Downloads something and runs it in one step",
     FETCH + r"[^\n]{0,300}?(\||&&?|;)\s*(iex\b|invoke-expression|(ba|z)?sh\b|python3?\b|node\b|cmd\b|powershell|pwsh|start\b|call\b|[\"']?(%temp%|%tmp%|\$env:temp|%appdata%))|\b(iex|invoke-expression)\b[^\n]{0,60}" + FETCH),
    ("fetch-loop", 45, "Runs whatever another website or computer answers", r"\bfor\s+/f\b[^\n]{0,120}" + FETCH),
    ("headless", 40, "Uses a trick to run without showing a window", r"conhost(\.exe)?\s+--headless"),
    ("wmic-run", 30, "Starts a program in a roundabout way", r"\bwmic\b[^\n]{0,60}process[^\n]{0,20}call[^\n]{0,10}create"),
    ("padding", 35, "Has a long gap that pushes part of the command out of view", r"\S[ \t\u00a0]{40,}\S"),
    ("hidden-short", 20, "Runs with a hidden window", r"\b(powershell|pwsh)[^\n]{0,80}\s[-/]w[a-z]{0,10}\s+[\"']?(h[a-z]{0,5}|1)\b"),
    ("net-code", 25, "Connects to the internet from inside code", r"net\.webclient|net\.(http)?webrequest|webrequest\]::create|http\.httpclient|winhttp\.winhttprequest|xmlhttp|sockets\.tcpclient"),
    ("indirect-run", 25, "Runs something whose name is kept hidden", r"(^|[\s;|({])[&.]\s*(\(\s*)?\$\w|(^|[\s;|({])[&.]\s*\(\s*['\"]|[&.(|]\s*\(\s*(gcm|get-command|get-alias|gal)\s+[^\s;|]{0,20}\*|scriptblock\]::create|invokescript|invokecommand\."),
    ("shell-address", 25, "Opens a command window that connects to an internet address", r"\b(powershell|pwsh|cmd|wscript|cscript)(\.exe)?\b[^\n]{0,400}(https?:|ftp:)//"),
    ("fetch-program", 15, "Downloads a program or script file", FETCH + r"[^\n]{0,300}?\.(exe|msi|bat|cmd|ps1|vbs|js|hta|scr|dll|cpl)\b"),
    ("fetch-then-open", 35, "Downloads a file and then opens it",
     r"(" + FETCH + r"|downloadfile|start-bitstransfer)[^\n]{0,300}?\b([\w-]{1,40}\.(exe|msi|bat|cmd|ps1|vbs|js|hta|scr|dll|cpl|txt|dat|tmp))\b[^\n]{0,200}?[&;|][^\n]{0,120}?\b\4\b"),
    ("remote-share", 45, "Runs a file straight from another computer", r"\\\\[\w.-]{2,80}(@ssl|@\d+)?\\[^\s\"'|&;]{0,120}\.(exe|bat|cmd|ps1|vbs|js|hta|scr|dll|cpl|lnk|msi)\b"),
    ("share-run", 30, "Connects to another computer and then runs something", r"\b(pushd|net\s+use)\b[^\n]{0,80}\\\\[^\n]{0,120}[&;|]"),
    ("odd-fetch", 40, "Uses an unusual Windows tool to bring something in", r"\bfinger(\.exe)?\s+\S*@|\bnslookup\b[^\n]{0,120}\|\s*(cmd|powershell|iex)|\btftp\b[^\n]{0,60}\bget\b|\bftp\s+[^\n]{0,20}-s:|\bssh\b[^\n]{0,120}\|\s*(cmd|powershell|iex)|\b(cmstp|installutil|msbuild|hh|desktopimgdownldr|esentutl|presentationhost|ieexec)(\.exe)?\b[^\n]{0,120}(https?:|\\\\)"),
    ("code-fetch", 60, "Downloads code and runs it inside another program",
     r"\b(exec|eval)\s*\([^\n]{0,200}(urlopen|requests\.get|urllib|\bfetch\(|https?\.get|https?://)|(urlopen|requests\.get|urllib|\bfetch\(|https?\.get)[^\n]{0,300}\b(exec|eval|execsync|spawn|os\.system|popen)\b"),
    ("dns-code", 45, "Hides commands inside internet name lookups", r"\b(resolve-dnsname|nslookup)\b[^\n]{0,120}\btxt\b[^\n]{0,160}(\||iex|invoke-expression|\bdo\b)|(iex|invoke-expression|\bfor\s+/f)\b[^\n]{0,120}\b(resolve-dnsname|nslookup)\b"),
    ("quiet-install", 60, "Silently installs a program from another computer", r"\bmsiexec\b(?=[^\n&|]{0,120}[/-]q)[^\n&|]{0,120}\\\\(?![\w.-]+\.(?:local|lan|corp|internal)\\)[\w-]+(?:\.[\w-]+)+\\"),
    ("swap-run", 60, "Swaps letters in a hidden text and runs it as code", r"\b(?:gc|get-content|cat|type)\b[^\n|]{0,120}\)?\s*(?:\.replace\(|-c?replace\b)[^\n|]{0,100}\|\s*(?:iex|invoke-expression)\b"),
    ("setup-tool-run", 45, "Uses a Windows setup tool to run a file from a temporary folder", r"\b(?:msbuild|cmstp|installutil|regasm|regsvcs)(?:\.exe)?\b[^\n&|]{0,100}(?:\\temp\\|%temp%|\$env:temp|\\users\\public\\|\\downloads\\|\\appdata\\local\\temp)"),
    ("remote-style", 60, "Runs code hidden in a web address given to a system tool", r"\bwmic\b[^\n]{0,120}/format:\s*[\"']?(https?:|\\\\)"),
    ("remote-load", 45, "Loads program code straight from the internet", r"\b(unsafeloadfrom|loadfrom|import-module|ipmo|add-type|add-appxpackage)\b[^\n]{0,80}(https?:|\\\\[\w-]+\.)"),
    ("proxy-run", 30, "Starts a program in a roundabout way", r"\bforfiles\b[^\n]{0,160}/c\b[^\n]{0,40}(cmd|powershell|mshta|curl)|\b(pcalua|scriptrunner|syncappvpublishingserver)(\.exe|\.vbs)?\s|\b(explorer|start)(\.exe)?\s[^\n]{0,40}https?://[^\s\"']{1,200}\.(hta|exe|js|vbs|msi|scr|bat|ps1|appinstaller)\b"),
    ("odd-link", 45, "Uses a special Windows link that can start programs", r"\b(search-ms|ms-appinstaller|ms-msdt|ms-officecmd|ms-word|ms-excel):"),
    ("clipboard-run", 60, "Runs whatever is in the clipboard", r"\b(iex|invoke-expression)\b[^\n]{0,40}\b(get-clipboard|gcb)\b|\b(get-clipboard|gcb)\b[^\n]{0,40}\|\s*(iex|invoke-expression|cmd|powershell)\b"),
    ("share-fetch", 30, "Copies a file from another computer on the internet", r"(" + FETCH + r"|\b(copy|xcopy|robocopy|copy-item|cp)\b)[^\n]{0,120}\\\\[\w-]+(\.[\w-]+)+(@\w+)?\\"),
    ("package-address", 35, "Installs software from an address that is not the official store",
     r"\b(pip3?|pipx|uv|npm|npx|yarn|pnpm|bun|nuget|winget|choco|scoop|conda|mamba|dotnet|gem|cargo|go|deno|vcpkg|code|helm)(\.exe|\.cmd)?\s[^\n&|;]{0,200}?\b(?:git\+)?(https?|ftp)://(?!localhost|127\.|(www\.)?(github\.com|gitlab\.com|bitbucket\.org|pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org|registry\.yarnpkg\.com|api\.nuget\.org|(community\.)?chocolatey\.org|download\.pytorch\.org|conda\.anaconda\.org|repo\.anaconda\.com|rubygems\.org|crates\.io|deno\.land|jsr\.io)[/\s'\"]|(www\.)?(github\.com|registry\.npmjs\.org)$)"),
    ("container-drive", 40, "Gives a downloaded container access to your whole drive", r"\b(docker|podman)(\.exe)?\s[^\n]{0,200}(-v|--volume|--mount)[ =][^\n]{0,40}(\b[a-z]:[\\/]{1,2}:|\s/:|source=[\"']?([a-z]:[\\/]{0,2}|/)[,\"'])|\bdocker\b[^\n]{0,200}--privileged"),
    ("clone-run", 30, "Downloads a project and runs a file from it right away", r"\bgit(\.exe)?\s[^\n]{0,40}clone\b[^\n]{0,300}?[&;|]\s*(start\s+|call\s+|cmd\s+/c\s+|&\s*)?[\"']?(\.[\\/])?[\w.-]{1,60}\\[\w.\\-]{1,80}|\bgit(\.exe)?\s[^\n]{0,40}clone\b[^\n]{0,300}?[&;|][^\n]{0,200}?(\.(bat|cmd|ps1|exe|vbs|js|hta|py|sh)\b|\b(msbuild|make)\b)"),
    ("remote-control", 60, "Hands control of this PC to another computer",
     r"\b(nc|ncat|netcat|nc64|socat)(\.exe)?\s[^\n]{0,120}(\s(-e|-c|--exec|--sh-exec)\b|exec:)|/dev/(tcp|udp)/[\w.-]+/\d|tcpclient[^\n]{0,600}(getstream)[^\n]{0,600}(iex|invoke-expression|cmd)|\bssh\b[^\n]{0,80}\s-[a-z]*R\s"),
    ("copy-run", 45, "Copies a file from another computer and then runs it", r"\b(scp|sftp|rsync|pscp|psftp|rclone|croc)(\.exe)?\s[^\n]{0,200}[&;|]\s*(start\s+|call\s+|cmd\s|powershell\s)?[\"']?[\w.%\\/:-]{1,80}\.(exe|bat|cmd|ps1|vbs|js|hta|scr|msi|jar|com)\b"),
    ("cut-words", 25, "Builds words from cut-up pieces to hide them", r"%\w{1,40}:~-?\d|\$(env|pshome|shellid|verbosepreference)[^\s\[]{0,20}\[-?\d"),
    ("fetch", 20, "Downloads something from the internet", r"\b(irm|invoke-restmethod)\b[^\n]{0,60}(https?:|\w\.\w)"),
]]
# exact official install scripts. They still get "be careful", but not the strongest warning.
OFFICIAL = {"get.scoop.sh", "community.chocolatey.org/install.ps1", "chocolatey.org/install.ps1", "astral.sh/uv/install.ps1", "ollama.com/install.ps1", "bun.sh/install.ps1", "get.pnpm.io/install.ps1"}


def official_only(text):
    found = [(m.group(2) + (m.group(3) or "")).lower().rstrip("/,.") for m in URL.finditer(text)]
    found += [x.lower() for x in re.findall(r"\b(?:irm|iwr)\s+(?:-\w+\s+)*([\w.-]+\.[a-z]{2,}(?:/[^\s|'\")]*)?)", text, re.I) if "://" not in x]
    return bool(found) and all(x in OFFICIAL for x in found)


# Everyday tools that are expected to contact an address. Anything else that does gets a warning, so unknown tricks don't slip by.
USUAL = re.compile(r"""^[\s('"@]*(sudo\s+|call\s+)?(\#|rem\b|::|https?://|\$[\w:]+\s*=\s*['"]|set\s|echo\b|write-(host|output)\b|start(-process)?\s+(""\s+)?((chrome|msedge|firefox|brave|opera)(\.exe)?\s+)?['"]?https?://|(git|gh|pip3?|pipx|uv|uvx|python3?|py|npm|npx|yarn|pnpm|bun|deno|node|docker|podman|kubectl|helm|ssh|scp|ping|tracert|
    nslookup|winget|choco|scoop|ffmpeg|ffplay|ffprobe|yt-dlp|youtube-dl|ollama|perl|ruby|php|java|irb|rscript|rake|lua|cargo|go|dotnet|nuget|mvn|gradle|gem|code|curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|explorer|chrome|msedge|firefox|
    test-netconnection|tnc|resolve-dnsname|setx|adb|vcpkg|conda|terraform|aws|az|gcloud|steamcmd|w32tm|netsh)(\.exe)?\s)""", re.I | re.X)
WEB = re.compile(r"\b(?:https?|ftp)://(?!localhost|127\.|10\.|192\.168\.)[\w\[]", re.I)
SHARE = re.compile(r"\\\\(?!10\.|127\.|192\.168\.)[\w-]+(\.[\w-]+)+(@\w+)*\\|\\\\[\w.-]+@(ssl|\d+)", re.I)


def unusual_address(text):
    for part in re.findall(r"(?:\"[^\"\n]*\"|'[^'\n]*'|[^&|;\n])+", text):      # splits commands, but not inside quotes
        if SHARE.search(part) and not re.match(r"\s*(explorer|dir|ls|cd|ping)\b", part, re.I):
            return True
        if WEB.search(part) and not USUAL.match(part):
            return True
    return False


# the checks that also make sense for whole script files
FILE_RULES = {"quiet-install", "swap-run", "setup-tool-run", "remote-page", "remote-dll", "fetch-run", "fetch-loop", "fetch-then-open", "headless", "code-fetch", "dns-code", "remote-style", "remote-load", "clipboard-run", "remote-share", "share-run", "share-fetch", "odd-fetch", "odd-link", "remote-install", "indirect-run", "proxy-run", "fetch", "clone-run", "package-address", "remote-control", "copy-run", "container-drive", "fetch-program"}


def file_findings(text):
    """Paste rules for a script file: [(rule, weight, description)]"""
    clear = full_addresses(unfold(text[:MAX_TEXT]))
    lines = split_long_lines(text[:MAX_TEXT] + "\n" + new_lines(clear, text[:MAX_TEXT]))
    # an install script may mention many addresses, so only the lines that fetch something must be official
    fetching = [x for x in clear.split("\n") if re.search(FETCH, x, re.I) and not re.match(r"\s*(echo|rem|#|::)", x, re.I)]
    official = bool(fetching) and all(official_only(x) for x in fetching)
    found = [(i, 25 if i == "fetch-run" else w, d) for i, w, d, rx in PASTE_RULES if i in FILE_RULES and not (official and i in ("fetch-run", "fetch-then-open")) and rx.search(lines)]
    if not re.search(FETCH, lines, re.I):      # normal launchers such as npm.ps1 also run a program held in a variable
        found = [f for f in found if f[0] != "indirect-run"]
    if not official and re.search(r"xmlhttp|webclient|webrequest", lines, re.I) and re.search(r"\beval\s*\(|\bexecute\b|\biex\b|\bmshta\b", lines, re.I) and not any(f[1] >= 25 for f in found):
        found.append(("net-code", 25, "Connects to the internet from inside code"))
    if len(text) < 50_000 and hits(clear) - hits(full_addresses(plain(text))):
        found.append(("disguise", 40, "Disguises its words so you and scanners can't see what it does"))
    return found


def hits(text):
    text = split_long_lines(text)
    return {r[0] for r in SCRIPT_RULES + PASTE_RULES if r[0] not in ("padding", "obfuscated") and r[3].search(text)}


def check(text, limits=(25, 60)):
    """Returns (report, highlights). A highlight is (start, end, reason) in the pasted text."""
    long, text = len(text) > MAX_TEXT, text[:MAX_TEXT]
    r = Report("Pasted command", "", "script", limits=limits)
    if long:
        r.add("too-long", 40, "Is far too long to check completely, which can hide the dangerous part")
    part = analyze("pasted.ps1", text.encode("utf-8", "replace"))
    for f in part.findings:
        r.add(f.rule, f.weight, f.text)
    r.text = part.text
    clear = full_addresses(unfold(r.text))
    seen = r.text + "\n" + re.sub(r"[\^`]", "", r.text) + "\n" + clear
    official = official_only(clear) and not hits(clear) & {"fake-check", "indirect-run", "remote-page"}
    lines = split_long_lines(seen)
    for rule, weight, desc, rx in PASTE_RULES:
        if official and rule in ("fetch-run", "shell-address", "fetch-program", "net-code"):
            continue
        if rule == "hidden-short" and any(f.rule == "hidden-window" for f in r.findings):
            continue
        if rx.search(lines if rule != "padding" else seen) and not (rule == "fetch" and any(f.rule in ("download", "fetch-run") for f in r.findings)):
            r.add(rule, weight, desc)
    # honest commands have no reason to disguise words, so a disguise that hid a warning sign counts by itself
    usual = full_addresses(plain(r.text))
    if hits(clear) - hits(usual) or {h for h, _ in addresses(clear)} - {h for h, _ in addresses(usual)}:
        r.add("disguise", 40, "Disguises its words so you and scanners can't see what it does")
    if not official and r.score < limits[0] and unusual_address(clear):
        r.add("unusual-address", 30, "Contacts another computer in an unusual way")
    # where it connects, including inside decoded text
    r.addresses = addresses(r.text + "\n" + clear)
    for rule, weight, remark in (("bare-ip", 20, "bare number"), ("short-link", 20, "short link"), ("drop-site", 15, "sharing site"), ("lookalike", 25, "imitate")):
        if any(remark in x for _, x in r.addresses):
            r.add(rule, weight, "Connects to " + next(x for _, x in r.addresses if remark in x))
    fired = {f.rule: f.text for f in r.findings}
    marks = []
    for rule, _, desc, rx in SCRIPT_RULES + PASTE_RULES:
        if rule in fired and (m := rx.search(text)):
            marks.append((m.start(), m.end(), desc))
    for rule, _, desc, patterns in COMBO_RULES:
        if rule in fired:
            marks += [(m.start(), m.end(), desc) for rx in patterns if (m := rx.search(text))]
    if "encoded" in fired:
        marks += [(m.start(), m.end(), fired["encoded"]) for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", text)]
    return r, sorted(marks)


VERDICT = {
    "high": ("Don't paste this", "It shows strong signs of an attack. Close the page or chat that gave it to you.", "bad"),
    "medium": ("Be careful with this command", "Only use it if it comes from the official website of something you meant to install.", "warn"),
    "low": ("No warning signs found", "That doesn't prove it is safe. If a stranger or a pop-up told you to paste it, don't.", "good"),
}


def summary(r):
    """Short text to share in a chat."""
    head, advice, _ = VERDICT[r.level]
    reasons = [f"- {f.text}" for f in sorted(r.findings, key=lambda f: -f.weight)[:6]]
    return "\n".join([f"Second Opinion: {head}", *reasons, advice, "(Automatic check. It can be wrong.)"])
