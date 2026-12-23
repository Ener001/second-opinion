"""Undoes common ways of disguising a command, by rewriting text only. Nothing is ever run."""
import re
from functools import lru_cache
MAX = 200_000
LIT = r"'([^'\n]{0,400})'|\"([^\"\n$]{0,400})\""


def _text(m, i=1):
    return m.group(i) if m.group(i) is not None else m.group(i + 1) or ""


def _q(s):
    return "'" + s.replace("'", "").replace("\n", " ") + "'"


def _char(m):
    n = int(m.group(1), 0)
    return _q(chr(n)) if 32 <= n < 127 else m.group(0)


def _numbers(m):
    try:
        n = [int(x, 0) for x in re.findall(r"0x[0-9a-f]+|\d+", m.group(0), re.I)]
    except ValueError:
        return m.group(0)
    return _q("".join(map(chr, n))) if all(9 <= x < 127 for x in n) and sum(x > 31 for x in n) > 4 else m.group(0)


def _format(m):
    parts = [a or b for a, b in re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"", m.group(3))]
    return _q(re.sub(r"\{(\d{1,2})\}", lambda x: parts[int(x.group(1))] if int(x.group(1)) < len(parts) else "", _text(m)))


def _join(m):
    parts = [a or b for a, b in re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"", m.group(1))]
    return _q(m.group(2).join(parts))


def _join_front(m):
    parts = [a or b for a, b in re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"", m.group(1))]
    return _q("".join(parts))


def _replace(m):
    old, new = m.group(3), m.group(4)
    return _q(_text(m).replace(old, new)) if old else m.group(0)


STEPS = [(re.compile(p, re.I), f) for p, f in [
    (r"[\^`](?=\S)", ""),
    (r"(?<=\w)(''|\"\")(?=\w)", ""),                                                                     # ms""hta
    (r"\[char\]\s*\(?\s*(0x[0-9a-f]{1,4}|\d{1,5})\b\)?", _char),                                          # [char]105
    (r"(?:(?:0x[0-9a-f]{1,2}|\d{1,3})\s*,\s*){4,2000}(?:0x[0-9a-f]{1,2}|\d{1,3})\b", _numbers),           # 105,101,120,...
    (r"(['\"])[ \t]*\+[ \t]*(['\"])", ""),                                                                # 'a'+'b'
    (rf"(?:{LIT})\s*-f\s*((?:'[^'\n]{{0,200}}'|\"[^\"\n]{{0,200}}\")(?:\s*,\s*(?:'[^'\n]{{0,200}}'|\"[^\"\n]{{0,200}}\")){{0,30}})", _format),
    (r"\(?((?:'[^'\n]{0,200}'\s*,\s*){1,60}'[^'\n]{0,200}')\s*\)?\s*-join\s*['\"]([^'\"\n]{0,5})['\"]", _join),
    (r"-join\s*\(?\s*((?:'[^'\n]{0,200}'\s*,\s*){1,400}'[^'\n]{0,200}')\s*\)?", _join_front),
    (rf"(?:{LIT})\)?\s*(?:\.replace\s*\(\s*|-c?replace\s*)['\"]([^'\"\n]{{0,40}})['\"]\s*,\s*['\"]([^'\"\n]{{0,40}})['\"]\)?", _replace),
    (r"'([^'\n]{2,400})'\)?\[-1\.\.-?\d+\](?:\s*-join\s*(?:''|\"\"))?", lambda m: _q(m.group(1)[::-1])),  # 'xei'[-1..-3]
    (r"\(\s*('[^'\n]{0,400}')\s*\)", r"\1"),
]]
PS_VAR = re.compile(r"\$(?:env:)?(\w{1,40})\s*=\s*(?:'([^'\n]{1,400})'|\"([^\"\n]{1,400})\")", re.I)
CMD_VAR = re.compile(r"\bset\s+\"?([^\s=\"&|%!]{1,40})=([^\"&|\n]{1,400})", re.I)


GROW = re.compile(r"(\$(\w{1,40})\s*=\s*)'([^'\n]{0,400})'([^\n]{0,400}?);\s*\$\2\s*\+=\s*(?:'([^'\n]{0,400})'|\"([^\"\n]{0,400})\")", re.I)


def _variables(text, short_too):
    if short_too:
        for _ in range(20):
            text, n = GROW.subn(lambda m: m.group(1) + _q(m.group(3) + _text(m, 5)) + m.group(4), text)
            if not n:
                break
    limit = min(MAX, 2 * len(text) + 5000)      # a variable that repeats itself must not blow up the text
    for m in list({m.group(1).lower(): m for m in PS_VAR.finditer(text)}.values())[:20]:
        value = _text(m, 2)
        if short_too or len(value) > 8:
            text = re.sub(r"\$(?:\{)?(?:env:)?" + re.escape(m.group(1)) + r"\b\}?(?!\s*=)", lambda _: value, text, flags=re.I)[:limit]
    for m in list({m.group(1).lower(): m for m in CMD_VAR.finditer(text)}.values())[:20]:
        value = m.group(2).strip()
        if short_too or len(value) > 8:
            text = re.sub("([%!])" + re.escape(m.group(1)) + r"\1", lambda _: value, text, flags=re.I)[:limit]
    return text


def plain(text):
    """Only fills in ordinary variables, which honest scripts use too."""
    return _variables(text[:MAX], False)


@lru_cache(maxsize=8)
def unfold(text):
    """Text with the disguises undone."""
    text = text[:MAX]
    for _ in range(4):
        old = text
        for rx, new in STEPS:
            text = rx.sub(new, text)[:MAX]
        text = _variables(text, True)
        if text == old or len(text) > 100_000:      # huge pastes get one pass
            break
    return text


TOOLS = r"\b(?:irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest|certutil|bitsadmin|start-bitstransfer|downloadstring|downloadfile|downloaddata|openread|mshta|msiexec|regsvr32|rundll32|wmic|explorer|start|cscript|wscript)\b"
HOST = r"(?:(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d{2,5})?"
# directly after the tool (and its switches), or anywhere later on the line when a slash shows that it is an address
FIRST = re.compile(rf"({TOOLS}(?:\.exe)?(?:[ \t]+-[a-z-]{{1,20}}){{0,6}}[ \t(]{{1,4}}['\"]?)({HOST})(?=[/\s'\")|;&]|$)", re.I)
LATER = re.compile(rf"(?<=[\s'\"(=:])(?<!//)({HOST}/)(?=[^\s/])", re.I)
FILES = re.compile(r"\.(exe|msi|bat|cmd|ps1|vbs|js|hta|dll|txt|zip|json|xml|html?|jpe?g|png|mp[34]|csv|log|ini|py|iso|pdf|7z|tar|gz|msc|cpl)$", re.I)


def full_addresses(text):
    """Adds the http:// that irm, iwr, curl and others let people leave out."""
    out = []
    for line in text.split("\n"):
        if re.search(TOOLS, line, re.I):
            line = FIRST.sub(lambda m: m.group(0) if FILES.search(m.group(2)) else m.group(1) + "http://" + m.group(2), line)
            line = LATER.sub(r"http://\1", line)
        out.append(line)
    return "\n".join(out)
