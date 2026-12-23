"""What the scanner looks for and what it can't do. Built from the real rules, so it can't drift from them."""
from .filetypes import DESCRIPTIONS
from .paste import PASTE_RULES
from .scanner import COMBO_RULES, PE_COMBOS, SCRIPT_RULES

OTHER = {
    "Programs (.exe, .dll)": ["Is packed or encrypted to hide what it does", "Was changed after its publisher signed it", "Has no publisher signature",
                              "Contains commands that delete backups", "Can read saved browser passwords"],
    "Files in disguise": ["Pretends to be a document or picture but is a program", "Uses a hidden character to disguise its real file type",
                          "Is a program with an unusual file ending", "Hides risky files inside a zip, or behind a zip password"],
    "Shortcuts, documents, mods and disk images": DESCRIPTIONS + ["Is a web page that tries to make you paste a command into Windows"],
    "While it runs in the background": ["New USB drives, disk images that get opened, and what is on them", "Files that arrive over Bluetooth, NFC or Nearby Sharing, once they are saved in a watched folder", "Your main antivirus being switched off, which attackers often do first", "New keyboards, because a bad USB stick can pretend to be one", "Something creating very many files at once", "New or changed programs, scripts and zips in the folders you guard", "New programs set to start with Windows",
                                        "Many documents being scrambled or renamed within a minute", "Apps turning on your camera or microphone"],
}
LIMITS = [
    "It can't stop a file from running. It warns you, and can lock away new dangerous files if you turn that on.",
    "It has no list of known viruses, so it can miss malware that your main antivirus would recognise. Use the VirusTotal button on a result to ask 70+ engines.",
    "It can't protect you while you browse. A booby-trapped ad or web page can attack your browser without ever saving a file we can check. Keep your browser and Windows up to date.",
    "It can't see attacks on programs that listen on the network, such as Remote Desktop, file sharing or a local server. Turn off the ones you don't use and install Windows updates.",
    "It is not a firewall. It can't watch Wi-Fi, Bluetooth, NFC or network traffic, block a hacker on your network, or stop a DDoS attack. Your router, Windows Firewall and main antivirus do that.",
    "If something sent over Wi-Fi, Bluetooth or NFC is saved in a watched folder, the guard checks it. It can't see a worm that stays in memory or saves itself somewhere else.",
    "It doesn't open websites or read your email.",
    "It can't be invisible or impossible to close. Malware with administrator rights can close any normal program, including this one and its restart helper.",
    "It can't look inside .rar and .7z files. Unpack them and check what comes out.",
    "It notices a fake USB keyboard only after it is plugged in, so a very fast one can still type something first.",
    "It can miss malware that is new, well hidden, or signed with a stolen certificate.",
    "The ransomware alarm goes off after the first files are already damaged. Keep backups.",
    "Files stored only in OneDrive are skipped until you download them.",
    "It has been tested on small samples, not on real malware, so there is no detection rate to promise.",
    "The AI can be wrong. It can raise a warning, but it can never clear a file that the fixed rules flagged.",
]


def sections():
    cap = {"Scripts (.bat, .cmd, .ps1, .vbs, .js)": [r[2] for r in SCRIPT_RULES] + [r[2] for r in COMBO_RULES]
           + ["Contains encoded, hidden commands", "Is written in a deliberately scrambled way"]}
    out = {**cap, **OTHER}
    out["Programs (.exe, .dll)"] = [c[2] for c in PE_COMBOS] + OTHER["Programs (.exe, .dll)"]
    out["Commands you check before pasting"] = ["Everything listed for scripts, plus:"] + [r[2] for r in PASTE_RULES] + ["Contacts another computer in an unusual way", "Disguises its words so you and scanners can't see what it does", "Connects to a bare number, a short link, a sharing site or a lookalike name"]
    return {k: list(dict.fromkeys(v)) for k, v in out.items()}


def markdown():
    lines = ["# What Second Opinion detects", "", "Second Opinion works next to your main antivirus. It does not replace it.", "",
             "One sign alone is often harmless. The more signs a file shows, the stronger the warning."]
    for name, items in sections().items():
        lines += ["", f"## {name}", ""] + [f"- {i}" for i in items]
    lines += ["", "## What it can't do", ""] + [f"- {i}" for i in LIMITS]
    lines += ["", "## Your privacy", "", "Files are read on your PC and never run or uploaded. The VirusTotal button sends only a file's fingerprint, and only when you click it. The AI runs on your PC too."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    from pathlib import Path
    Path(__file__).resolve().parent.parent.joinpath("WHAT_IT_DETECTS.md").write_text(markdown(), encoding="utf-8")
