# Second Opinion
Explains in plain language what a script, program or zip would do. It works next to your main antivirus and does not replace it.

## Get started
1. Install [Python 3.12](https://www.python.org/downloads/) for Windows.
2. In this folder, run `pip install -r requirements.txt`.
3. Double-click `Start Second Opinion.bat`.

The AI part is optional and needs [Ollama](https://ollama.com) with `qwen3.5:9b` (you can pick another model in Settings).

There is no ready-made installer to download. You can build one (see below), but it isn't signed, so Smart App Control in Windows can block it. Use the start file then, and leave Smart App Control on.

## What it does
- **Checks:** quick, deep, online programs, running programs, startup programs, USB drives, folders and files
- **Before you paste:** checks a command from a website or chat before you paste it into Windows
- **Guards:** new files in chosen folders, and new programs that start with Windows (also when the window is closed, until you quit from the icon next to the clock)
- **Alarms:** many documents being scrambled at once (ransomware), and camera or microphone turning on
- **Tools:** who's online and remote access, camera and microphone history, file shredder, junk finder
- **AI experts:** two local AI reviewers, plus questions about any result
- **X-ray:** build date, abilities, packed parts, web addresses and decoded text inside a file
- **USB guard:** checks new drives and disk images, and warns about new keyboards
- **Antivirus watch:** warns when your main antivirus is switched off, and Second Opinion restarts if another program closes it
- **VirusTotal:** looks up a file's fingerprint in your browser when you click it
- **Christmas style:** snow, lights and a winter scene, automatically from 1 December to 6 January
- **Locked away:** scrambles risky files so they can't run; put them back or delete them
- **Settings:** strictness, guarded and skipped folders, automatic locking, daily check, alerts, quiet during games, colours, history

See [what it detects and what it can't](WHAT_IT_DETECTS.md).

## How it decides
Fixed local checks set a minimum risk. Both AI reviewers must agree to raise it, by one level at most. They can never lower it.
Trusting a publisher hides mild warnings on programs with its valid signature. Dangerous files and suspicious startup commands always show.
Files are never run or uploaded. Settings, history and locked files are kept in `.secondopinion` in your user folder.

## Limits
- It warns about files but does not block them from running.
- The ransomware alarm warns after the first files change; it can't stop the attack.
- It has no known-malware database and has not been tested on real malware.
- Programs (.exe) are judged from extracted evidence. Malware signed with a stolen certificate can be missed.

## Command line
    python -m secondopinion scan FILE_OR_FOLDER
    python -m secondopinion --deep scan FILE   # larger 35B model
    python -m secondopinion watch
    python -m secondopinion list
    python -m secondopinion restore ID

Tests: `python -m unittest tests/test_all.py tests/test_engine.py tests/test_extras.py tests/test_desktop.py`, `python tests/gaps.py`, `python tests/ai_reviewers.py`, `python -m tests.live_swarm`, `python tests/false_alarms.py`

Build the installer: `python packaging/build.py C:\short\folder` (needs PyInstaller).
