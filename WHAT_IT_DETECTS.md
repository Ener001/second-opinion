# What Second Opinion detects

Second Opinion works next to your main antivirus. It does not replace it.

One sign alone is often harmless. The more signs a file shows, the stronger the warning.

## Scripts (.bat, .cmd, .ps1, .vbs, .js)

- Downloads something from the internet
- Runs text as code, which can hide what it does
- Runs with a hidden window
- Makes something run automatically at startup or on a schedule
- Hides a file
- Tries to shut down your antivirus or security software
- Tries to turn off antivirus or Windows security
- Blocks your antivirus from getting updates
- Deletes backups or recovery options, as ransomware does
- Tries to bypass Windows script scanning
- Deletes or formats whole folders or drives
- Touches saved passwords or browser login data
- Uses a built-in Windows tool in a way malware often does
- Skips the PowerShell script safety policy
- Downloads code from the internet and runs it
- Contains text that tries to influence an AI scanner
- Runs code that was hidden in the Windows registry
- Installs a hidden Windows event trigger that keeps running it
- Loads a program straight into memory, without saving a file
- Creates a scheduled task
- Scrambles many files at once, as ransomware does
- Watches the clipboard and swaps crypto wallet addresses
- Collects files and sends them to a chat service
- Tries to get administrator rights without asking you
- Can record what you type
- Contains encoded, hidden commands
- Is written in a deliberately scrambled way

## Programs (.exe, .dll)

- Can insert code into other running programs
- Can replace the contents of another program in memory
- Can record keystrokes and send data out
- Can download a file and launch it
- Is packed or encrypted to hide what it does
- Was changed after its publisher signed it
- Has no publisher signature
- Contains commands that delete backups
- Can read saved browser passwords

## Files in disguise

- Pretends to be a document or picture but is a program
- Uses a hidden character to disguise its real file type
- Is a program with an unusual file ending
- Hides risky files inside a .zip, .7z or .rar, or behind a password

## Shortcuts, documents, mods and disk images

- Is a shortcut that secretly runs commands
- Is a link that opens a file on another computer
- Starts a program by itself when a drive is opened
- Is a Java mod that downloads code and runs it
- Is a Java mod that starts other programs and uses the internet
- Is a Java mod that reads saved logins or game accounts
- Is a Java mod that sends data to a Discord webhook
- Is a Java mod that makes itself start with Windows
- Contains macros, which are small programs inside a document
- Its macros start by themselves and run other programs
- Loads a hidden template from the internet
- Contains an embedded object that can start programs
- Is a PDF that tries to start a program
- Is a disk image with a program or shortcut inside
- Is a web page that builds a hidden download
- Is a help file format that can run code
- Is an archive type that can't be checked inside
- Is a web page that tries to make you paste a command into Windows

## Second wall (when a program starts)

- Unknown programs outside Windows and Program Files are paused and checked before they go on. Signed ones go on and are checked while they run
- Dangerous commands given to Windows tools such as PowerShell, cmd and mshta
- What your main antivirus says about the same file or command

## Castle mode (only citizens get in)

- Every new program and script waits until you let it in, even when nothing looks wrong with it
- Programs are recognised by their exact contents or their publisher's valid signature, not by their name, size, date or folder
- Fake Windows libraries placed next to a real program
- Copies of Windows tools outside the Windows folder
- Program folders that any program may write to, such as Steam's
- Changes that another program makes to the list of citizens while Second Opinion runs
- In a practice week nothing is stopped by the castle; it only writes down who would have had to ask

## Internet

- Known scam sites, in browsers where you add the web protector
- Addresses that imitate well-known names, such as paypa1.com
- Dangerous commands that a website or program copies for you to paste
- Programs without a signature that go online for the first time
- A blocked program that still goes online, which means another firewall is in charge

## While it runs in the background

- New USB drives, disk images that get opened, and what is on them
- Files that arrive over Bluetooth, NFC or Nearby Sharing, once they are saved in a watched folder
- Your main antivirus being switched off, which attackers often do first
- New keyboards, because a bad USB stick can pretend to be one
- Something creating very many files at once
- New or changed programs, scripts and zips in the folders you guard
- New programs set to start with Windows
- Many documents being scrambled, emptied or renamed, fast or slowly over half an hour. The unknown program that fits best is paused until you decide
- Apps turning on your camera or microphone

## Commands you check before pasting

- Everything listed for scripts, plus:
- Pretends to be a robot check or verification. Real websites never ask you to paste a command
- Opens a web page as a program
- Installs something straight from the internet
- Runs code from another computer
- Downloads something and runs it in one step
- Runs whatever another website or computer answers
- Uses a trick to run without showing a window
- Starts a program in a roundabout way
- Has a long gap that pushes part of the command out of view
- Runs with a hidden window
- Connects to the internet from inside code
- Runs something whose name is kept hidden
- Opens a command window that connects to an internet address
- Downloads a program or script file
- Downloads a file and then opens it
- Runs a file straight from another computer
- Connects to another computer and then runs something
- Uses an unusual Windows tool to bring something in
- Downloads code and runs it inside another program
- Hides commands inside internet name lookups
- Silently installs a program from another computer
- Swaps letters in a hidden text and runs it as code
- Uses a Windows setup tool to run a file from a temporary folder
- Runs code hidden in a web address given to a system tool
- Loads program code straight from the internet
- Uses a special Windows link that can start programs
- Runs whatever is in the clipboard
- Copies a file from another computer on the internet
- Installs software from an address that is not the official store
- Gives a downloaded container access to your whole drive
- Downloads a project and runs a file from it right away
- Hands control of this PC to another computer
- Copies a file from another computer and then runs it
- Builds words from cut-up pieces to hide them
- Downloads something from the internet
- Contacts another computer in an unusual way
- Disguises its words so you and scanners can't see what it does
- Connects to a bare number, a short link, a sharing site or a lookalike name

## What it can't do

- The second wall works without a Windows driver. A program can run for a moment, usually under half a second, before it is paused. That can be enough for fast malware.
- It has no virus list of its own. It asks your main antivirus, but Windows doesn't tell us if that check was complete. Use the VirusTotal button on a result to ask 70+ engines.
- The web protector only works in browsers where you add it. New scam sites can be missing from its list, and it can't stop a page that attacks the browser itself. Keep your browser and Windows up to date.
- It can't see attacks on programs that listen on the network, such as Remote Desktop, file sharing or a local server. Turn off the ones you don't use and install Windows updates.
- It has no firewall of its own. It controls the one in Windows, and that may not work when your antivirus has its own firewall. It can't look inside Wi-Fi, Bluetooth, NFC or network traffic, block a hacker on your network, or stop a DDoS attack.
- If something sent over Wi-Fi, Bluetooth or NFC is saved in a watched folder, the guard checks it. It can't see a worm that stays in memory or saves itself somewhere else.
- It doesn't read your email.
- It can't see malware that hides inside a program that is already running.
- Castle mode trusts what you trust: malware that you let in yourself, or that an accepted publisher signed, gets in. Programs that were already on this PC become citizens unless they have warning signs.
- Castle mode can't pause programs that run as administrator, and its list isn't guarded while Second Opinion is closed.
- It can't be invisible or impossible to close. Malware with administrator rights can close any normal program, including this one and its restart helper.
- It can't look inside archives with a password, very large ones, or types other than .zip, .7z and .rar. Unpack them and check what comes out.
- It notices a fake USB keyboard only after it is plugged in, so a very fast one can still type something first.
- It can miss malware that is new, well hidden, or signed with a stolen certificate.
- The ransomware alarm goes off after the first files are already damaged: up to 12 of 60 in our own tests. It works out which program did it from how much each one wrote, so it can be wrong. It never pauses signed or installed programs, and it can't pause programs that run as administrator.
- The ransomware alarm watches Documents, Pictures and Desktop, and only common document and picture types.
- Spare copies are not a full backup. They cover recent documents up to 50 MB each and 1 GB together, and can be up to an hour old. Malware that closes Second Opinion first can reach them. Keep a backup on a drive that you unplug.
- Files stored only in OneDrive are skipped until you download them.
- It has been tested on small samples, not on real malware, so there is no detection rate to promise.
- The AI can be wrong. It can raise a warning, but it can never clear a file that the fixed rules flagged.

## Your privacy

Files are read on your PC and never run or uploaded. The VirusTotal button sends only a file's fingerprint, and only when you click it. The AI runs on your PC too. Your main antivirus may upload suspicious files to its own maker; that is a setting in that antivirus. The web protector downloads its scam list, and the addresses you visit stay on your PC. Copied text is checked but never saved. Spare copies of your documents stay on this PC, in the .secondopinion folder in your user folder. Copies of deleted documents are kept for 30 days unless you shred the document or delete the copies.
