# PROJECT: ANALYZER
## Automated Windows Forensics Triage — Case Report

| Field | Value |
|---|---|
| Module | Windows Forensics |
| Program Code | NX212 |
| Student | Itay Azulay |
| Student Code | s19 |
| Unit | TMagen773645 |
| Lecturer | Ben Dalal |
| Institution | ThinkCyber / John Bryce |
| Date | October 2026 |
| Evidence analyzed | `memdump.mem` (Windows XP memory image) |

This report documents an automated forensic triage of a Windows memory image and the analyst's interpretation of the recovered artifacts.

---

## 1. Introduction

Computer investigations depend on the analyst's ability to extract information from the examined machine quickly and reliably. **ANALYZER** is an automated Bash triage tool that performs a full first-pass analysis of an HDD image or a memory dump from a single input (the file name), saves every artifact in an organised directory, and produces a report plus a ZIP archive.

This document has two goals: (1) to show that the tool implements every required task, and (2) — just as important in forensics — to interpret the recovered artifacts and explain what they tell us about the examined machine. The evidence used here is a 513 MB Windows XP memory image, `memdump.mem`.

## 2. How the Tool Works

The script is organised into functions that run in order:

- `check_root()` — stops if not run as root (req 1.1).
- `get_file()` — asks for the file and verifies it exists (req 1.2).
- `make_dirs()` — creates the output folders and hashes the evidence (req 1.5).
- `install_tools()` — installs any missing tool (req 1.3).
- `carve()` — Foremost, Binwalk and Bulk Extractor (req 1.4).
- `get_network()` — finds recovered network traffic and shows its size (req 1.6).
- `get_readable()` — looks for exe files, passwords and usernames (req 1.7).
- `memory()` — OS/profile, processes, connections, registry (req 2.1–2.5).
- `report()` + `zip_all()` — statistics, report file and a ZIP (req 3.1–3.3).

## 3. Requirements Coverage

| # | Requirement | Implemented by | Status |
|---|---|---|---|
| 1.1 | Run only as root | `check_root()` | Done |
| 1.2 | Ask for filename & verify it exists | `get_file()` | Done |
| 1.3 | Install forensics tools if missing | `install_tools()` | Done |
| 1.4 | Use different carvers | `carve()` – Foremost/Binwalk/Bulk Extractor | Done |
| 1.5 | Save data into a directory | `make_dirs()` | Done |
| 1.6 | Extract network traffic + show size | `get_network()` | Done |
| 1.7 | Find human-readable data | `get_readable()` | Done |
| 2.1 | Check if analyzable in Volatility | `memory()` | Done |
| 2.2 | Find memory profile / OS | `imageinfo` / `windows.info` | Done |
| 2.3 | Display running processes | `pslist` / `windows.pslist` | Done |
| 2.4 | Display network connections | `connscan` / `windows.netscan` | Done |
| 2.5 | Extract registry information | `hivelist` / `hashdump` | Done |
| 3.1 | Display general statistics | `report()` | Done |
| 3.2 | Save results into a report | `report.txt` | Done |
| 3.3 | Zip extracted files + report | `zip_all()` | Done |

## 4. Execution

The tool was run as root on Kali Linux against `memdump.mem`. The run completed in **49 seconds** and produced **3,366 carved files**, a **104 KB** recovered packet capture, readable-string collections, the full memory analysis, a report and a **107 MB** ZIP archive.

> **Figure 1 — Full automated run against `memdump.mem`.**

**What this proves:** every stage executed without errors. Volatility 3 detected the operating system automatically, and all three output categories (carved files, readable strings, memory analysis) were populated. The statistics line is the quantitative summary the report requires; the sections that follow interpret what was actually found.

## 5. Forensic Findings & Analysis

### 5.1 System Identification

The memory image was identified by Volatility as **Windows XP SP3** (build string NTBuildLab `2600.xpsp.080413-2111`). The registry hive list recovered from memory identifies the machine's users and confirms that the full configuration registry is present and could be dumped for deeper offline analysis.

| Registry hive (in memory) | What it tells the investigator |
|---|---|
| `...\Robert\NTUSER.DAT` | Primary human user is **"Robert"** — holds his per-user Run keys, typed paths and recent activity |
| `...\system32\config\SAM` | Local account database (NTLM password hashes) — recoverable for credential analysis |
| `...\system32\config\SECURITY` | LSA secrets and security policy |
| `...\system32\config\SYSTEM` | Services, drivers and network configuration |
| `...\system32\config\software` | Installed software and system-wide Run keys (persistence) |
| `LocalService` / `NetworkService` | Standard Windows service-account profiles (expected) |

**Interpretation:** the subject account is Robert. Because the SAM, SECURITY and SYSTEM hives are all resident, an investigator could extract and crack local credentials entirely offline from this single image.

### 5.2 Running Processes

Volatility's `windows.pslist` returned a complete, ordinary Windows XP process tree in the correct parent/child order (smss → csrss / winlogon → services / lsass → svchost). Every image name is a legitimate Windows or known application binary — there is no unknown or randomly-named process.

> **Figure 2 — `windows.pslist` output (clean XP process tree).**

| Process | Role | Assessment |
|---|---|---|
| `winlogon.exe` (608) | Interactive logon | Legit — common injection target |
| `lsass.exe` (664) | Authentication / SAM | Legit — credential-theft target |
| `explorer.exe` (1484) | User shell (Robert) | Legit — common injection target |
| `svchost.exe` (x5) | Service host | Legit |
| `reader_sl.exe` (1640) | Adobe Reader SpeedLauncher | Legit application |
| `alg.exe` / `wuauclt.exe` | App-Layer Gateway / Windows Update | Legit |

**Interpretation:** the process list looks clean, but a clean list does not prove the machine is uncompromised. Banking trojans typically inject their code into trusted processes (`explorer.exe`, `winlogon.exe`, the browser) instead of running a process of their own. Combined with section 5.3 below, the clean process list actually points toward an injection-based threat rather than ruling one out.

### 5.3 Network & Banking Artifacts — Key Finding

Live `windows.netscan` returned no active sockets (the image was taken with no open connections), so network evidence came from the carved artifacts. Bulk Extractor's domain and URL histograms are the most important finding of the whole case:

| Artifact recovered from memory | Hits | Significance |
|---|---|---|
| `chaseonline.chase.com` | 56 | Chase Bank online-banking login portal |
| `www.chase.com` | 32 | Chase Bank main site |
| `chaseonline.chase.com/.../sso/image/lock2.gif` | 12 | Chase SSO login page asset |
| `www.chase.com/online/Home/images/chaseNewlogo.gif` | 12 | Chase login-page logo |
| `onlinebanking.tdbank.com/images/TDBankLogo.gif` | 8 | TD Bank online banking |
| `businessclassonline.compassbank.com` | — | Compass Bank business banking (in strings) |
| `172.16.112.2` / `.128` / `.254` | 22 / 12 / 13 | Internal LAN hosts (gateway, DNS, peers) |

Even more telling, the readable-strings output contained credential-prompt JavaScript sitting in memory alongside those banking pages:

```javascript
alert('Please Enter your Password to Login.');
build_alert('Enter Password!','Please Enter your Password to Sign On.');
df.PASSWORD.focus();
*businessclassonline.compassbank.com*
```

**Interpretation:** a single workstation's memory holds the login pages of three different banks (Chase, TD Bank, Compass Bank) together with generic "Enter your password" prompt scripts. A normal user does not keep three banks' SSO pages and injected password prompts resident at once. This pattern — multiple financial targets plus password-prompt injection — is the classic signature of a banking trojan that performs web-inject / form-grabbing (the Zeus / SpyEye family). The clean process tree in 5.2 fits this model, because such malware runs inside the browser / explorer rather than as its own process.

### 5.4 Supporting Artifacts

**E-mail addresses.** Every recovered e-mail address is a Certificate Authority contact (`certificate@trustcenter.de`, `info@valicert.com`, `server-certs@thawte.com`, `premium-server@thawte.com`, `cps-requests@verisign.com`). These come from the Windows certificate store and the TLS chains held in memory. They are benign, but they confirm heavy HTTPS activity — consistent with repeated secure banking sessions.

**A note on the "usernames" list.** Most entries the tool flagged as usernames are actually C++ symbol names from `samsrv.dll` (`SAM_USER_ENUM`, `ADMIN_AUTHORITY`, `NT_USER_ENUM`). This is a good reminder that automated string matching produces leads, not conclusions — the analyst must triage the output. The genuinely useful user identity (Robert) came from the registry hive paths, not from the string grep.

**Carved output.** The carvers recovered 3,366 files, including an embedded ISO image (via Binwalk) and dozens of Bulk Extractor intelligence feeds (domains, URLs, e-mails, EXIF, AES keys). All of it is stored under one timestamped folder.

> **Figure 3 — Organised output tree (`ls -R`): evidence folders and Bulk Extractor feeds.**

## 6. Conclusion & Recommended Next Steps

The automated triage, followed by analyst interpretation, produced a coherent picture of the examined machine:

- **System:** Windows XP SP3; primary user Robert; internal network `172.16.112.0/24`.
- **Activity:** extensive online-banking use across Chase, TD Bank and Compass Bank.
- **Indicator:** banking login pages plus generic password-prompt injection scripts resident in memory — consistent with a web-inject banking trojan (Zeus/SpyEye family).
- **Process view:** no rogue process, which points to code injection into trusted processes rather than a standalone malware process.

Because the artifacts are indicators, not yet proof, the investigation should continue with:

- `windows.malfind` — detect injected / hidden code in `explorer.exe`, `winlogon.exe` and the browser.
- `windows.cmdline` and `windows.dlllist` — review process arguments and loaded modules.
- A YARA scan of the image for Zeus / SpyEye / banking-trojan signatures.
- Dumping and cracking the recovered SAM hive for compromised local credentials.

**Skills demonstrated:** Bash automation, data carving (Foremost / Binwalk / Bulk Extractor), memory forensics with Volatility, artifact triage and interpretation, and forensic reporting with evidence integrity.

## 7. Appendix — Code Highlights

### 7.1 Root check (req 1.1)

```bash
check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo "[!] Please run as root (sudo). Exiting."
        exit 1
    fi
}
```

### 7.2 Volatility — supports version 2 and 3 (req 2.1–2.2)

```bash
if command -v volatility >/dev/null 2>&1; then
    VOL="volatility"; VOLVER=2
elif command -v vol >/dev/null 2>&1; then
    VOL="vol"; VOLVER=3
elif [ -x /usr/local/bin/vol ]; then
    VOL="/usr/local/bin/vol"; VOLVER=3
fi

# volatility 3 detects the os by itself
$VOL -q -f "$TARGET" windows.info   > imageinfo.txt
$VOL -q -f "$TARGET" windows.pslist > processes.txt
```

### 7.3 Readable data (req 1.7)

```bash
strings "$TARGET" > strings.txt
grep -i "\.exe"      strings.txt | sort -u > exe.txt
grep -iE "pass|pwd" strings.txt | sort -u > passwords.txt
grep -iE "user|login|admin" strings.txt | sort -u > usernames.txt
```

---

*PROJECT: ANALYZER | Itay Azulay (s19) | NX212*
