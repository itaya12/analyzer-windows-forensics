# ANALYZER — Automated Windows Forensics Triage

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Language](https://img.shields.io/badge/language-Bash-4EAA25)
![Focus](https://img.shields.io/badge/focus-Digital%20Forensics-blue)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux-557C94)

**Author:** Itay Azulay (GitHub: [`itaya12`](https://github.com/itaya12))
**Module:** Windows Forensics · **Program Code:** NX212 · **Institution:** ThinkCyber / John Bryce · **Date:** October 2026

---

## Overview

**ANALYZER** is an automated Bash triage tool for digital forensics. Starting from a single input (the name of an HDD image or a memory dump), it performs a complete first-pass analysis, stores every recovered artifact in an organised, timestamped directory, and produces a written report plus a ZIP archive.

This repository contains the English case report for the project. The evidence examined is **`memdump.mem`**, a 513 MB Windows XP memory image.

> The full forensic case report is in **[CASE_REPORT.md](CASE_REPORT.md)**.

## Workflow

The tool is organised into functions that run in order:

| Step | Function | Purpose | Requirement |
|---|---|---|---|
| 1 | `check_root()` | Stops if the tool is not run as root | 1.1 |
| 2 | `get_file()` | Asks for the evidence file and verifies that it exists | 1.2 |
| 3 | `make_dirs()` | Creates the output folders and hashes the evidence | 1.5 |
| 4 | `install_tools()` | Installs any missing forensic tool | 1.3 |
| 5 | `carve()` | Carves data with Foremost, Binwalk and Bulk Extractor | 1.4 |
| 6 | `get_network()` | Finds recovered network traffic and shows its size | 1.6 |
| 7 | `get_readable()` | Looks for executables, passwords and usernames in strings | 1.7 |
| 8 | `memory()` | OS/profile detection, processes, connections, registry | 2.1–2.5 |
| 9 | `report()` + `zip_all()` | Statistics, report file and ZIP archive | 3.1–3.3 |

## Requirements Coverage

| # | Requirement | Implemented by | Status |
|---|---|---|---|
| 1.1 | Run only as root | `check_root()` | Done |
| 1.2 | Ask for filename and verify it exists | `get_file()` | Done |
| 1.3 | Install forensics tools if missing | `install_tools()` | Done |
| 1.4 | Use different carvers | `carve()` – Foremost / Binwalk / Bulk Extractor | Done |
| 1.5 | Save data into a directory | `make_dirs()` | Done |
| 1.6 | Extract network traffic and show its size | `get_network()` | Done |
| 1.7 | Find human-readable data | `get_readable()` | Done |
| 2.1 | Check if analyzable in Volatility | `memory()` | Done |
| 2.2 | Find memory profile / OS | `imageinfo` / `windows.info` | Done |
| 2.3 | Display running processes | `pslist` / `windows.pslist` | Done |
| 2.4 | Display network connections | `connscan` / `windows.netscan` | Done |
| 2.5 | Extract registry information | `hivelist` / `hashdump` | Done |
| 3.1 | Display general statistics | `report()` | Done |
| 3.2 | Save results into a report | `report.txt` | Done |
| 3.3 | Zip extracted files and report | `zip_all()` | Done |

## Execution Summary

The tool was run as root on Kali Linux against `memdump.mem`.

| Metric | Result |
|---|---|
| Runtime | 49 seconds |
| Carved files | 3,366 |
| Recovered packet capture | 104 KB |
| Output archive | 107 MB ZIP |
| Stages completed | All, without errors |
| OS detection | Automatic (Volatility 3) |

## Key Forensic Findings

| Area | Finding |
|---|---|
| Operating system | Windows XP SP3 (NTBuildLab `2600.xpsp.080413-2111`) |
| Primary user | **Robert** (identified from the `NTUSER.DAT` hive path) |
| Registry | SAM, SECURITY, SYSTEM and software hives resident in memory |
| Processes | Clean, normal Windows XP process tree; no unknown or randomly named process |
| Network | No live sockets in `windows.netscan`; network evidence recovered by carving |
| Internal network | `172.16.112.0/24` (hosts `.2`, `.128`, `.254`) |

**Central finding — suspected banking trojan.** Bulk Extractor's domain and URL histograms show the login pages of **three different banks** resident in the memory of a single workstation:

- **Chase Bank** — `chaseonline.chase.com` (56 hits), `www.chase.com` (32 hits), plus Chase SSO login-page assets
- **TD Bank** — `onlinebanking.tdbank.com/images/TDBankLogo.gif` (8 hits)
- **Compass Bank** — `businessclassonline.compassbank.com`

These banking pages sit alongside generic credential-prompt JavaScript such as `alert('Please Enter your Password to Login.');` and `build_alert('Enter Password!', ...)`. Multiple financial targets combined with injected password prompts is the classic signature of a **web-inject / form-grabbing banking trojan (Zeus / SpyEye family)**. The clean process list supports this interpretation, because such malware injects code into trusted processes (the browser, `explorer.exe`, `winlogon.exe`) instead of running its own process.

## Recommended Next Steps

- `windows.malfind` — detect injected or hidden code in `explorer.exe`, `winlogon.exe` and the browser.
- `windows.cmdline` and `windows.dlllist` — review process arguments and loaded modules.
- A YARA scan of the image for Zeus / SpyEye / banking-trojan signatures.
- Dump and analyse the recovered SAM hive for compromised local credentials.

## Skills Demonstrated

- Bash automation and function-based scripting
- Data carving with Foremost, Binwalk and Bulk Extractor
- Memory forensics with Volatility 2 and 3
- Artifact triage and forensic interpretation
- Forensic reporting with evidence integrity (hashing)

## Repository Contents

```
analyzer-windows-forensics/
├── README.md        # Project overview (this file)
├── analyzer.sh      # Automated forensic triage script
├── CASE_REPORT.md   # Full forensic case report
├── LICENSE          # MIT License
└── .gitignore
```

## Disclaimer

This project was created for **educational and defensive digital-forensics training**. It is intended only for analysing evidence that you own or are explicitly authorised to examine. The findings described are **indicators**, not conclusive proof of compromise. Do not use this material to access or analyse systems without authorisation.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Itay Azulay.
