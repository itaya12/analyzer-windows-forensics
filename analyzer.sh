#!/usr/bin/env bash
# =============================================================================
# ANALYZER - Automated Windows Forensics Triage (NX212)
# Author : Itay Azulay (s19) | GitHub: itaya12
# Unit   : TMagen773645      | Lecturer: Ben Dalal
#
# Performs a first-pass forensic triage of an HDD image or memory dump:
# carves artifacts, recovers network traffic and readable strings, runs
# memory analysis with Volatility, and produces a report plus a ZIP archive.
#
# EDUCATIONAL / DEFENSIVE USE ONLY. Analyse only evidence you own or are
# explicitly authorized to examine. The evidence file is never modified;
# its hashes are recorded to preserve integrity.
# =============================================================================

set -u

# ------------------------------- Global state --------------------------------
TARGET=""
CASE_NAME=""
OUTDIR=""
START_TIME=0
VOL=""
VOLVER=0

CARVED_COUNT=0
NETWORK_SIZE="0"
STRINGS_COUNT=0

# Tools required for the triage (binary -> Debian/Kali package).
declare -A TOOL_PKGS=(
  [foremost]=foremost
  [binwalk]=binwalk
  [bulk_extractor]=bulk-extractor
  [strings]=binutils
  [zip]=zip
  [sha256sum]=coreutils
)

# -------------------------------- Functions ----------------------------------

log()  { echo "[*] $*"; }
ok()   { echo "[+] $*"; }
warn() { echo "[!] $*" >&2; }

# Requirement 1.1 - run only as root.
check_root() {
  if [ "$EUID" -ne 0 ]; then
    echo "[!] Please run as root (sudo). Exiting."
    exit 1
  fi
}

# Requirement 1.2 - ask for the evidence file (or take it as an argument)
# and verify that it exists and is readable.
get_file() {
  local input="${1:-}"
  while true; do
    if [ -z "$input" ]; then
      read -rp "[?] Enter the evidence file (HDD image or memory dump): " input
    fi
    if [ -f "$input" ] && [ -r "$input" ]; then
      TARGET="$(readlink -f "$input")"
      CASE_NAME="$(basename "$TARGET")"
      CASE_NAME="${CASE_NAME%.*}"
      ok "Evidence file: $TARGET"
      return 0
    fi
    warn "File not found or not readable: $input"
    input=""
  done
}

# Requirement 1.5 - create the organised output folders and hash the evidence.
make_dirs() {
  local stamp
  stamp="$(date +%Y%m%d_%H%M%S)"
  OUTDIR="output_${CASE_NAME}_${stamp}"
  mkdir -p "$OUTDIR"/{carved/foremost,carved/binwalk,carved/bulk_extractor,network,readable,memory,hashes}
  log "Output directory: $OUTDIR"

  # Record integrity hashes before any analysis.
  md5sum "$TARGET"    > "$OUTDIR/hashes/evidence_hashes.txt"
  sha1sum "$TARGET"   >> "$OUTDIR/hashes/evidence_hashes.txt"
  sha256sum "$TARGET" >> "$OUTDIR/hashes/evidence_hashes.txt"
  ok "Evidence hashes saved to $OUTDIR/hashes/evidence_hashes.txt"
}

# Requirement 1.3 - install any missing forensic tool.
install_tools() {
  local missing=() tool
  for tool in "${!TOOL_PKGS[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("${TOOL_PKGS[$tool]}")
  done
  # Volatility may be installed as 'volatility' (v2) or 'vol' (v3).
  if ! command -v volatility >/dev/null 2>&1 && ! command -v vol >/dev/null 2>&1 \
     && [ ! -x /usr/local/bin/vol ]; then
    missing+=("volatility3")
  fi

  if [ "${#missing[@]}" -eq 0 ]; then
    ok "All required tools are installed."
    return 0
  fi

  log "Installing missing tool(s): ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq || true
    for tool in "${missing[@]}"; do
      apt-get install -y "$tool" >/dev/null 2>&1 \
        || warn "Could not install $tool - related steps will be skipped."
    done
  else
    warn "apt-get not available. Install manually: ${missing[*]}"
  fi
}

# Requirement 1.4 - carve with different carvers.
carve() {
  log "Carving artifacts..."

  if command -v foremost >/dev/null 2>&1; then
    foremost -q -i "$TARGET" -o "$OUTDIR/carved/foremost" >/dev/null 2>&1 \
      || warn "Foremost finished with warnings."
    ok "Foremost complete."
  else
    warn "Foremost not installed - skipped."
  fi

  if command -v binwalk >/dev/null 2>&1; then
    binwalk -e -q -C "$OUTDIR/carved/binwalk" "$TARGET" > "$OUTDIR/carved/binwalk/binwalk_scan.txt" 2>&1 \
      || warn "Binwalk finished with warnings."
    ok "Binwalk complete."
  else
    warn "Binwalk not installed - skipped."
  fi

  if command -v bulk_extractor >/dev/null 2>&1; then
    bulk_extractor -q -o "$OUTDIR/carved/bulk_extractor" "$TARGET" >/dev/null 2>&1 \
      || warn "Bulk Extractor finished with warnings."
    ok "Bulk Extractor complete."
  else
    warn "Bulk Extractor not installed - skipped."
  fi

  CARVED_COUNT="$(find "$OUTDIR/carved" -type f | wc -l)"
  ok "Carved files: $CARVED_COUNT"
}

# Requirement 1.6 - find recovered network traffic and show its size.
get_network() {
  log "Looking for recovered network traffic..."
  # Collect packet captures produced by the carvers or Bulk Extractor.
  find "$OUTDIR/carved" -type f \( -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.cap' \) \
    -exec cp -n {} "$OUTDIR/network/" \; 2>/dev/null
  find "$OUTDIR/carved" -type f -name 'packets.pcap' \
    -exec cp -n {} "$OUTDIR/network/" \; 2>/dev/null

  local count
  count="$(find "$OUTDIR/network" -type f | wc -l)"
  if [ "$count" -gt 0 ]; then
    NETWORK_SIZE="$(du -ch "$OUTDIR"/network/* 2>/dev/null | tail -n 1 | awk '{print $1}')"
    ok "Recovered $count network capture file(s), total size: $NETWORK_SIZE"
  else
    NETWORK_SIZE="0"
    warn "No network capture files were recovered."
  fi

  # Domain / URL intelligence recovered by Bulk Extractor (useful for triage).
  for feed in domain url email; do
    [ -f "$OUTDIR/carved/bulk_extractor/${feed}.txt" ] \
      && cp -n "$OUTDIR/carved/bulk_extractor/${feed}.txt" "$OUTDIR/network/${feed}_feed.txt"
  done
}

# Requirement 1.7 - find human-readable data (exe files, passwords, usernames).
get_readable() {
  log "Extracting readable strings..."
  strings "$TARGET" > "$OUTDIR/readable/strings.txt" 2>/dev/null
  grep -i "\.exe"             "$OUTDIR/readable/strings.txt" | sort -u > "$OUTDIR/readable/exe.txt"
  grep -iE "pass|pwd"          "$OUTDIR/readable/strings.txt" | sort -u > "$OUTDIR/readable/passwords.txt"
  grep -iE "user|login|admin"  "$OUTDIR/readable/strings.txt" | sort -u > "$OUTDIR/readable/usernames.txt"
  STRINGS_COUNT="$(wc -l < "$OUTDIR/readable/strings.txt")"
  ok "Strings: $STRINGS_COUNT | exe: $(wc -l < "$OUTDIR/readable/exe.txt") | password-related: $(wc -l < "$OUTDIR/readable/passwords.txt") | username-related: $(wc -l < "$OUTDIR/readable/usernames.txt")"
}

# Detect which Volatility version is available.
detect_volatility() {
  if command -v volatility >/dev/null 2>&1; then
    VOL="volatility"; VOLVER=2
  elif command -v vol >/dev/null 2>&1; then
    VOL="vol"; VOLVER=3
  elif [ -x /usr/local/bin/vol ]; then
    VOL="/usr/local/bin/vol"; VOLVER=3
  else
    VOL=""; VOLVER=0
  fi
}

# Requirements 2.1-2.5 - memory analysis with Volatility.
memory() {
  detect_volatility
  if [ "$VOLVER" -eq 0 ]; then
    warn "Volatility not found - memory analysis skipped."
    echo "Volatility not available." > "$OUTDIR/memory/memory_status.txt"
    return 0
  fi
  log "Running memory analysis with Volatility $VOLVER..."
  local m="$OUTDIR/memory"

  if [ "$VOLVER" -eq 3 ]; then
    # 2.1 / 2.2 - Volatility 3 detects the OS by itself.
    $VOL -q -f "$TARGET" windows.info    > "$m/imageinfo.txt"   2>&1
    # 2.3 - running processes
    $VOL -q -f "$TARGET" windows.pslist  > "$m/processes.txt"   2>&1
    # 2.4 - network connections
    $VOL -q -f "$TARGET" windows.netscan > "$m/connections.txt" 2>&1
    # 2.5 - registry information
    $VOL -q -f "$TARGET" windows.registry.hivelist > "$m/hivelist.txt" 2>&1
    $VOL -q -f "$TARGET" windows.hashdump          > "$m/hashdump.txt" 2>&1
  else
    # Volatility 2 needs a profile; pick the first suggested profile.
    $VOL -f "$TARGET" imageinfo > "$m/imageinfo.txt" 2>&1
    local profile
    profile="$(grep -i 'Suggested Profile' "$m/imageinfo.txt" | head -n1 | sed 's/.*: *//' | cut -d, -f1 | tr -d ' ')"
    if [ -z "$profile" ]; then
      warn "No Volatility profile detected - the image may not be a supported memory dump."
      echo "No profile detected." > "$m/memory_status.txt"
      return 0
    fi
    log "Detected profile: $profile"
    $VOL -f "$TARGET" --profile="$profile" pslist   > "$m/processes.txt"   2>&1
    $VOL -f "$TARGET" --profile="$profile" connscan > "$m/connections.txt" 2>&1
    $VOL -f "$TARGET" --profile="$profile" netscan  >> "$m/connections.txt" 2>&1
    $VOL -f "$TARGET" --profile="$profile" hivelist > "$m/hivelist.txt"    2>&1
    $VOL -f "$TARGET" --profile="$profile" hashdump > "$m/hashdump.txt"    2>&1
  fi

  if grep -qiE "windows|NTBuildLab|Suggested Profile|Win" "$m/imageinfo.txt"; then
    ok "Image is analyzable in Volatility. Results saved in $m/"
  else
    warn "Volatility could not identify a Windows memory image (it may be a disk image)."
  fi
}

# Requirements 3.1-3.2 - display general statistics and save the report.
report() {
  local elapsed=$(( $(date +%s) - START_TIME ))
  local r="$OUTDIR/report.txt"
  {
    echo "ANALYZER - Forensic Triage Report"
    echo "Student: Itay Azulay (s19) | Unit: TMagen773645 | Program: NX212"
    echo "Generated: $(date)"
    echo "==============================================================="
    echo "Evidence file        : $TARGET"
    echo "Evidence size        : $(du -h "$TARGET" | awk '{print $1}')"
    echo "---------------------------------------------------------------"
    echo "Evidence hashes"
    cat "$OUTDIR/hashes/evidence_hashes.txt"
    echo "---------------------------------------------------------------"
    echo "General statistics"
    echo "  Carved files       : $CARVED_COUNT"
    echo "  Network traffic    : $NETWORK_SIZE"
    echo "  Readable strings   : $STRINGS_COUNT"
    echo "  Volatility version : ${VOLVER:-0}"
    echo "  Runtime (seconds)  : $elapsed"
    echo "---------------------------------------------------------------"
    if [ -s "$OUTDIR/memory/imageinfo.txt" ]; then
      echo "Memory profile / OS (excerpt)"
      head -n 15 "$OUTDIR/memory/imageinfo.txt"
      echo "---------------------------------------------------------------"
    fi
    echo "Output contents"
    ( cd "$OUTDIR" && find . -maxdepth 2 -type d | sort )
    echo "==============================================================="
    echo "Note: automated results are leads, not conclusions. Review manually."
  } > "$r"

  echo
  # 3.1 - display general statistics on screen.
  sed -n '1,20p' "$r"
  echo
  ok "Report saved to $r"
}

# Requirement 3.3 - zip the extracted files and the report.
zip_all() {
  local archive="${OUTDIR}.zip"
  if command -v zip >/dev/null 2>&1; then
    zip -qr "$archive" "$OUTDIR" && ok "Archive created: $archive ($(du -h "$archive" | awk '{print $1}'))"
  else
    tar -czf "${OUTDIR}.tar.gz" "$OUTDIR" && ok "zip not available - created ${OUTDIR}.tar.gz instead."
  fi
}

# Entry point - runs every stage in order.
main() {
  START_TIME="$(date +%s)"
  echo "==============================================================="
  echo " ANALYZER - Automated Windows Forensics Triage (NX212)"
  echo " Student: Itay Azulay (s19) | Unit: TMagen773645"
  echo " Educational / defensive use only"
  echo "==============================================================="
  check_root
  get_file "${1:-}"
  make_dirs
  install_tools
  carve
  get_network
  get_readable
  memory
  report
  zip_all
  ok "Triage complete in $(( $(date +%s) - START_TIME )) seconds."
}

main "$@"
