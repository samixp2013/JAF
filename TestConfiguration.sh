#!/usr/bin/env bash
set -u

if [ "$#" -lt 1 ]; then
  read -r -p "Enter target URL (e.g., https://www.luxurytreats.com): " TARGET
else
  TARGET="$1"
fi

if [ -z "${TARGET}" ]; then
  echo "Error: Target URL is required." >&2
  exit 1
fi

if [[ ! "${TARGET}" =~ ^https?:// ]]; then
  TARGET="https://${TARGET}"
fi

WORDLIST="${WORDLIST:-}"
if [ -z "${WORDLIST}" ]; then
  for candidate in \
    "/usr/share/wordlists/dirb/common.txt" \
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt" \
    "/usr/share/seclists/Discovery/Web-Content/common.txt"
  do
    if [ -f "${candidate}" ]; then
      WORDLIST="${candidate}"
      break
    fi
  done
fi

print_section() {
  local title="$1"
  echo ""
  echo "========================================================================"
  echo "${title}"
  echo "========================================================================"
}

print_section "1. PLATFORM CONFIGURATION AUDIT (NIKTO)"
if command -v nikto >/dev/null 2>&1; then
  # Tuning categories: 0=File Upload, 1=Interesting File, 2=Misconfiguration/Default File,
  # 3=Information Disclosure, 4=Injection, 5=Remote File Retrieval, 6=Denial of Service,
  # 7=Remote File Retrieval, 8=Command Execution, 9=SQL Injection, a=Authentication Bypass,
  # b=Software Identification, c=Remote Source Inclusion, x=Reverse Tuning Options
  nikto -h "${TARGET}" -Tuning 2,b -maxtime 180s -nointeractive
else
  echo "Nikto is not installed or not in PATH. Install with: sudo apt install nikto"
fi

print_section "2. SENSITIVE INFORMATION BY FILE EXTENSION (NIKTO)"
if command -v nikto >/dev/null 2>&1; then
  nikto -h "${TARGET}" -Tuning 1,3 -maxtime 180s -nointeractive
else
  echo "Nikto is not installed or not in PATH. Install with: sudo apt install nikto"
fi

print_section "3. OLD BACKUPS AND UNREFERENCED FILES (GOBUSTER)"
if command -v gobuster >/dev/null 2>&1; then
  if [ -z "${WORDLIST}" ] || [ ! -f "${WORDLIST}" ]; then
    echo "No wordlist found. Set WORDLIST=/path/to/wordlist.txt and run again."
  else
    echo "Using wordlist: ${WORDLIST}"
    gobuster dir \
      -u "${TARGET}" \
      -w "${WORDLIST}" \
      -x bak,old,zip,tar,tar.gz,gz,7z,rar,swp,save,tmp,log,sql,conf,config,env,orig \
      -s 200,204,301,302,307,401,403 \
      --no-error \
      -q
  fi
else
  echo "Gobuster is not installed or not in PATH. Install with: sudo apt install gobuster"
fi