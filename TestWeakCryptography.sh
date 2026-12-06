#!/usr/bin/env bash
set -u

if [ "$#" -lt 1 ]; then
  read -r -p "Enter target URL or host (e.g., https://www.luxurytreats.com): " RAW_TARGET
else
  RAW_TARGET="$1"
fi

if [ -z "${RAW_TARGET}" ]; then
  echo "Error: Target is required." >&2
  exit 1
fi

if [[ ! "${RAW_TARGET}" =~ ^https?:// ]]; then
  TARGET_URL="https://${RAW_TARGET}"
else
  TARGET_URL="${RAW_TARGET}"
fi

HOST="$(echo "${TARGET_URL}" | sed -E 's#^https?://([^/:]+).*#\1#')"
PORT="$(echo "${TARGET_URL}" | sed -nE 's#^https?://[^/:]+:([0-9]+).*#\1#p')"
PORT="${PORT:-443}"
OUTPUT_FILE="${OUTPUT_FILE:-tls_encoding_audit.txt}"

install_pkg_if_missing() {
  local cmd_name="$1"
  local pkg_name="$2"

  if command -v "${cmd_name}" >/dev/null 2>&1; then
    return 0
  fi

  echo "[*] '${cmd_name}' not found. Attempting to install '${pkg_name}'..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y -qq "${pkg_name}" >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y -q "${pkg_name}" >/dev/null 2>&1 || true
  elif command -v apk >/dev/null 2>&1; then
    sudo apk add -q "${pkg_name}" >/dev/null 2>&1 || true
  elif command -v brew >/dev/null 2>&1; then
    brew install -q "${pkg_name}" >/dev/null 2>&1 || true
  fi
}

install_pkg_if_missing "curl" "curl"
install_pkg_if_missing "openssl" "openssl"
install_pkg_if_missing "nmap" "nmap"
install_pkg_if_missing "python3" "python3"

if command -v python3 >/dev/null 2>&1; then
  python3 -c "import bs4" 2>/dev/null || {
    echo "[*] Installing Python library 'beautifulsoup4'..."
    python3 -m pip install --quiet beautifulsoup4 2>/dev/null || true
  }
fi

{
  echo "========================================================================"
  echo "TRANSPORT LAYER SECURITY, CIPHER & ENCODING AUDIT REPORT"
  echo "Target URL : ${TARGET_URL}"
  echo "Host:Port  : ${HOST}:${PORT}"
  echo "Generated  : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  echo "========================================================================"
  echo ""

  echo "------------------------------------------------------------------------"
  echo "1. INSUFFICIENT TRANSPORT LAYER SECURITY (TLS / HTTPS / HSTS)"
  echo "------------------------------------------------------------------------"
  if command -v curl >/dev/null 2>&1; then
    echo "[+] HTTP-to-HTTPS Redirect & Response Headers:"
    curl -s -I -L --max-time 10 "${TARGET_URL}" | tr -d '\r' || echo "Unable to fetch HTTP headers."
    echo ""
    echo "[+] HSTS & Cookie Security Flag Check:"
    curl -s -i -L --max-time 10 "${TARGET_URL}" | tr -d '\r' | awk '
      BEGIN { found_hsts=0; found_cookie=0 }
      tolower($0) ~ /^strict-transport-security:/ { print "  HSTS: " $0; found_hsts=1 }
      tolower($0) ~ /^set-cookie:/ {
        found_cookie=1
        line=$0
        secure=(tolower(line) ~ /;\s*secure/ ? "Yes" : "No")
        httponly=(tolower(line) ~ /;\s*httponly/ ? "Yes" : "No")
        print "  Cookie -> Secure=" secure ", HttpOnly=" httponly " | " line
      }
      /^$/ && found_hsts==0 { print "  HSTS: Missing Strict-Transport-Security header"; found_hsts=1; exit }
    '
  else
    echo "curl unavailable."
  fi

  echo ""
  if command -v openssl >/dev/null 2>&1; then
    for proto_flag in "-ssl3" "-tls1" "-tls1_1" "-tls1_2" "-tls1_3"; do
      proto_label="${proto_flag#-}"
      if printf "Q\n" | openssl s_client ${proto_flag} -connect "${HOST}:${PORT}" -servername "${HOST}" </dev/null 2>/dev/null | grep -q "Protocol  :"; then
        status_txt="ENABLED"
      elif echo | openssl s_client ${proto_flag} -connect "${HOST}:${PORT}" -servername "${HOST}" 2>/dev/null | grep -q "Cipher is"; then
        status_txt="ENABLED"
      else
        status_txt="Disabled or rejected"
      fi
      echo "  Protocol [${proto_label}]: ${status_txt}"
    done
  else
    echo "openssl unavailable."
  fi
  echo ""

  echo "------------------------------------------------------------------------"
  echo "2. WEAK SSL / TLS CIPHER SUITES"
  echo "------------------------------------------------------------------------"
  if command -v nmap >/dev/null 2>&1; then
    echo "[+] Running Nmap ssl-enum-ciphers script against ${HOST}:${PORT}..."
    nmap --script ssl-enum-ciphers -p "${PORT}" "${HOST}" 2>&1 || true
  elif command -v openssl >/dev/null 2>&1; then
    echo "[+] nmap not available; checking weak/legacy ciphers via OpenSSL..."
    for cipher_group in "NULL:eNULL:aNULL" "EXPORT" "DES:3DES" "RC4" "MD5" "RC2:IDEA:SEED"; do
      matches=$(openssl ciphers -v "${cipher_group}" 2>/dev/null | awk '{print $1}' | head -n 15)
      echo "  Testing group [${cipher_group}]:"
      for c in ${matches}; do
        if echo | openssl s_client -cipher "${c}" -connect "${HOST}:${PORT}" -servername "${HOST}" 2>/dev/null | grep -q "Cipher is ${c}"; then
          echo "    ACCEPTED WEAK CIPHER: ${c}"
        fi
      done
    done
  else
    echo "Neither nmap nor openssl is available for cipher enumeration."
  fi
  echo ""

  echo "------------------------------------------------------------------------"
  echo "3. WEAK ENCODING & OBFUSCATION PATTERNS"
  echo "------------------------------------------------------------------------"
  if command -v curl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    BODY_FILE="$(mktemp)"
    HDR_FILE="$(mktemp)"
    curl -s -L --max-time 12 -D "${HDR_FILE}" "${TARGET_URL}" -o "${BODY_FILE}" || true

    python3 - "${HDR_FILE}" "${BODY_FILE}" <<'PYEOF'
import re
import sys

hdr_path, body_path = sys.argv[1], sys.argv[2]
with open(hdr_path, "r", encoding="utf-8", errors="replace") as f:
    headers = f.read()
with open(body_path, "r", encoding="utf-8", errors="replace") as f:
    body = f.read()

print("[+] Content-Type & Charset Analysis:")
ct_matches = re.findall(r"(?im)^content-type:\s*(.+)$", headers)
print("  HTTP Content-Type:", ", ".join(m.strip() for m in ct_matches) if ct_matches else "Not present")
if re.search(r"(?i)charset\s*=\s*['\"]?(iso-8859-1|latin1|windows-1252|gb2312|shift_jis)", headers + body[:4096]):
    print("  Legacy/narrow character encoding detected (e.g., ISO-8859-1 / Windows-1252).")
else:
    print("  No legacy/narrow charset flagged in headers or early HTML.")

print("[+] Encoding & Obfuscation Indicators in Response:")
checks = [
    ("Base64-like long strings", r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])"),
    ("Hex-encoded sequences (\\x.. or %.. runs)", r"(?:\\x[0-9a-fA-F]{2}){6,}|(?:%[0-9a-fA-F]{2}){6,}"),
    ("Unicode escape sequences (\\uXXXX runs)", r"(?:\\u[0-9a-fA-F]{4}){5,}"),
    ("Dynamic eval / unescape / String.fromCharCode calls", r"\b(?:eval|unescape)\s*\(|String\.fromCharCode\s*\("),
    ("Predictable/weak hash format strings (MD5/SHA1 hex)", r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b"),
]
for label, pattern in checks:
    found = re.findall(pattern, body)
    print(f"  {label}: {len(found)} match(es)")
    for sample in found[:5]:
        print(f"    Sample: {sample[:90]}")

try:
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(body, "html.parser")
    meta_tags = [m.attrs for m in soup.find_all("meta") if any(k in m.attrs for k in ("charset", "http-equiv"))]
    print(f"  HTML <meta> charset/http-equiv tags: {len(meta_tags)}")
    for mt in meta_tags[:5]:
        print(f"    {mt}")
except Exception as exc:
    print(f"  BeautifulSoup check note: {exc}")
PYEOF

    rm -f "${BODY_FILE}" "${HDR_FILE}"
  else
    echo "curl and python3 are required for encoding analysis."
  fi
  echo ""
} | tee "${OUTPUT_FILE}"

echo ""
echo "[+] Report saved to: $(pwd)/${OUTPUT_FILE}"