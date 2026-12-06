import os
import re
import socket
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

REQUIRED_PACKAGES = [
    "requests",
    "beautifulsoup4",
    "dnspython",
]


def install_dependencies() -> None:
    """Install required third-party packages if they are not already available."""
    import_map = {
        "requests": "requests",
        "beautifulsoup4": "bs4",
        "dnspython": "dns",
    }
    missing = []
    for pkg_name, mod_name in import_map.items():
        try:
            __import__(mod_name)
        except ImportError:
            missing.append(pkg_name)

    if missing:
        print(f"[*] Installing missing dependencies: {', '.join(missing)}")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", *missing])


install_dependencies()

import dns.resolver  # noqa: E402
import requests  # noqa: E402
from bs4 import BeautifulSoup, Comment  # noqa: E402

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )
}
TIMEOUT = 10


class ReconReport:
    """Collects structured sections and writes them to Information_Gathered.txt."""

    def __init__(self, target_url: str) -> None:
        self.target_url = target_url
        self.sections: list[tuple[str, list[str]]] = []

    def add_section(self, step_num: int, title: str, lines: list[str]) -> None:
        header = f"Step {step_num:02d}: {title}"
        self.sections.append((header, lines if lines else ["No findings recorded."]))

    def save(self, filename: str = "Information_Gathered.txt") -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        output_lines = [
            "=" * 78,
            "WEBSITE INFORMATION GATHERING REPORT",
            f"Target URL : {self.target_url}",
            f"Generated  : {timestamp}",
            "=" * 78,
            "",
        ]
        for header, lines in self.sections:
            output_lines.append("-" * 78)
            output_lines.append(header)
            output_lines.append("-" * 78)
            for line in lines:
                output_lines.append(line)
            output_lines.append("")

        with open(filename, "w", encoding="utf-8") as fh:
            fh.write("\n".join(output_lines))
        return os.path.abspath(filename)


def normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Target URL cannot be empty.")
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = "https://" + cleaned
    parsed = urlparse(cleaned)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {raw_url}")
    return f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path or '/'}"


def safe_get(url: str, *, allow_redirects: bool = True, proxies: dict | None = None):
    return requests.get(
        url,
        headers=DEFAULT_HEADERS,
        timeout=TIMEOUT,
        allow_redirects=allow_redirects,
        proxies=proxies,
    )


def step_01_footprinting(host: str) -> list[str]:
    """1. Perform website footprinting (DNS, reverse DNS, IP resolution)."""
    lines = []
    ips: list[str] = []

    try:
        addr_info = socket.getaddrinfo(host, None)
        ips = sorted({item[4][0] for item in addr_info if item[4]})
        lines.append(f"Resolved IP Addresses: {', '.join(ips) if ips else 'None'}")
    except socket.gaierror as exc:
        lines.append(f"Address resolution failed: {exc}")

    for ip in ips[:5]:
        try:
            rev_name, _, _ = socket.gethostbyaddr(ip)
            lines.append(f"Reverse DNS ({ip}): {rev_name}")
        except socket.herror:
            lines.append(f"Reverse DNS ({ip}): Not found")

    record_types = ["A", "AAAA", "NS", "MX", "TXT", "CNAME"]
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(host, rtype, lifetime=5)
            vals = [rdata.to_text() for rdata in answers]
            lines.append(f"DNS {rtype}: {' | '.join(vals)}")
        except Exception:
            lines.append(f"DNS {rtype}: No records or query timed out")

    return lines


def step_02_enumeration(base_url: str) -> tuple[list[str], requests.Response | None]:
    """2. Perform website enumeration (robots.txt, security.txt, HTTP reachability)."""
    lines = []
    main_resp = None

    try:
        main_resp = safe_get(base_url, allow_redirects=True)
        lines.append(f"Initial Target: {base_url}")
        lines.append(f"Final URL After Redirects: {main_resp.url}")
        lines.append(f"HTTP Status Code: {main_resp.status_code}")
        lines.append(f"Redirect Chain Count: {len(main_resp.history)}")
    except requests.RequestException as exc:
        lines.append(f"Primary GET request failed: {exc}")

    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    aux_paths = ["/robots.txt", "/.well-known/security.txt", "/security.txt", "/humans.txt"]
    for path in aux_paths:
        target = urljoin(root, path)
        try:
            resp = safe_get(target, allow_redirects=True)
            if resp.status_code == 200 and resp.text.strip():
                preview = " // ".join(line.strip() for line in resp.text.splitlines()[:12] if line.strip())
                lines.append(f"[200] {path}: {preview[:300]}")
            else:
                lines.append(f"[{resp.status_code}] {path}")
        except requests.RequestException as exc:
            lines.append(f"[ERR] {path}: {exc}")

    return lines, main_resp


def step_03_html_analysis(resp: requests.Response | None) -> tuple[list[str], BeautifulSoup | None]:
    """3. Analyze the HTML source code."""
    if resp is None or not resp.text:
        return ["No HTML response available to analyze."], None

    html = resp.text
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else "N/A"
    scripts = soup.find_all("script")
    stylesheets = soup.find_all("link", rel=lambda v: v and "stylesheet" in v)
    forms = soup.find_all("form")
    iframes = soup.find_all("iframe")
    comments = [c.strip() for c in soup.find_all(string=lambda text: isinstance(text, Comment)) if c.strip()]

    lines = [
        f"HTML Byte Length: {len(html.encode('utf-8'))} bytes",
        f"Total Line Count: {len(html.splitlines())}",
        f"Document Title: {title}",
        f"Script Tags: {len(scripts)} | Stylesheets: {len(stylesheets)} | Forms: {len(forms)} | Iframes: {len(iframes)}",
        f"HTML Comments Found: {len(comments)}",
    ]
    for comment in comments[:10]:
        lines.append(f"  Comment: {comment[:140]}")

    return lines, soup


def step_04_browser_processing(resp: requests.Response | None, soup: BeautifulSoup | None) -> list[str]:
    """4. Check HTTP/HTML processing by the browser (charset, doctype, CSP, X-Frame-Options, etc.)."""
    if resp is None:
        return ["No HTTP response available to evaluate browser processing."]

    headers = {k.lower(): v for k, v in resp.headers.items()}
    doctype = "Present" if re.search(r"<!doctype\s+html", resp.text[:300], re.IGNORECASE) else "Missing or non-standard"
    meta_charset = None
    if soup:
        meta_tag = soup.find("meta", attrs={"charset": True})
        if meta_tag:
            meta_charset = meta_tag.get("charset")
        else:
            equiv = soup.find("meta", attrs={"http-equiv": re.compile("content-type", re.I)})
            if equiv and equiv.get("content"):
                meta_charset = equiv.get("content")

    security_headers = [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",
        "referrer-policy",
        "permissions-policy",
    ]
    lines = [
        f"Content-Type Header: {headers.get('content-type', 'Not set')}",
        f"Requests Apparent Encoding: {resp.apparent_encoding}",
        f"HTML DOCTYPE: {doctype}",
        f"HTML Meta Charset / Content-Type: {meta_charset or 'Not explicitly declared'}",
    ]
    for sh in security_headers:
        lines.append(f"Header [{sh}]: {headers.get(sh, 'Not present')}")

    return lines


def step_05_server_technologies(resp: requests.Response | None, soup: BeautifulSoup | None) -> list[str]:
    """5. Identify server-side technologies."""
    techs: set[str] = set()
    lines = []

    if resp is not None:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        for h_key in ["server", "x-powered-by", "x-aspnet-version", "x-generator", "via"]:
            if h_key in headers:
                lines.append(f"Header {h_key}: {headers[h_key]}")
                techs.add(f"{h_key}: {headers[h_key]}")

        body_lower = resp.text.lower()
        signatures = {
            "WordPress": ["/wp-content/", "/wp-includes/"],
            "Drupal": ["/sites/default/files", "drupal.js"],
            "Joomla": ["/media/system/js/", "com_content"],
            "Next.js": ["__next_data__", "/_next/static/"],
            "Nuxt": ["__nuxt__", "/_nuxt/"],
            "React": ["data-reactroot", "react-dom"],
            "Angular": ["ng-version", "ng-app"],
            "Vue.js": ["data-v-", "vue.runtime"],
            "Laravel": ["laravel_session", "csrf-token"],
            "Django": ["csrftoken", "django"],
            "Shopify": ["cdn.shopify.com", "shopify-section"],
        }
        for name, markers in signatures.items():
            if any(m in body_lower for m in markers):
                techs.add(name)

    if soup:
        gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
        if gen and gen.get("content"):
            techs.add(f"Meta Generator: {gen.get('content')}")

    lines.append(f"Detected Signatures ({len(techs)}): {', '.join(sorted(techs)) if techs else 'None detected'}")
    return lines


def step_06_crawl_mirror(start_url: str, max_pages: int = 25) -> tuple[list[str], set[str], set[str]]:
    """6. Mirror and crawl the website (within same origin) to identify files, directories, and folders."""
    parsed_root = urlparse(start_url)
    origin_host = parsed_root.netloc.lower()
    visited: set[str] = set()
    queue: list[str] = [start_url]
    discovered_files: set[str] = set()
    discovered_dirs: set[str] = set()

    while queue and len(visited) < max_pages:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)

        p_curr = urlparse(current)
        if p_curr.path and p_curr.path != "/":
            dir_part = p_curr.path.rsplit("/", 1)[0] + "/"
            discovered_dirs.add(dir_part)
            if not current.endswith("/"):
                discovered_files.add(p_curr.path)

        try:
            resp = safe_get(current, allow_redirects=True)
        except requests.RequestException:
            continue

        content_type = resp.headers.get("Content-Type", "").lower()
        if "text/html" not in content_type:
            continue

        soup = BeautifulSoup(resp.text, "html.parser")
        for tag, attr in [("a", "href"), ("link", "href"), ("script", "src"), ("img", "src")]:
            for el in soup.find_all(tag):
                raw_link = el.get(attr)
                if not raw_link or raw_link.startswith(("mailto:", "tel:", "javascript:", "#")):
                    continue
                abs_url = urljoin(resp.url, raw_link).split("#", 1)[0]
                p_link = urlparse(abs_url)
                if p_link.netloc.lower() != origin_host:
                    continue

                if p_link.path:
                    if "." in p_link.path.rsplit("/", 1)[-1]:
                        discovered_files.add(p_link.path)
                    d_part = p_link.path.rsplit("/", 1)[0] + "/"
                    discovered_dirs.add(d_part)

                if abs_url not in visited and abs_url not in queue:
                    ext = os.path.splitext(p_link.path)[1].lower()
                    if ext in ("", ".html", ".htm", ".php", ".asp", ".aspx"):
                        queue.append(abs_url)

    lines = [
        f"Pages Crawled (capped at {max_pages}): {len(visited)}",
        f"Directories Identified ({len(discovered_dirs)}): {', '.join(sorted(discovered_dirs)[:25]) or 'None'}",
        f"Files/Endpoints Identified ({len(discovered_files)}): {', '.join(sorted(discovered_files)[:35]) or 'None'}",
    ]
    return lines, discovered_dirs, discovered_files


def step_07_sitemap(base_url: str) -> list[str]:
    """7. Identify the sitemap (from robots.txt and common sitemap paths)."""
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    sitemap_urls: set[str] = {urljoin(root, "/sitemap.xml"), urljoin(root, "/sitemap_index.xml")}

    try:
        robots_resp = safe_get(urljoin(root, "/robots.txt"), allow_redirects=True)
        if robots_resp.status_code == 200:
            for line in robots_resp.text.splitlines():
                if line.lower().startswith("sitemap:"):
                    sm_url = line.split(":", 1)[1].strip()
                    if sm_url:
                        sitemap_urls.add(sm_url)
    except requests.RequestException:
        pass

    lines = []
    found_locs: list[str] = []
    for sm_url in sorted(sitemap_urls):
        try:
            resp = safe_get(sm_url, allow_redirects=True)
            if resp.status_code == 200 and ("xml" in resp.headers.get("Content-Type", "").lower() or "<urlset" in resp.text.lower() or "<sitemapindex" in resp.text.lower()):
                lines.append(f"Found Sitemap: {sm_url} ({len(resp.text)} bytes)")
                locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text, re.IGNORECASE)
                found_locs.extend(locs[:20])
            else:
                lines.append(f"Checked {sm_url}: HTTP {resp.status_code}")
        except requests.RequestException as exc:
            lines.append(f"Checked {sm_url}: Error ({exc})")

    if found_locs:
        lines.append(f"Sample Sitemap URLs ({len(found_locs)} shown): {', '.join(found_locs[:15])}")
    return lines


def step_08_common_wordlist(resp: requests.Response | None, soup: BeautifulSoup | None) -> list[str]:
    """8. Extract a common word list from visible text and attributes."""
    if resp is None or not resp.text:
        return ["No content available to build a word list."]

    text_source = soup.get_text(" ", strip=True) if soup else resp.text
    tokens = re.findall(r"[a-zA-Z]{3,24}", text_source.lower())
    stopwords = {
        "the", "and", "for", "are", "but", "not", "you", "all", "can", "her",
        "was", "one", "our", "out", "day", "get", "has", "him", "his", "how",
        "man", "new", "now", "old", "see", "two", "way", "who", "boy", "did",
        "its", "let", "put", "say", "she", "too", "use", "with", "that", "this",
        "from", "they", "will", "have", "more", "when", "your", "what", "about",
    }
    filtered = [t for t in tokens if t not in stopwords]
    counts = Counter(filtered)
    top_words = [f"{word} ({cnt})" for word, cnt in counts.most_common(40)]

    return [
        f"Total Filtered Words: {len(filtered)} | Unique Words: {len(counts)}",
        f"Top Common Words: {', '.join(top_words) if top_words else 'None'}",
    ]


def step_09_metadata_hidden_info(resp: requests.Response | None, soup: BeautifulSoup | None) -> list[str]:
    """9. Extract metadata and hidden information (meta tags, hidden inputs, emails, endpoints)."""
    if resp is None or not resp.text:
        return ["No response data available for metadata extraction."]

    lines = []
    if soup:
        metas = soup.find_all("meta")
        meta_entries = []
        for m in metas:
            key = m.get("name") or m.get("property") or m.get("http-equiv")
            val = m.get("content")
            if key and val:
                meta_entries.append(f"{key}={val[:80]}")
        lines.append(f"Meta Tags ({len(meta_entries)}): {' | '.join(meta_entries[:15]) or 'None'}")

        hidden_inputs = soup.find_all("input", attrs={"type": re.compile("^hidden$", re.I)})
        hidden_names = [f"{inp.get('name') or inp.get('id') or 'unnamed'}={inp.get('value', '')}" for inp in hidden_inputs]
        lines.append(f"Hidden Form Inputs ({len(hidden_inputs)}): {', '.join(hidden_names[:15]) or 'None'}")

    emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", resp.text)))
    lines.append(f"Email Addresses Found ({len(emails)}): {', '.join(emails[:15]) or 'None'}")

    api_paths = sorted(set(re.findall(r"""["'](/api/[a-zA-Z0-9_./-]{1,60}|/graphql|/wp-json/[a-zA-Z0-9_./-]{1,60})["']""", resp.text)))
    lines.append(f"Referenced API/Endpoint Paths ({len(api_paths)}): {', '.join(api_paths[:15]) or 'None'}")

    return lines


def step_10_waf_detection(base_url: str, resp: requests.Response | None) -> list[str]:
    """10. Test whether the Target Website is Protected using a Web Application Firewall (WAF)."""
    waf_signatures = {
        "Cloudflare": ["cf-ray", "__cfduid", "cloudflare"],
        "AWS WAF": ["x-amzn-waf-action", "x-amz-cf-id", "awselb"],
        "Akamai": ["akamai", "x-akamai-transformed", "akamaighost"],
        "Imperva / Incapsula": ["x-iinfo", "incap_ses", "visid_incap"],
        "F5 BIG-IP ASM": ["x-cnection", "bigipserver", "ts01"],
        "Sucuri": ["x-sucuri-id", "x-sucuri-cache", "sucuri"],
        "Barracuda": ["barra_counter_session", "barracuda"],
    }
    detected: set[str] = set()
    header_blob = ""
    body_blob = ""

    if resp is not None:
        header_blob = "\n".join(f"{k.lower()}: {v.lower()}" for k, v in resp.headers.items())
        body_blob = resp.text[:4000].lower()

    # Benign probe with a harmless query parameter to observe WAF/edge behavior
    probe_url = f"{base_url}{'&' if '?' in base_url else '?'}check_param=test_probe"
    try:
        probe_resp = safe_get(probe_url, allow_redirects=True)
        header_blob += "\n" + "\n".join(f"{k.lower()}: {v.lower()}" for k, v in probe_resp.headers.items())
        body_blob += "\n" + probe_resp.text[:4000].lower()
        probe_status = str(probe_resp.status_code)
    except requests.RequestException as exc:
        probe_status = f"Error ({exc})"

    for waf_name, markers in waf_signatures.items():
        if any(m in header_blob or m in body_blob for m in markers):
            detected.add(waf_name)

    return [
        f"Probe Status Code: {probe_status}",
        f"WAF Indicators Detected: {', '.join(sorted(detected)) if detected else 'No obvious WAF signature found'}",
    ]


def step_11_load_balancer_detection(resp: requests.Response | None, host: str) -> list[str]:
    """11. Test whether the Target Website is Protected using Load Balancers."""
    lb_headers = [
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "via",
        "x-load-balancer",
        "x-lb",
        "x-envoy-upstream-service-time",
        "x-varnish",
        "x-cache",
        "x-served-by",
        "x-amz-cf-pop",
        "cf-ray",
    ]
    found_headers = []
    if resp is not None:
        h_map = {k.lower(): v for k, v in resp.headers.items()}
        for h in lb_headers:
            if h in h_map:
                found_headers.append(f"{h}: {h_map[h]}")

    ip_count = 0
    try:
        ip_count = len({item[4][0] for item in socket.getaddrinfo(host, None) if item[4]})
    except socket.gaierror:
        pass

    likely_lb = bool(found_headers) or ip_count > 1
    return [
        f"Distinct Resolved IPs: {ip_count}",
        f"Load Balancer / Edge Headers Found ({len(found_headers)}): {' | '.join(found_headers) if found_headers else 'None'}",
        f"Assessment: {'Load balancer or edge proxy indicators present' if likely_lb else 'No clear load balancer indicators from headers/DNS'}",
    ]


def step_12_http_service_discovery(host: str) -> list[str]:
    """12. Perform HTTP service discovery across common HTTP/HTTPS ports."""
    common_ports = [80, 443, 8080, 8443, 8000, 8888]
    lines = []

    for port in common_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        try:
            res = sock.connect_ex((host, port))
            if res == 0:
                scheme = "https" if port in (443, 8443) else "http"
                try:
                    probe = requests.get(f"{scheme}://{host}:{port}", headers=DEFAULT_HEADERS, timeout=4, allow_redirects=False)
                    srv = probe.headers.get("Server", "Unknown")
                    lines.append(f"Port {port} ({scheme.upper()}): OPEN | HTTP {probe.status_code} | Server: {srv}")
                except requests.RequestException:
                    lines.append(f"Port {port} ({scheme.upper()}): OPEN | Non-HTTP or TLS/handshake response")
            else:
                lines.append(f"Port {port}: Closed or filtered")
        except OSError as exc:
            lines.append(f"Port {port}: Error ({exc})")
        finally:
            sock.close()

    return lines


def step_13_banner_grabbing(host: str, base_url: str, resp: requests.Response | None) -> list[str]:
    """13. Perform banner grabbing via raw TCP/HTTP response headers."""
    lines = []
    if resp is not None:
        lines.append(f"HTTP Status Line: {resp.status_code} {resp.reason}")
        for k, v in resp.headers.items():
            lines.append(f"  {k}: {v}")

    parsed = urlparse(base_url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "http":
        try:
            with socket.create_connection((host, port), timeout=4) as s:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
                s.sendall(req)
                raw = s.recv(1024).decode("utf-8", errors="replace")
                first_lines = " | ".join(raw.splitlines()[:5])
                lines.append(f"Raw TCP Banner ({host}:{port}): {first_lines[:260]}")
        except OSError as exc:
            lines.append(f"Raw TCP Banner ({host}:{port}): Unavailable ({exc})")
    else:
        lines.append(f"Raw TCP Banner: Skipped raw plaintext grab on HTTPS port {port} (headers captured above)")

    return lines


def step_14_enumerate_directories(base_url: str, crawled_dirs: set[str]) -> list[str]:
    """14. Enumerate common web server directories (lightweight, rate-safe check)."""
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    common_dirs = [
        "/admin", "/login", "/dashboard", "/api", "/assets", "/static",
        "/images", "/img", "/js", "/css", "/backup", "/config", "/docs", "/test",
    ]
    candidates = sorted(set(common_dirs) | {d for d in crawled_dirs if d != "/"})
    lines = []

    for path in candidates[:25]:
        norm_path = path if path.startswith("/") else "/" + path
        url = urljoin(root, norm_path)
        try:
            resp = requests.head(url, headers=DEFAULT_HEADERS, timeout=5, allow_redirects=False)
            if resp.status_code in (200, 204, 301, 302, 307, 308, 401, 403):
                loc = resp.headers.get("Location", "")
                extra = f" -> {loc}" if loc else ""
                lines.append(f"[{resp.status_code}] {norm_path}{extra}")
            else:
                lines.append(f"[{resp.status_code}] {norm_path}")
        except requests.RequestException as exc:
            lines.append(f"[ERR] {norm_path}: {exc}")

    return lines


def step_15_test_proxy_functionality(base_url: str) -> list[str]:
    """15. Test for proxy functionality (open proxy check and proxy headers)."""
    lines = []
    parsed = urlparse(base_url)
    host = parsed.hostname or parsed.netloc
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Check if the target itself acts as an open HTTP forward proxy
    try:
        proxy_cfg = {"http": f"http://{host}:{port}", "https": f"http://{host}:{port}"}
        resp = safe_get("http://example.com/", allow_redirects=False, proxies=proxy_cfg)
        lines.append(f"Open Forward Proxy Test: Responded with HTTP {resp.status_code} (verify manually if open proxy)")
    except requests.RequestException:
        lines.append("Open Forward Proxy Test: Target does not act as an open HTTP forward proxy (expected)")

    # Check proxy-related headers on a standard request to the target
    proxy_headers = {
        **DEFAULT_HEADERS,
        "X-Forwarded-For": "127.0.0.1",
        "X-Forwarded-Host": host,
        "Via": "1.1 recon-check",
    }
    try:
        h_resp = requests.get(base_url, headers=proxy_headers, timeout=TIMEOUT, allow_redirects=True)
        reflected = [
            f"{k}: {v}"
            for k, v in h_resp.headers.items()
            if any(token in k.lower() for token in ("proxy", "via", "forwarded", "cache"))
        ]
        lines.append(f"Proxy/Cache Headers Returned: {', '.join(reflected) if reflected else 'None'}")
    except requests.RequestException as exc:
        lines.append(f"Proxy Header Check Error: {exc}")

    return lines


def main() -> None:
    raw_input_url = input("Enter target website URL: ").strip()
    try:
        target_url = normalize_url(raw_input_url)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    parsed = urlparse(target_url)
    host = parsed.hostname or parsed.netloc
    report = ReconReport(target_url)

    print(f"[*] Starting sequential information gathering on {target_url} ...")

    # 1. Footprinting
    report.add_section(1, "Website Footprinting", step_01_footprinting(host))

    # 2. Enumeration
    enum_lines, main_resp = step_02_enumeration(target_url)
    report.add_section(2, "Website Enumeration", enum_lines)

    # 3. HTML Source Code Analysis
    html_lines, soup = step_03_html_analysis(main_resp)
    report.add_section(3, "HTML Source Code Analysis", html_lines)

    # 4. Browser HTTP/HTML Processing
    report.add_section(4, "Browser HTTP/HTML Processing", step_04_browser_processing(main_resp, soup))

    # 5. Server-Side Technologies
    report.add_section(5, "Server-Side Technologies", step_05_server_technologies(main_resp, soup))

    # 6. Mirror and Crawl
    crawl_lines, crawled_dirs, _ = step_06_crawl_mirror(target_url)
    report.add_section(6, "Website Mirror and Crawl", crawl_lines)

    # 7. Sitemap Identification
    report.add_section(7, "Sitemap Identification", step_07_sitemap(target_url))

    # 8. Common Word List Extraction
    report.add_section(8, "Common Word List Extraction", step_08_common_wordlist(main_resp, soup))

    # 9. Metadata and Hidden Information
    report.add_section(9, "Metadata and Hidden Information", step_09_metadata_hidden_info(main_resp, soup))

    # 10. WAF Detection
    report.add_section(10, "Web Application Firewall (WAF) Detection", step_10_waf_detection(target_url, main_resp))

    # 11. Load Balancer Detection
    report.add_section(11, "Load Balancer Detection", step_11_load_balancer_detection(main_resp, host))

    # 12. HTTP Service Discovery
    report.add_section(12, "HTTP Service Discovery", step_12_http_service_discovery(host))

    # 13. Banner Grabbing
    report.add_section(13, "Banner Grabbing", step_13_banner_grabbing(host, target_url, main_resp))

    # 14. Web Server Directory Enumeration
    report.add_section(14, "Web Server Directory Enumeration", step_14_enumerate_directories(target_url, crawled_dirs))

    # 15. Proxy Functionality Test
    report.add_section(15, "Proxy Functionality Test", step_15_test_proxy_functionality(target_url))

    saved_path = report.save("Information_Gathered.txt")
    print(f"[+] Completed all 15 steps. Report saved to: {saved_path}")


if __name__ == "__main__":
    main()