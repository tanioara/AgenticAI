"""
security/scanner.py
-------------------
Deterministic, PASSIVE web-security posture scanner (blue-team / defensive).

It performs only non-intrusive checks that a site owner or an authorised tester
may safely run: reading HTTP security headers, inspecting the TLS certificate,
checking cookie flags, spotting version disclosure, and looking for a few
well-known publicly-reachable paths. It does NOT fuzz, brute-force, exploit,
send payloads, or generate meaningful load.

`scan(url)` is a generator that yields finding dicts as each check completes,
so the UI can stream them live:

    {
      "id":       "hsts",
      "category": "headers" | "transport" | "tls" | "cookies" | "disclosure" | "exposure" | "target",
      "check":    "Strict-Transport-Security",
      "status":   "pass" | "warn" | "fail" | "info",
      "title":    "...",
      "detail":   "...",
      "evidence": "...",
    }
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Iterator
from urllib.parse import urlparse

import httpx

TIMEOUT = 6.0
UA = "AgenticCTF-Sentinel/1.0 (+defensive-posture-scan)"


def _normalize(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw


def _finding(id, category, check, status, title, detail, evidence="") -> dict:
    return {
        "id": id, "category": category, "check": check, "status": status,
        "title": title, "detail": detail, "evidence": str(evidence)[:400],
    }


# ── Security header specification ─────────────────────────────────────────────
# name -> (finding id, human title, status if missing, advice detail)
_HEADER_SPEC = [
    ("strict-transport-security", "hsts", "HTTP Strict Transport Security", "fail",
     "Forces browsers to use HTTPS; missing header allows SSL-stripping downgrade attacks."),
    ("content-security-policy", "csp", "Content Security Policy", "fail",
     "The strongest defence against XSS and data-injection; absent means no script allow-listing."),
    ("x-frame-options", "xfo", "X-Frame-Options", "warn",
     "Prevents clickjacking by disallowing the page inside frames (or use CSP frame-ancestors)."),
    ("x-content-type-options", "xcto", "X-Content-Type-Options", "warn",
     "Should be 'nosniff' to stop MIME-type sniffing that can turn uploads into scripts."),
    ("referrer-policy", "refpol", "Referrer-Policy", "warn",
     "Controls how much URL data leaks to third parties via the Referer header."),
    ("permissions-policy", "permpol", "Permissions-Policy", "info",
     "Restricts powerful browser features (camera, geolocation, etc.)."),
]


def scan(raw_url: str) -> Iterator[dict]:
    url = _normalize(raw_url)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    scheme = parsed.scheme
    port = parsed.port or (443 if scheme == "https" else 80)

    if not host:
        yield _finding("target", "target", "Target", "fail",
                       "Invalid URL", "Could not parse a hostname from the input.", raw_url)
        return

    # ── resolve IP ────────────────────────────────────────────────────────
    try:
        ip = socket.gethostbyname(host)
    except OSError as e:
        yield _finding("target", "target", "Target", "fail",
                       f"DNS resolution failed for {host}", str(e), host)
        return

    # ── main request ──────────────────────────────────────────────────────
    resp = None
    try:
        with httpx.Client(
            timeout=TIMEOUT, follow_redirects=True, verify=False,
            headers={"User-Agent": UA},
        ) as client:
            resp = client.get(url)
    except Exception as e:  # noqa: BLE001 — surface any transport error to the UI
        yield _finding("target", "target", "Target", "fail",
                       f"Could not connect to {host}", str(e), url)
        return

    final = str(resp.url)
    server = resp.headers.get("server", "")
    yield _finding("target", "target", "Target", "info",
                   f"{host} ({ip})",
                   f"Final URL {final} · HTTP {resp.status_code}"
                   + (f" · server: {server}" if server else ""),
                   final)

    headers = {k.lower(): v for k, v in resp.headers.items()}

    # ── HTTPS enforcement / redirect ──────────────────────────────────────
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                          verify=False, headers={"User-Agent": UA}) as c:
            http_resp = c.get(f"http://{host}/")
        loc = http_resp.headers.get("location", "")
        if http_resp.status_code in (301, 302, 307, 308) and loc.startswith("https"):
            yield _finding("https-redirect", "transport", "HTTP→HTTPS redirect", "pass",
                           "Plain HTTP redirects to HTTPS", f"{http_resp.status_code} → {loc}", loc)
        elif http_resp.status_code < 400:
            yield _finding("https-redirect", "transport", "HTTP→HTTPS redirect", "fail",
                           "Site is served over plaintext HTTP without redirect",
                           "Traffic can be intercepted or downgraded.", http_resp.status_code)
    except Exception:
        yield _finding("https-redirect", "transport", "HTTP→HTTPS redirect", "info",
                       "Plain HTTP not reachable", "Port 80 refused or filtered (often fine).")

    # ── TLS certificate ───────────────────────────────────────────────────
    if scheme == "https":
        yield from _tls_check(host, port)

    # ── security headers ──────────────────────────────────────────────────
    for name, fid, title, miss_status, advice in _HEADER_SPEC:
        if name in headers:
            val = headers[name]
            # clickjacking can also be covered by CSP frame-ancestors
            yield _finding(fid, "headers", title, "pass",
                           f"{title} is set", advice, val)
        elif name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
            yield _finding(fid, "headers", title, "pass",
                           "Clickjacking covered by CSP frame-ancestors", advice,
                           headers.get("content-security-policy", "")[:120])
        else:
            yield _finding(fid, "headers", title, miss_status,
                           f"{title} is missing", advice, "(header absent)")

    # ── information / version disclosure ──────────────────────────────────
    disclosed = []
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if h in headers and any(ch.isdigit() for ch in headers[h]):
            disclosed.append(f"{h}: {headers[h]}")
    if disclosed:
        yield _finding("disclosure", "disclosure", "Version disclosure", "warn",
                       "Software versions exposed in headers",
                       "Version banners let attackers match known CVEs quickly.",
                       "; ".join(disclosed))
    else:
        yield _finding("disclosure", "disclosure", "Version disclosure", "pass",
                       "No obvious version banners", "Server/framework versions are not advertised.")

    # ── cookie flags ──────────────────────────────────────────────────────
    set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    if set_cookies:
        weak = []
        for ck in set_cookies:
            low = ck.lower()
            name = ck.split("=", 1)[0].strip()
            missing = [f for f, tok in (("Secure", "secure"), ("HttpOnly", "httponly"),
                                        ("SameSite", "samesite")) if tok not in low]
            if missing:
                weak.append(f"{name} (missing {', '.join(missing)})")
        if weak:
            yield _finding("cookies", "cookies", "Cookie security flags", "fail",
                           "Cookies missing protective flags",
                           "Secure/HttpOnly/SameSite reduce theft via MITM, XSS, and CSRF.",
                           "; ".join(weak))
        else:
            yield _finding("cookies", "cookies", "Cookie security flags", "pass",
                           "All cookies use Secure, HttpOnly and SameSite", "",
                           f"{len(set_cookies)} cookie(s)")

    # ── exposed sensitive paths (benign GETs of well-known URLs) ──────────
    yield from _exposure_checks(url)

    # ── DNS & Mail security posture check ─────────────────────────────────
    yield from _dns_checks(host)


def _tls_check(host: str, port: int) -> Iterator[dict]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
    except ssl.SSLCertVerificationError as e:
        yield _finding("tls-cert", "tls", "TLS certificate", "fail",
                       "Certificate failed validation", str(e), host)
        return
    except Exception as e:  # noqa: BLE001
        yield _finding("tls-cert", "tls", "TLS certificate", "warn",
                       "Could not complete TLS handshake", str(e), host)
        return

    # protocol version
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        yield _finding("tls-version", "tls", "TLS protocol version", "fail",
                       f"Weak protocol negotiated: {proto}",
                       "TLS 1.0/1.1 are deprecated and vulnerable; require TLS 1.2+.", proto)
    else:
        yield _finding("tls-version", "tls", "TLS protocol version", "pass",
                       f"Modern protocol: {proto}", "", proto)

    # expiry
    not_after = cert.get("notAfter")
    if not_after:
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "?")
            if days < 0:
                st, title = "fail", "Certificate has EXPIRED"
            elif days < 15:
                st, title = "fail", f"Certificate expires in {days} days"
            elif days < 30:
                st, title = "warn", f"Certificate expires in {days} days"
            else:
                st, title = "pass", f"Certificate valid for {days} more days"
            yield _finding("tls-expiry", "tls", "Certificate validity", st, title,
                           f"Issued by {issuer}.", f"expires {not_after}")
        except ValueError:
            pass


_EXPOSED_PATHS = [
    ("/.git/HEAD", "exposed .git repository", "ref:", "fail",
     "A readable .git directory can leak your entire source code and secrets."),
    ("/.env", "exposed .env file", "=", "fail",
     "Environment files usually contain database passwords and API keys."),
    ("/.well-known/security.txt", "security.txt", "", "info",
     "A security.txt gives researchers a way to report vulnerabilities responsibly."),
    ("/robots.txt", "robots.txt", "", "info",
     "Robots.txt tells crawlers which paths not to index; sometimes reveals admin/sensitive folders."),
    ("/sitemap.xml", "sitemap.xml", "<?xml", "info",
     "A sitemap lists public pages of a website, indicating structure."),
    ("/backup.zip", "exposed backup file", "", "fail",
     "Exposed site backups can contain source code, databases, or sensitive configs."),
]


def _exposure_checks(url: str) -> Iterator[dict]:
    base = url.rstrip("/")
    try:
        client = httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                              verify=False, headers={"User-Agent": UA})
    except Exception:
        return
    with client:
        for path, label, marker, bad_status, advice in _EXPOSED_PATHS:
            try:
                r = client.get(base + path)
            except Exception:
                continue
            body = r.text[:200] if r.status_code == 200 else ""
            present = r.status_code == 200 and (marker == "" or marker in body)
            if path == "/.well-known/security.txt":
                if present:
                    yield _finding("securitytxt", "exposure", "security.txt", "pass",
                                   "security.txt is published", advice, base + path)
                else:
                    yield _finding("securitytxt", "exposure", "security.txt", "info",
                                   "No security.txt found", advice, base + path)
            elif path == "/robots.txt":
                if present:
                    yield _finding("robotstxt", "exposure", "robots.txt", "pass",
                                   "robots.txt is published", advice, base + path)
                else:
                    yield _finding("robotstxt", "exposure", "robots.txt", "info",
                                   "No robots.txt found", advice, base + path)
            elif path == "/sitemap.xml":
                if present:
                    yield _finding("sitemapxml", "exposure", "sitemap.xml", "pass",
                                   "sitemap.xml is published", advice, base + path)
                else:
                    yield _finding("sitemapxml", "exposure", "sitemap.xml", "info",
                                   "No sitemap.xml found", advice, base + path)
            elif present:
                yield _finding(path, "exposure", label, bad_status,
                               f"Publicly readable: {path}", advice, base + path)


def _dns_checks(host: str) -> Iterator[dict]:
    # Query MX, SPF, DMARC
    headers = {"accept": "application/dns-json"}
    has_mx = False
    mx_records = []
    
    # 1. MX Check
    try:
        with httpx.Client(timeout=TIMEOUT, headers=headers) as client:
            r = client.get(f"https://cloudflare-dns.com/dns-query?name={host}&type=MX")
            if r.status_code == 200:
                data = r.json()
                for ans in data.get("Answer", []):
                    if ans.get("type") == 15: # MX
                        mx_records.append(ans.get("data"))
                        has_mx = True
    except Exception:
        pass
        
    if has_mx:
        yield _finding("dns-mx", "target", "MX Records", "pass",
                       "Mail servers configured",
                       f"Identified mail exchange servers: {', '.join(mx_records)}",
                       ", ".join(mx_records))
    else:
        yield _finding("dns-mx", "target", "MX Records", "info",
                       "No MX records found",
                       "Domain does not advertise mail servers.",
                       "(no records)")
                       
    # 2. SPF Check
    spf_record = None
    try:
        with httpx.Client(timeout=TIMEOUT, headers=headers) as client:
            r = client.get(f"https://cloudflare-dns.com/dns-query?name={host}&type=TXT")
            if r.status_code == 200:
                data = r.json()
                for ans in data.get("Answer", []):
                    if ans.get("type") == 16: # TXT
                        val = ans.get("data", "").strip('"')
                        if val.startswith("v=spf1"):
                            spf_record = val
                            break
    except Exception:
        pass
        
    if spf_record:
        yield _finding("spf", "target", "SPF Record", "pass",
                       "SPF record is set",
                       "Prevents email spoofing by authorizing outbound mail servers.",
                       spf_record)
    else:
        status = "fail" if has_mx else "warn"
        yield _finding("spf", "target", "SPF Record", status,
                       "SPF record is missing",
                       "Missing SPF record allows malicious actors to send spoofed emails claiming to be from your domain.",
                       "(no record)")

    # 3. DMARC Check
    dmarc_record = None
    try:
        with httpx.Client(timeout=TIMEOUT, headers=headers) as client:
            r = client.get(f"https://cloudflare-dns.com/dns-query?name=_dmarc.{host}&type=TXT")
            if r.status_code == 200:
                data = r.json()
                for ans in data.get("Answer", []):
                    if ans.get("type") == 16: # TXT
                        val = ans.get("data", "").strip('"')
                        if val.startswith("v=DMARC1"):
                            dmarc_record = val
                            break
    except Exception:
        pass

    if dmarc_record:
        yield _finding("dmarc", "target", "DMARC Record", "pass",
                       "DMARC record is set",
                       "Instructs receiving mail servers how to handle emails that fail SPF/DKIM checks.",
                       dmarc_record)
    else:
        status = "fail" if has_mx else "warn"
        yield _finding("dmarc", "target", "DMARC Record", status,
                       "DMARC record is missing",
                       "Without DMARC, receiving servers cannot enforce SPF/DKIM validation policies.",
                       "(no record)")
