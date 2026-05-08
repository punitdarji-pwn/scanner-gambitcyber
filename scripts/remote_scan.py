#!/usr/bin/env python3
"""
GambitCyber Remote Target Scanner
Fingerprints any remote target — URL, IP, IP:port, domain — to detect software and versions.
Usage: python remote_scan.py <target> [--output json|summary]

Target formats accepted:
  https://example.com
  http://192.168.1.1:8080
  192.168.1.1:2087
  192.168.1.1
  mysite.com
"""

import ssl
import sys
import re
import json
import socket
import time
import argparse
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from urllib.parse import urlparse, urljoin
from datetime import datetime

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except AttributeError:
    pass


# ── Port-to-software hints ────────────────────────────────────────────────────

PORT_SOFTWARE_MAP = {
    80:    [("http-server", None, "LOW",    "Generic HTTP port")],
    443:   [("https-server", None, "LOW",   "Generic HTTPS port")],
    2082:  [("cpanel", None, "HIGH",        "cPanel HTTP port")],
    2083:  [("cpanel", None, "HIGH",        "cPanel HTTPS port")],
    2086:  [("whm", None, "HIGH",           "WHM HTTP port")],
    2087:  [("whm", None, "HIGH",           "WHM HTTPS port — Web Host Manager")],
    2095:  [("cpanel-webmail", None, "MED", "cPanel Webmail HTTP")],
    2096:  [("cpanel-webmail", None, "MED", "cPanel Webmail HTTPS")],
    3000:  [("nodejs", None, "LOW",         "Common Node.js dev port")],
    3306:  [("mysql", None, "CRITICAL",     "MySQL exposed to network")],
    5432:  [("postgresql", None, "CRITICAL","PostgreSQL exposed to network")],
    5601:  [("kibana", None, "HIGH",        "Kibana dashboard")],
    6379:  [("redis", None, "CRITICAL",     "Redis exposed to network")],
    8080:  [("http-alt", None, "LOW",       "Alternate HTTP / app server")],
    8443:  [("https-alt", None, "LOW",      "Alternate HTTPS / app server")],
    8888:  [("jupyter", None, "HIGH",       "Jupyter Notebook")],
    9200:  [("elasticsearch", None, "HIGH", "Elasticsearch API exposed")],
    27017: [("mongodb", None, "CRITICAL",   "MongoDB exposed to network")],
}

# Common paths that reveal version information
VERSION_PATHS = [
    ("/readme.html",              r"Version\s+(\d+\.\d+[\.\d]*)",       "wordpress"),
    ("/readme.txt",               r"WordPress\s+(\d+\.\d+[\.\d]*)",     "wordpress"),
    ("/wp-login.php",             r"WordPress\s+(\d+\.\d+[\.\d]*)",     "wordpress"),
    ("/CHANGELOG.txt",            r"Drupal\s+(\d+\.\d+[\.\d]*)",        "drupal"),
    ("/core/CHANGELOG.txt",       r"Drupal\s+(\d+\.\d+[\.\d]*)",        "drupal"),
    ("/administrator/manifests/files/joomla.xml", r"<version>([^<]+)",  "joomla"),
    ("/package.json",             r'"version"\s*:\s*"([^"]+)"',          "nodejs-app"),
    ("/actuator/info",            r'"version"\s*:\s*"([^"]+)"',          "spring-boot"),
    ("/version",                  r"(\d+\.\d+[\.\d]*)",                  "generic"),
    ("/api/version",              r"(\d+\.\d+[\.\d]*)",                  "generic-api"),
]

# Header fingerprinting patterns — (header_name, regex, software_name)
HEADER_PATTERNS = [
    ("Server",        r"Apache/(\d+\.\d+[\.\d]*)",        "apache"),
    ("Server",        r"nginx/(\d+\.\d+[\.\d]*)",         "nginx"),
    ("Server",        r"Microsoft-IIS/(\d+\.\d+[\.\d]*)", "iis"),
    ("Server",        r"LiteSpeed/(\d+\.\d+[\.\d]*)",     "litespeed"),
    ("Server",        r"cpsrvd/(\d+\.\d+[\.\d.]*)",       "cpanel"),
    ("Server",        r"Jetty/(\d+\.\d+[\.\d]*)",         "jetty"),
    ("Server",        r"Tomcat/(\d+\.\d+[\.\d]*)",        "tomcat"),
    ("Server",        r"openresty/(\d+\.\d+[\.\d]*)",     "openresty"),
    ("X-Powered-By",  r"PHP/(\d+\.\d+[\.\d]*)",           "php"),
    ("X-Powered-By",  r"ASP\.NET",                         "aspnet"),
    ("X-Powered-By",  r"Express",                          "express"),
    ("X-Powered-By",  r"Phusion Passenger (\d+\.\d+[\.\d]*)","passenger"),
    ("X-Generator",   r"WordPress\s*(\d+\.\d+[\.\d]*)?",  "wordpress"),
    ("X-Drupal-Cache", None,                               "drupal"),
    ("X-Joomla-Token", None,                               "joomla"),
]

# HTML content patterns — (regex, software_name)
HTML_PATTERNS = [
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)', "wordpress"),
    (r'<meta[^>]+content=["\']WordPress\s*([\d.]+)["\'][^>]+name=["\']generator', "wordpress"),
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Drupal\s*([\d.]*)',   "drupal"),
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla[!]?\s*([\d.]*)' ,"joomla"),
    (r'wp-content/themes/[^"\']+\?ver=([\d.]+)',                                  "wordpress"),
    (r'cPanel\s*(?:Web Hosting Control Panel|&amp; WHM)[^<]*?(\d+\.\d+[\d.]*)?', "cpanel"),
    (r'WHM\s*(\d+\.\d+[\d.]*)',                                                   "whm"),
    (r'phpMyAdmin\s*([\d.]+)',                                                     "phpmyadmin"),
    (r'<title>[^<]*cPanel',                                                        "cpanel"),
    (r'<title>[^<]*WHM',                                                           "whm"),
    (r'<title>[^<]*Webmin',                                                        "webmin"),
    (r'content=["\']Magento\s*([\d.]*)',                                           "magento"),
    (r'Nextcloud\s*([\d.]+)',                                                      "nextcloud"),
    (r'ownCloud\s*([\d.]+)',                                                       "owncloud"),
    (r'GitLab\s*([\d.]+)',                                                         "gitlab"),
    (r'Grafana\s*v([\d.]+)',                                                       "grafana"),
    (r'Jenkins\s*ver\.\s*([\d.]+)',                                                "jenkins"),
]


# ── SSL / Network helpers ─────────────────────────────────────────────────────

def get_ssl_context_insecure():
    """SSL context that skips cert verification — used for version detection on self-signed certs."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_url(url: str, timeout: int = 10) -> dict:
    """
    Fetch a URL and return status, headers, and body text.
    Silently handles SSL errors (self-signed certs are common on admin panels).
    """
    result = {"url": url, "status": None, "headers": {}, "body": "", "error": None, "ssl_error": False}
    try:
        req = Request(url, headers={"User-Agent": "Mozilla/5.0 (GambitCyber-Scanner/2.0)"})
        ctx = get_ssl_context_insecure()
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            result["status"] = resp.status
            result["headers"] = dict(resp.headers)
            try:
                result["body"] = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception:
                pass
    except ssl.SSLError as e:
        result["ssl_error"] = True
        result["error"] = str(e)
    except HTTPError as e:
        result["status"] = e.code
        result["headers"] = dict(e.headers)
        try:
            result["body"] = e.read(16384).decode("utf-8", errors="ignore")
        except Exception:
            pass
    except (URLError, socket.timeout, OSError) as e:
        result["error"] = str(e)
    return result


def get_ssl_cert_info(hostname: str, port: int = 443) -> dict:
    """Extract basic info from the TLS certificate."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    # DER fallback
                    return {"protocol": ssock.version(), "self_signed": True}
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return {
                    "protocol": ssock.version(),
                    "cn": subject.get("commonName", ""),
                    "org": subject.get("organizationName", ""),
                    "issuer_cn": issuer.get("commonName", ""),
                    "not_after": cert.get("notAfter", ""),
                    "self_signed": subject == issuer,
                }
    except Exception as e:
        return {"error": str(e)}


def banner_grab(host: str, port: int, timeout: int = 5) -> str:
    """Raw TCP banner grab for non-HTTP services."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\r\n")
            return s.recv(1024).decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


# ── Target normalization ──────────────────────────────────────────────────────

def normalize_target(target: str) -> dict:
    """
    Accept any target format and return normalized components.
    Returns: {scheme, host, port, base_url, display}
    """
    target = target.strip()

    # Already has a scheme
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        scheme = parsed.scheme
        host = parsed.hostname
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        base_url = f"{scheme}://{host}:{port}"
        return {"scheme": scheme, "host": host, "port": port, "base_url": base_url,
                "path": path, "display": target}

    # IP:port or host:port without scheme
    if ":" in target and not target.startswith("["):
        parts = target.rsplit(":", 1)
        try:
            port = int(parts[1])
            host = parts[0]
            # Determine scheme from port
            scheme = "https" if port in (443, 2083, 2087, 8443, 4443) else "http"
            base_url = f"{scheme}://{host}:{port}"
            return {"scheme": scheme, "host": host, "port": port, "base_url": base_url,
                    "path": "/", "display": f"{scheme}://{host}:{port}"}
        except ValueError:
            pass

    # Plain hostname or IP — try HTTPS first, fall back to HTTP
    host = target
    for scheme, port in [("https", 443), ("http", 80)]:
        base_url = f"{scheme}://{host}:{port}"
        return {"scheme": scheme, "host": host, "port": port, "base_url": base_url,
                "path": "/", "display": base_url}

    return {"scheme": "http", "host": target, "port": 80,
            "base_url": f"http://{target}", "path": "/", "display": target}


# ── Fingerprinting functions ──────────────────────────────────────────────────

def fingerprint_from_headers(headers: dict) -> list:
    """Extract software name + version from HTTP response headers."""
    findings = []
    for header_name, pattern, software in HEADER_PATTERNS:
        value = headers.get(header_name, "") or headers.get(header_name.lower(), "")
        if not value:
            continue
        if pattern:
            m = re.search(pattern, value, re.IGNORECASE)
            if m:
                version = m.group(1) if m.lastindex else None
                findings.append({
                    "name": software,
                    "version": version,
                    "source": f"header:{header_name}",
                    "confidence": "HIGH",
                    "raw": value,
                })
        else:
            if value:
                findings.append({
                    "name": software,
                    "version": None,
                    "source": f"header:{header_name}",
                    "confidence": "MEDIUM",
                    "raw": value,
                })
    return findings


def fingerprint_from_html(html: str, url: str) -> list:
    """Extract software name + version from page HTML content."""
    findings = []
    for pattern, software in HTML_PATTERNS:
        m = re.search(pattern, html, re.IGNORECASE)
        if m:
            version = None
            if m.lastindex and m.group(1):
                version = m.group(1).strip()
            findings.append({
                "name": software,
                "version": version or None,
                "source": f"html:{url}",
                "confidence": "HIGH" if version else "MEDIUM",
                "raw": m.group(0)[:80],
            })
    return findings


def probe_version_paths(base_url: str) -> list:
    """Check well-known paths that reveal version information."""
    findings = []
    for path, pattern, software in VERSION_PATHS:
        url = base_url.rstrip("/") + path
        r = fetch_url(url, timeout=6)
        if r["status"] in (200, 301, 302) and r["body"]:
            m = re.search(pattern, r["body"], re.IGNORECASE)
            if m:
                version = m.group(1) if m.lastindex else None
                findings.append({
                    "name": software,
                    "version": version,
                    "source": f"path:{path}",
                    "confidence": "HIGH",
                    "raw": m.group(0)[:80] if m else "",
                })
    return findings


def get_port_hints(port: int) -> list:
    """Return software hints based on port number alone."""
    hints = PORT_SOFTWARE_MAP.get(port, [])
    return [
        {"name": name, "version": version, "source": f"port:{port}",
         "confidence": conf, "raw": note}
        for name, version, conf, note in hints
    ]


# ── Security observation flags ────────────────────────────────────────────────

def security_observations(target: dict, headers: dict, ssl_info: dict, findings: list) -> list:
    """
    Flag security observations independent of specific CVEs:
    exposed admin ports, self-signed certs, missing headers, etc.
    """
    observations = []
    port = target["port"]

    # Admin ports exposed to internet
    if port in (2086, 2087, 8888, 9200, 6379, 27017, 3306, 5432):
        observations.append({
            "type": "EXPOSED_ADMIN_PORT",
            "severity": "HIGH",
            "message": f"Port {port} ({PORT_SOFTWARE_MAP.get(port, [['?']])[0][0]}) is accessible — restrict to trusted IPs only",
        })

    # Self-signed certificate
    if ssl_info.get("self_signed"):
        observations.append({
            "type": "SELF_SIGNED_CERT",
            "severity": "MEDIUM",
            "message": "Self-signed TLS certificate — clients cannot verify identity; consider a CA-signed cert",
        })

    # Missing security headers
    security_headers = ["X-Frame-Options", "X-Content-Type-Options",
                        "Content-Security-Policy", "Strict-Transport-Security"]
    for h in security_headers:
        if not headers.get(h) and not headers.get(h.lower()):
            observations.append({
                "type": "MISSING_HEADER",
                "severity": "LOW",
                "message": f"Missing security header: {h}",
            })

    # Server version disclosure
    server = headers.get("Server", "")
    if re.search(r"\d+\.\d+", server):
        observations.append({
            "type": "VERSION_DISCLOSURE",
            "severity": "LOW",
            "message": f"Server header reveals version: {server}",
        })

    return observations


# ── Main scan orchestrator ────────────────────────────────────────────────────

def scan_remote_target(target_str: str) -> dict:
    """
    Full remote fingerprint: headers + HTML + version paths + port hints + SSL.
    Returns a structured inventory suitable for CVE matching.
    """
    target = normalize_target(target_str)
    base_url = target["base_url"]
    result = {
        "target": target_str,
        "normalized": base_url,
        "host": target["host"],
        "port": target["port"],
        "timestamp": datetime.now().isoformat(),
        "reachable": False,
        "detected_software": [],
        "security_observations": [],
        "ssl_info": {},
        "response_headers": {},
        "methods_used": [],
        "errors": [],
    }

    # SSL info if HTTPS
    if target["scheme"] == "https":
        print(f"  [TLS]   Checking certificate on {target['host']}:{target['port']}...")
        result["ssl_info"] = get_ssl_cert_info(target["host"], target["port"])
        result["methods_used"].append("ssl_cert")

    # Fetch main page
    main_url = base_url + target["path"]
    print(f"  [HTTP]  Fetching {main_url}...")
    resp = fetch_url(main_url)

    if resp["error"] and not resp["status"]:
        result["errors"].append(f"Main page unreachable: {resp['error']}")
        # Try alternate scheme
        alt_scheme = "http" if target["scheme"] == "https" else "https"
        alt_url = f"{alt_scheme}://{target['host']}:{target['port']}/"
        print(f"  [HTTP]  Retrying with {alt_scheme}...")
        resp = fetch_url(alt_url)

    if resp["status"]:
        result["reachable"] = True
        result["response_headers"] = resp["headers"]

        # Header fingerprinting
        header_findings = fingerprint_from_headers(resp["headers"])
        result["detected_software"].extend(header_findings)
        if header_findings:
            result["methods_used"].append("response_headers")

        # HTML fingerprinting
        if resp["body"]:
            html_findings = fingerprint_from_html(resp["body"], main_url)
            result["detected_software"].extend(html_findings)
            if html_findings:
                result["methods_used"].append("html_content")

    # Port-based hints (always add, even if unreachable — port itself is informative)
    port_hints = get_port_hints(target["port"])
    # Only add if not already detected with more confidence
    existing_names = {s["name"] for s in result["detected_software"]}
    for hint in port_hints:
        if hint["name"] not in existing_names:
            result["detected_software"].append(hint)
    if port_hints:
        result["methods_used"].append("port_heuristic")

    # Probe version paths (only if main page was reachable)
    if result["reachable"]:
        print(f"  [PATHS] Probing version disclosure paths...")
        path_findings = probe_version_paths(base_url)
        result["detected_software"].extend(path_findings)
        if path_findings:
            result["methods_used"].append("version_paths")

    # Security observations
    result["security_observations"] = security_observations(
        target, result["response_headers"], result["ssl_info"], result["detected_software"]
    )

    # Deduplicate — keep highest confidence per software name
    seen = {}
    for s in result["detected_software"]:
        name = s["name"]
        if name not in seen:
            seen[name] = s
        else:
            # Prefer entries with a version over those without
            if s.get("version") and not seen[name].get("version"):
                seen[name] = s
            # Prefer HIGH confidence over MEDIUM/LOW
            conf_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
            if conf_rank.get(s["confidence"], 0) > conf_rank.get(seen[name]["confidence"], 0):
                seen[name] = s
    result["detected_software"] = list(seen.values())

    return result


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="GambitCyber Remote Target Scanner")
    parser.add_argument("target", help="Target: URL, IP, IP:port, or domain")
    parser.add_argument("--output", choices=["json", "summary"], default="summary")
    args = parser.parse_args()

    print(f"\n{'='*66}")
    print(f"  GambitCyber Remote Scanner")
    print(f"  Target : {args.target}")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*66}\n")

    result = scan_remote_target(args.target)

    if args.output == "json":
        print(json.dumps(result, indent=2))
        return

    # Summary output
    if not result["reachable"]:
        print(f"  STATUS  : UNREACHABLE")
        for e in result["errors"]:
            print(f"  Error   : {e}")
    else:
        print(f"  STATUS  : Reachable (methods: {', '.join(result['methods_used'])})")

    if result["ssl_info"]:
        ssl = result["ssl_info"]
        self_signed = ssl.get("self_signed", False)
        print(f"  TLS     : {ssl.get('protocol', '?')} | "
              f"CN={ssl.get('cn', '?')} | "
              f"{'SELF-SIGNED' if self_signed else 'CA-signed'}")

    print(f"\n  Detected Software:")
    if result["detected_software"]:
        for s in result["detected_software"]:
            ver = f"v{s['version']}" if s.get("version") else "(version unknown)"
            print(f"    [{s['confidence']:6}] {s['name']:20} {ver:15}  via {s['source']}")
    else:
        print(f"    No software detected")

    if result["security_observations"]:
        print(f"\n  Security Observations:")
        for o in result["security_observations"]:
            print(f"    [{o['severity']:8}] {o['message']}")

    print(f"\n  Tip: pipe to cve_lookup.py --target {args.target} --cve CVE-XXXX-XXXXX")
    print(f"{'='*66}\n")


if __name__ == "__main__":
    main()
