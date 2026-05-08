#!/usr/bin/env python3
"""
GambitCyber CVE Lookup — Universal (local + remote + system + network)
Usage:
  Local path:     python cve_lookup.py <project_path> [--cve CVE-XXXX-XXXXX]
  Remote target:  python cve_lookup.py --target https://1.2.3.4:2087 --cve CVE-XXXX-XXXXX
  Remote general: python cve_lookup.py --target example.com
  Windows/Linux:  python cve_lookup.py --system --cve CVE-XXXX-XXXXX
  Network device: python cve_lookup.py --network 192.168.1.1 --cve CVE-XXXX-XXXXX
"""

import os
import sys
import json
import re
import argparse
import subprocess
import time
from pathlib import Path
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from urllib.parse import quote

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except AttributeError:
    pass


# ── NVD / CISA / EPSS / GitHub constants ─────────────────────────────────────

NVD_API        = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
NVD_SEARCH_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API       = "https://api.first.org/data/v1/epss?cve={cve_id}"
EPSS_BATCH_API = "https://api.first.org/data/v1/epss"
GITHUB_REPO_SEARCH = "https://api.github.com/search/repositories?q={query}&sort=stars&order=desc&per_page=5"
GITHUB_CODE_SEARCH = "https://api.github.com/search/code?q={query}&per_page=5"

# NVD analysis statuses that mean full data is not yet available
NVD_PENDING_STATUSES = {"AWAITING_ANALYSIS", "RECEIVED", "UNDERGOING_ANALYSIS"}

# Embedded version patterns for common static JS libraries
STATIC_VERSION_PATTERNS = [
    (r"jQuery(?:\s+JavaScript\s+Library)?\s+v?(\d+\.\d+[\.\d]*)", "jquery"),
    (r"Bootstrap\s+v(\d+\.\d+[\.\d]*)", "bootstrap"),
    (r"lodash\s+(\d+\.\d+[\.\d]*)", "lodash"),
    (r"moment\.js\s+(\d+\.\d+[\.\d]*)", "moment"),
    (r"Angular(?:JS)?\s+v(\d+\.\d+[\.\d]*)", "angular"),
    (r"React\s+v(\d+\.\d+[\.\d]*)", "react"),
    (r"Vue\.js\s+v(\d+\.\d+[\.\d]*)", "vue"),
    (r"underscore\.js\s+(\d+\.\d+[\.\d]*)", "underscore"),
    (r"axios/(\d+\.\d+[\.\d]*)", "axios"),
]

SKIP_DIRS = {'node_modules', '.git', 'dist', 'build', '__pycache__', '.venv', 'venv', '.next'}


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def fetch_json(url: str, timeout: int = 10, retries: int = 3) -> dict:
    """Fetch JSON from url with automatic retry on NVD rate-limit (403/429/503)."""
    headers = {"User-Agent": "GambitCyber-Scanner/1.0"}
    for attempt in range(retries):
        try:
            req = Request(url, headers=headers)
            with urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as e:
            if e.code in (403, 429, 503) and attempt < retries - 1:
                wait = 6 * (attempt + 1)   # 6s, 12s, 18s
                print(f"  [NVD] Rate limited ({e.code}) — waiting {wait}s before retry…",
                      file=sys.stderr)
                time.sleep(wait)
                continue
            return {}
        except (URLError, json.JSONDecodeError, Exception):
            return {}
    return {}


# ── NVD API ───────────────────────────────────────────────────────────────────

def lookup_nvd(cve_id: str) -> dict:
    """
    Fetch CVE details from NVD API 2.0.  Returns structured info or empty dict
    on failure.  For brand-new CVEs (AWAITING_ANALYSIS / UNDERGOING_ANALYSIS)
    NVD may not yet have CVSS scores or CPE configurations — the result dict
    carries nvd_status so callers can display an appropriate warning rather than
    silently treating the record as unknown.
    """
    data = fetch_json(NVD_API.format(cve_id=cve_id))
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {}

    item = vulns[0].get("cve", {})
    nvd_status = item.get("vulnStatus", "UNKNOWN")  # ANALYZED / AWAITING_ANALYSIS / etc.

    result = {
        "id": cve_id,
        "description": "",
        "cvss_score": None,
        "cvss_vector": "",
        "severity": "UNKNOWN",
        "attack_vector": "",
        "attack_complexity": "",
        "privileges_required": "",
        "exploitability_score": None,
        "impact_score": None,
        "cwes": [],
        "affected_cpe": [],
        "published": item.get("published", "")[:10],
        "last_modified": item.get("lastModified", "")[:10],
        "nvd_status": nvd_status,   # expose analysis state to callers
    }

    # Description
    for desc in item.get("descriptions", []):
        if desc.get("lang") == "en":
            result["description"] = desc.get("value", "")
            break

    # CVSS v3 metrics (prefer v31 over v30)
    metrics = item.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            m = entries[0]
            cvss = m.get("cvssData", {})
            result["cvss_score"] = cvss.get("baseScore")
            result["cvss_vector"] = cvss.get("vectorString", "")
            result["severity"] = cvss.get("baseSeverity", m.get("baseSeverity", "UNKNOWN"))
            result["attack_vector"] = cvss.get("attackVector", "")
            result["attack_complexity"] = cvss.get("attackComplexity", "")
            result["privileges_required"] = cvss.get("privilegesRequired", "")
            result["exploitability_score"] = m.get("exploitabilityScore")
            result["impact_score"] = m.get("impactScore")
            break

    # CWE IDs
    for weakness in item.get("weaknesses", []):
        for desc in weakness.get("descriptions", []):
            val = desc.get("value", "")
            if (val.startswith("CWE-") or val == "NVD-CWE-noinfo") and val not in result["cwes"]:
                result["cwes"].append(val)

    # Affected CPE
    for config in item.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable"):
                    result["affected_cpe"].append({
                        "cpe": match.get("criteria", ""),
                        "version_start": match.get("versionStartIncluding", match.get("versionStartExcluding", "")),
                        "version_end": match.get("versionEndExcluding", match.get("versionEndIncluding", "")),
                        "end_inclusive": "versionEndIncluding" in match,
                    })

    # Patch / workaround references (filter to useful tag types)
    USEFUL_TAGS = {"Patch", "Vendor Advisory", "Mitigation", "Workaround",
                   "Third Party Advisory", "Release Notes", "Issue Tracking"}
    result["references"] = []
    for ref in item.get("references", []):
        tags = ref.get("tags", [])
        if not tags or set(tags) & USEFUL_TAGS:
            result["references"].append({
                "url": ref.get("url", ""),
                "tags": tags or ["Reference"],
            })

    return result


# ── CISA KEV ──────────────────────────────────────────────────────────────────

_kev_cache = None

def is_on_kev(cve_id: str) -> bool:
    """Return True if the CVE appears on CISA Known Exploited Vulnerabilities list."""
    global _kev_cache
    if _kev_cache is None:
        data = fetch_json(CISA_KEV_URL, timeout=15)
        _kev_cache = {v.get("cveID", "") for v in data.get("vulnerabilities", [])}
    return cve_id in _kev_cache


# ── EPSS score ────────────────────────────────────────────────────────────────

def fetch_epss(cve_id: str) -> dict:
    """Fetch EPSS exploitation-probability score from FIRST.org."""
    data = fetch_json(EPSS_API.format(cve_id=cve_id), timeout=10)
    entries = data.get("data", [])
    if not entries:
        return {}
    e = entries[0]
    return {
        "probability": float(e.get("epss", 0)),
        "percentile": float(e.get("percentile", 0)),
        "date": e.get("date", ""),
    }


# ── Recent CVE sweep ───────────────────────────────────────────────────────────

def sweep_recent_cves_for_packages(packages: list, days: int = 90,
                                   api_key: str = "") -> list:
    """
    Query NVD for CVEs published in the last `days` days that mention any of
    the detected package names.  This surfaces brand-new CVEs (including 2026
    and beyond) that the user hasn't searched for yet.

    Returns a list of dicts: {cve_id, package, severity, score, published,
                               description, nvd_status}
    """
    from datetime import timedelta

    if not packages:
        return []

    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%dT00:00:00.000")
    today  = datetime.now().strftime("%Y-%m-%dT23:59:59.999")

    found = []
    seen_cves: set = set()

    # Deduplicate package names — use the top-20 most common to avoid hammering NVD
    unique_names = list({p["name"].lower() for p in packages})[:20]

    headers_nvd = {}
    if api_key:
        headers_nvd["apiKey"] = api_key

    for name in unique_names:
        url = (
            f"{NVD_SEARCH_API}?keywordSearch={quote(name)}"
            f"&pubStartDate={cutoff}&pubEndDate={today}"
            f"&resultsPerPage=10&noRejected"
        )
        data = fetch_json(url, timeout=20)
        for item in data.get("vulnerabilities", []):
            cve  = item.get("cve", {})
            cid  = cve.get("id", "")
            if not cid or cid in seen_cves:
                continue
            seen_cves.add(cid)

            desc = next(
                (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                ""
            )
            metrics = cve.get("metrics", {})
            score, severity = None, "UNKNOWN"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                entries = metrics.get(key, [])
                if entries:
                    cvss = entries[0].get("cvssData", {})
                    score    = cvss.get("baseScore")
                    severity = cvss.get("baseSeverity", entries[0].get("baseSeverity", "UNKNOWN"))
                    break

            found.append({
                "cve_id":     cid,
                "package":    name,
                "severity":   severity,
                "score":      score,
                "published":  cve.get("published", "")[:10],
                "nvd_status": cve.get("vulnStatus", "UNKNOWN"),
                "description": desc[:120],
            })
        time.sleep(0.7)   # NVD polite rate-limit

    # Sort: CRITICAL first, then by publication date descending
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    found.sort(key=lambda x: (severity_order.get(x["severity"].upper(), 4),
                               x["published"]), reverse=False)
    found.sort(key=lambda x: x["published"], reverse=True)
    return found


def print_recent_cve_sweep(results: list, days: int) -> None:
    """Print the recent-CVE sweep table."""
    if not results:
        print(f"\n  [Recent CVEs] No new CVEs found in NVD for detected packages"
              f" in the last {days} days.")
        return

    print(f"\n{'='*64}")
    print(f"  RECENT CVE SWEEP — last {days} days  ({len(results)} found)")
    print(f"{'='*64}")
    print(f"  {'CVE ID':<18} {'Sev':<9} {'Score':<6} {'Published':<12} {'Package':<20} Status")
    print(f"  {'─'*17} {'─'*8} {'─'*5} {'─'*11} {'─'*19} {'─'*20}")
    for r in results:
        status_flag = " [PENDING NVD ANALYSIS]" if r["nvd_status"] in NVD_PENDING_STATUSES else ""
        score_str = f"{r['score']:.1f}" if r["score"] is not None else " N/A"
        print(f"  {r['cve_id']:<18} {r['severity']:<9} {score_str:<6}"
              f" {r['published']:<12} {r['package']:<20}{status_flag}")
        if r["description"]:
            print(f"    {r['description']}")
    print(f"{'='*64}")
    print(f"  Run --cve <CVE-ID> against your target to investigate any of the above.")


# ── GitHub PoC / Nuclei template search ──────────────────────────────────────

def _github_headers() -> dict:
    token = os.environ.get("GITHUB_TOKEN", "")
    h = {"User-Agent": "GambitCyber-Scanner/1.0", "Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def search_github_poc(cve_id: str) -> list:
    """Search GitHub for public PoC / exploit repositories for a CVE."""
    query = quote(f"{cve_id} poc OR exploit OR vulnerability")
    url = GITHUB_REPO_SEARCH.format(query=query)
    try:
        req = Request(url, headers=_github_headers())
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except Exception:
        return []
    results = []
    for item in data.get("items", []):
        results.append({
            "name": item.get("full_name", ""),
            "url": item.get("html_url", ""),
            "stars": item.get("stargazers_count", 0),
            "description": (item.get("description") or "")[:80],
        })
    return results


def search_nuclei_template(cve_id: str) -> dict:
    """Check if a Nuclei template exists for the CVE in projectdiscovery/nuclei-templates."""
    query = quote(f"{cve_id} repo:projectdiscovery/nuclei-templates")
    url = GITHUB_CODE_SEARCH.format(query=query)
    try:
        req = Request(url, headers=_github_headers())
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except Exception:
        return {}
    items = data.get("items", [])
    if not items:
        return {"found": False}
    first = items[0]
    return {
        "found": True,
        "path": first.get("path", ""),
        "url": first.get("html_url", ""),
        "total": data.get("total_count", 1),
    }


# ── Exploit-DB search ────────────────────────────────────────────────────────

def search_exploitdb(cve_id: str) -> list:
    """Search Exploit-DB for public exploits for a CVE."""
    cve_num = cve_id.replace("CVE-", "").replace("cve-", "")
    try:
        url = (
            "https://www.exploit-db.com/search"
            f"?draw=1&columns%5B0%5D%5Bdata%5D=date_published"
            f"&columns%5B1%5D%5Bdata%5D=download"
            f"&columns%5B2%5D%5Bdata%5D=application"
            f"&columns%5B3%5D%5Bdata%5D=description"
            f"&start=0&length=5&search%5Bvalue%5D={cve_num}"
        )
        req = Request(url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "application/json, text/javascript, */*",
            "Referer": "https://www.exploit-db.com/",
            "X-Requested-With": "XMLHttpRequest",
        })
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        results = []
        for item in data.get("data", [])[:5]:
            eid = str(item.get("id", ""))
            desc = item.get("description", "")
            if isinstance(desc, dict):
                desc = desc.get("label", "") or str(desc)
            app = item.get("application", {})
            if isinstance(app, dict):
                app = app.get("label", "") or str(app)
            results.append({
                "id": eid,
                "description": str(desc)[:80],
                "app": str(app)[:40],
                "url": f"https://www.exploit-db.com/exploits/{eid}" if eid else "",
                "date": str(item.get("date_published", "")),
            })
        return results
    except Exception:
        return []


# ── PoC skeleton writer ───────────────────────────────────────────────────────

# CWE → safe probe strategy (from poc-methodology.md)
CWE_PROBE_HINTS = {
    "CWE-89":  ("SQL Injection",        "time-based blind: inject `' OR SLEEP(5)-- -`, measure response delta"),
    "CWE-79":  ("Cross-Site Scripting", "reflection canary: inject `\"><xss-canary-{rand}>`, check raw response"),
    "CWE-22":  ("Path Traversal",       "read known file: `....//....//etc/passwd` or `win.ini`"),
    "CWE-918": ("SSRF",                 "DNS-only callback or request to predictable internal endpoint"),
    "CWE-502": ("Insecure Deserialization", "Java URLDNS / sleep gadget chain — no command execution"),
    "CWE-287": ("Authentication Bypass","remove/modify JWT/cookie, access authenticated endpoint"),
    "CWE-94":  ("Code Injection",       "arithmetic canary: `${7*7}` — check response for `49`"),
    "CWE-400": ("DoS / Resource Exhaustion", "single amplified request, measure time vs baseline"),
    "CWE-78":  ("OS Command Injection", "time-based: `; sleep 5 #` / `| timeout 5`"),
    "CWE-611": ("XXE",                  "out-of-band DNS callback via external entity"),
    "CWE-434": ("Unrestricted Upload",  "upload benign .txt with executable extension, check accessible URL"),
    "CWE-352": ("CSRF",                 "forge cross-origin request to state-changing endpoint without token"),
}


def write_poc_skeleton(cve_id: str, cve_info: dict, output_dir: Path) -> Path:
    """
    Write a PoC skeleton (poc.py) based on the CVE's CWE type.
    The skeleton includes all scaffolding; the check_vulnerable() body
    is left with a TODO comment for Claude to fill with CVE-specific logic.
    Returns the path to the written file.
    """
    from datetime import date as _date

    cwes = cve_info.get("cwes", [])
    primary_cwe = cwes[0] if cwes else "CWE-???"
    cwe_name, probe_hint = CWE_PROBE_HINTS.get(primary_cwe, ("Unknown", "research advisory for probe technique"))

    description = cve_info.get("description", "No description available.")[:200]
    published   = cve_info.get("published", "")
    score       = cve_info.get("cvss_score", "N/A")
    vector      = cve_info.get("cvss_vector", "N/A")
    refs        = cve_info.get("references", [])
    ref_urls    = "\n".join(f"    - {r['url']}" for r in refs[:3]) or "    - https://nvd.nist.gov/vuln/detail/" + cve_id

    skeleton = f'''#!/usr/bin/env python3
"""
{cve_id} - {cwe_name}

{description}

CVSS: {score}  Vector: {vector}
CWE : {primary_cwe} ({cwe_name})
Published: {published}

Author: GambitCyber Scanner (auto-generated skeleton)
Date  : {_date.today().isoformat()}
References:
{ref_urls}
    - https://nvd.nist.gov/vuln/detail/{cve_id}

PROBE STRATEGY ({primary_cwe}):
  {probe_hint}

SAFETY: This script is read-only by default. Any write/modify action
requires --confirm. Never destructive without explicit flag.
"""

import argparse
import sys
import time
import urllib.request
import urllib.error
import ssl

# Suppress SSL warnings for self-signed certs
ssl_ctx = ssl.create_default_context()
ssl_ctx.check_hostname = False
ssl_ctx.verify_mode = ssl.CERT_NONE

TIMEOUT = 10


def check_vulnerable(target: str, verbose: bool = False, confirm: bool = False,
                     proxy: str = None) -> dict:
    """
    Check if the target is vulnerable to {cve_id}.

    Returns dict with keys:
        vulnerable (bool), details (str), evidence (dict)
    """
    result = {{"vulnerable": False, "details": "", "evidence": {{}}}}

    try:
        # ── TODO: implement probe ────────────────────────────────────────────
        # Probe strategy: {probe_hint}
        #
        # Steps:
        #   1. Fingerprint the target (version / endpoint detection)
        #   2. Send the benign probe described above
        #   3. Inspect response for vulnerability indicators
        #
        # Example skeleton (HTTP GET):
        #   url = f"{{target}}/vulnerable/endpoint"
        #   req = urllib.request.Request(url)
        #   with urllib.request.urlopen(req, timeout=TIMEOUT, context=ssl_ctx) as resp:
        #       body = resp.read().decode("utf-8", errors="ignore")
        #       headers = dict(resp.headers)
        #   # Evaluate body/headers for vulnerability indicator
        #   if "<indicator>" in body:
        #       result["vulnerable"] = True
        #       result["details"] = "Indicator found — target appears vulnerable"
        #       result["evidence"] = {{"response_snippet": body[:200]}}
        # ────────────────────────────────────────────────────────────────────

        result["details"] = "Probe not yet implemented — fill in check_vulnerable()"

    except urllib.error.URLError as e:
        result["details"] = f"Connection failed: {{e.reason}}"
    except urllib.error.HTTPError as e:
        result["details"] = f"HTTP {{e.code}}: {{e.reason}}"
    except Exception as e:
        result["details"] = f"Error: {{e}}"
        sys.exit(2)

    return result


def main():
    parser = argparse.ArgumentParser(
        description="{cve_id} — {cwe_name} PoC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s https://target.example.com
    %(prog)s https://target.example.com --verbose
    %(prog)s https://target.example.com --confirm
        """
    )
    parser.add_argument("target", help="Target URL or host")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--confirm", action="store_true",
                        help="Allow potentially impactful actions")
    parser.add_argument("--timeout", type=int, default=TIMEOUT)
    parser.add_argument("--proxy", help="HTTP proxy (e.g. http://127.0.0.1:8080)")
    args = parser.parse_args()

    global TIMEOUT
    TIMEOUT = args.timeout

    print(f"[*] {cve_id} PoC — {cwe_name}")
    print(f"[*] Target  : {{args.target}}")
    print(f"[*] CVSS    : {score}")
    print()

    result = check_vulnerable(args.target, verbose=args.verbose,
                               confirm=args.confirm, proxy=args.proxy)

    if result["vulnerable"]:
        print(f"[+] VULNERABLE — {{result['details']}}")
        if args.verbose and result.get("evidence"):
            for k, v in result["evidence"].items():
                print(f"    {{k}}: {{v}}")
        sys.exit(0)
    else:
        print(f"[-] NOT VULNERABLE — {{result['details']}}")
        sys.exit(1)


if __name__ == "__main__":
    main()
'''

    poc_dir = output_dir / "artifacts" / "cve-pocs" / cve_id
    poc_dir.mkdir(parents=True, exist_ok=True)
    poc_file = poc_dir / "poc.py"
    poc_file.write_text(skeleton, encoding="utf-8")
    return poc_file


# ── Composite risk rating ─────────────────────────────────────────────────────

def compute_risk_rating(cve_info: dict, epss: dict, on_kev: bool) -> dict:
    """Combine CVSS score, EPSS probability, and KEV status into an overall risk rating."""
    cvss = cve_info.get("cvss_score") or 0
    prob = epss.get("probability", 0)

    if on_kev:
        rating, note = "CRITICAL", "Confirmed active exploitation (CISA KEV)"
    elif cvss >= 9.0 and prob >= 0.3:
        rating, note = "CRITICAL", f"Critical CVSS ({cvss}) + high EPSS ({prob:.1%})"
    elif (cvss >= 9.0) or (cvss >= 7.0 and prob >= 0.3):
        rating, note = "HIGH", f"CVSS {cvss}, EPSS {prob:.1%}"
    elif cvss >= 7.0 and prob >= 0.1:
        rating, note = "HIGH", f"High CVSS ({cvss}), notable exploitation probability"
    elif cvss >= 7.0:
        rating, note = "MEDIUM-HIGH", f"High CVSS ({cvss}), low exploitation probability so far"
    elif cvss >= 4.0:
        rating, note = "MEDIUM", f"Medium CVSS ({cvss})"
    else:
        rating, note = "LOW", f"Low CVSS ({cvss})"

    return {"rating": rating, "note": note}


# ── Human-in-the-loop exploitation gate ───────────────────────────────────────

def request_exploitation_permission(cve_id: str, target: str,
                                    poc_repos: list, nuclei: dict,
                                    exploitdb: list) -> bool:
    """
    Pause execution and ask the operator for explicit written authorisation
    before any PoC is executed.  Returns True only when the operator types
    the exact word YES (case-insensitive).

    Rationale: discovering a PoC is not the same as being permitted to use it.
    Legal frameworks (CFAA, Computer Misuse Act, local equivalents) require
    explicit scope authorisation for any active exploitation attempt, even in
    a pentest context. This gate ensures the human operator consciously
    approves each exploitation step and that the decision is logged.
    """
    print(f"\n{'!'*64}")
    print(f"  [!] HUMAN INTERVENTION REQUIRED — EXPLOITATION GATE")
    print(f"{'!'*64}")
    print(f"  CVE     : {cve_id}")
    print(f"  Target  : {target}")
    print(f"\n  Proof-of-Concept material located from the following sources:")

    if nuclei.get("found"):
        print(f"    [Nuclei]  {nuclei.get('path', 'N/A')}")
        print(f"              {nuclei.get('url', '')}")
    for e in exploitdb:
        print(f"    [EDB-{e['id']}]  {e['description'][:60]}")
        print(f"              {e['url']}")
    for r in poc_repos:
        print(f"    [GitHub]  {r['name']}")
        print(f"              {r['url']}")

    print(f"\n  WARNING: Executing a PoC against a live target without a signed")
    print(f"  Rules of Engagement (RoE) document may violate the Computer")
    print(f"  Fraud and Abuse Act (CFAA) and equivalent laws in your")
    print(f"  jurisdiction. Only proceed if exploitation of the target below")
    print(f"  is explicitly authorised in writing:")
    print(f"\n    {target}")
    print(f"{'!'*64}")

    try:
        answer = input(
            f"\n  Type YES (all caps) to authorise controlled exploitation of"
            f" {target}\n"
            f"  or press Enter to decline: "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        answer = ""

    if answer == "YES":
        print(f"\n  [✓] Authorisation recorded. Suggested safe test commands:")
        if nuclei.get("found"):
            print(f"\n    # Nuclei — safe, read-only probe (no payload delivery):")
            print(f"    nuclei -t {nuclei['path']} -u {target}")
        for e in exploitdb:
            print(f"\n    # Exploit-DB EDB-{e['id']} — review before running:")
            print(f"    # {e['url']}")
            print(f"    # Download, inspect the code, then execute in a controlled window.")
        for r in poc_repos:
            name_short = r['name'].split('/')[-1]
            print(f"\n    # GitHub PoC — {r['name']}:")
            print(f"    git clone {r['url']} /tmp/{name_short}")
            print(f"    # Read the README and understand the exploit before executing.")
        print(f"\n  Execute only against {target} within your authorised engagement")
        print(f"  window and document every action in your engagement log.")
        return True
    else:
        print(f"\n  [✗] Exploitation testing declined by operator.")
        print(f"  Finding documented for remediation — no PoC executed against {target}.")
        return False


# ── CVE intelligence display block ────────────────────────────────────────────

def print_cve_intel(cve_id: str, cve_info: dict, epss: dict, on_kev: bool,
                    poc_repos: list, nuclei: dict, exploitdb: list,
                    poc_file: Path = None, target: str = "unknown") -> None:
    """Print the enriched CVE intelligence block: risk score, patches, PoC."""
    risk = compute_risk_rating(cve_info, epss, on_kev)

    print(f"\n  {'─'*60}")
    print(f"  CVE INTELLIGENCE — {cve_id}")
    print(f"  {'─'*60}")

    # Warn when NVD has not yet finished analysing this CVE (common for new 2026 CVEs)
    nvd_status = cve_info.get("nvd_status", "")
    if nvd_status in NVD_PENDING_STATUSES:
        print(f"\n  [!] NVD STATUS: {nvd_status}")
        print(f"  This CVE was recently published.  NVD has not yet completed its")
        print(f"  analysis — CVSS scores and CPE affected-version ranges may be")
        print(f"  missing or provisional.  Re-check in 24–72 hours for full data.")
        print(f"  Direct NVD link: https://nvd.nist.gov/vuln/detail/{cve_id}")

    # Risk scores
    print(f"  CVSS Score      : {cve_info.get('cvss_score', 'N/A')} ({cve_info.get('severity', '?')})"
          f"  [{cve_info.get('cvss_vector', '')}]")
    if cve_info.get("exploitability_score") is not None:
        print(f"    Exploitability: {cve_info['exploitability_score']}  "
              f"Impact: {cve_info.get('impact_score', 'N/A')}")
    if epss:
        prob = epss["probability"]
        pct  = epss["percentile"]
        print(f"  EPSS Score      : {prob:.4f}  ({prob:.1%} exploitation probability"
              f" | top {(1-pct)*100:.0f}% of all CVEs)")
    else:
        print(f"  EPSS Score      : unavailable")
    if cve_info.get("cwes"):
        print(f"  CWE             : {', '.join(cve_info['cwes'])}")
    print(f"  CISA KEV        : {'YES — Actively exploited in the wild' if on_kev else 'No'}")
    print(f"  Published       : {cve_info.get('published', 'N/A')}")
    print(f"  Overall Risk    : {risk['rating']}  — {risk['note']}")

    # Patch / workaround references
    refs = cve_info.get("references", [])
    if refs:
        print(f"\n  PATCH / WORKAROUND REFERENCES")
        patch_tags = {"Patch", "Vendor Advisory", "Mitigation", "Workaround"}
        shown = 0
        for r in refs:
            tag_str = ", ".join(r["tags"])
            is_patch = bool(set(r["tags"]) & patch_tags)
            if is_patch or shown < 3:
                marker = "  [PATCH]   " if "Patch" in r["tags"] else \
                         "  [VENDOR]  " if "Vendor Advisory" in r["tags"] else \
                         "  [FIX]     " if "Mitigation" in r["tags"] or "Workaround" in r["tags"] else \
                         "  [REF]     "
                print(f"{marker}{r['url']}")
                if tag_str and tag_str != "Reference":
                    print(f"             tags: {tag_str}")
                shown += 1
            if shown >= 8:
                break
    else:
        print(f"\n  PATCH REFERENCES: Not yet available in NVD")

    # PoC availability — all sources
    print(f"\n  PROOF OF CONCEPT")

    any_poc = False

    if nuclei.get("found"):
        any_poc = True
        count = nuclei.get("total", 1)
        print(f"  [Nuclei]  FOUND ({count} template{'s' if count > 1 else ''})")
        print(f"    Path : {nuclei['path']}")
        print(f"    URL  : {nuclei['url']}")
    else:
        print(f"  [Nuclei]  Not found in projectdiscovery/nuclei-templates")

    if exploitdb:
        any_poc = True
        print(f"  [EDB]     {len(exploitdb)} exploit(s) on Exploit-DB")
        for e in exploitdb:
            print(f"    EDB-{e['id']:>5} {e['date']}  {e['description'][:60]}")
            print(f"             {e['url']}")
    else:
        print(f"  [EDB]     Not found on Exploit-DB")

    if poc_repos:
        any_poc = True
        print(f"  [GitHub]  {len(poc_repos)} public PoC repositor{'y' if len(poc_repos)==1 else 'ies'}")
        for r in poc_repos:
            print(f"    [★{r['stars']:5d}] {r['name']}")
            print(f"             {r['url']}")
            if r["description"]:
                print(f"             {r['description']}")
    else:
        print(f"  [GitHub]  No public PoC repositories found")

    # PoC generation result
    if poc_file and poc_file.exists():
        print(f"\n  [GENERATED] PoC skeleton written (no public exploit found):")
        print(f"    {poc_file}")
        cwes = cve_info.get("cwes", [])
        cwe  = cwes[0] if cwes else "CWE-???"
        hint = CWE_PROBE_HINTS.get(cwe, ("", "research advisory for probe technique"))[1]
        print(f"    CWE strategy : {cwe} — {hint}")
        print(f"    Next step    : Fill in check_vulnerable() per probe strategy above,")
        print(f"                   or run Claude with the skeleton to auto-complete.")
    elif not any_poc:
        print(f"\n  [!] No public PoC found from any source (GitHub / Nuclei / Exploit-DB).")
        print(f"      Skeleton was not written. Run with a target path to generate poc.py.")

    # ── Human exploitation gate ────────────────────────────────────────────────
    # When any PoC source is confirmed, pause and require explicit operator
    # authorisation before the session continues.  This is intentionally
    # non-bypassable at the code level — the operator must type YES every time.
    if any_poc:
        request_exploitation_permission(cve_id, target, poc_repos, nuclei, exploitdb)

    print(f"  {'─'*60}")


# ── Version comparison ────────────────────────────────────────────────────────

def parse_version(v: str) -> tuple:
    """Parse a version string into a comparable tuple of ints."""
    v = re.sub(r"[^0-9.]", "", v or "")
    parts = v.split(".")
    try:
        return tuple(int(p) for p in parts if p)
    except ValueError:
        return ()


def version_in_range(version: str, start: str, end: str, end_inclusive: bool) -> bool:
    """Return True if `version` is inside (start, end) affected range."""
    v = parse_version(version)
    if not v:
        return False
    if start:
        s = parse_version(start)
        if s and v < s:
            return False
    if end:
        e = parse_version(end)
        if e:
            if end_inclusive:
                if v > e:
                    return False
            else:
                if v >= e:
                    return False
    return True


# ── Dependency inventory ──────────────────────────────────────────────────────

def collect_npm_packages(project_path: Path) -> list:
    """Read resolved versions from package-lock.json or package.json."""
    packages = []

    lock = project_path / "package-lock.json"
    if lock.exists():
        try:
            with open(lock) as f:
                data = json.load(f)
            for name, info in data.get("packages", {}).items():
                if name.startswith("node_modules/") and info.get("version"):
                    pkg = name.replace("node_modules/", "")
                    packages.append({"name": pkg, "version": info["version"], "source": "package-lock.json"})
            return packages
        except Exception:
            pass

    pkg = project_path / "package.json"
    if pkg.exists():
        try:
            with open(pkg) as f:
                data = json.load(f)
            for section in ("dependencies", "devDependencies"):
                for name, ver in data.get(section, {}).items():
                    packages.append({"name": name, "version": ver.lstrip("^~>=<"), "source": "package.json"})
        except Exception:
            pass

    return packages


def collect_python_packages(project_path: Path) -> list:
    packages = []
    for fname in ("requirements.txt", "requirements-dev.txt"):
        req = project_path / fname
        if req.exists():
            try:
                with open(req) as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        m = re.match(r"([A-Za-z0-9_\-]+)[=><!]+([0-9][^\s,;]*)", line)
                        if m:
                            packages.append({"name": m.group(1), "version": m.group(2), "source": fname})
                        else:
                            packages.append({"name": line.split("[")[0], "version": "unknown", "source": fname})
            except Exception:
                pass
    return packages


def collect_static_assets(project_path: Path) -> list:
    """Scan JS/CSS files for embedded library version strings."""
    assets = []
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for file in files:
            if not file.endswith((".js", ".min.js", ".css")):
                continue
            filepath = Path(root) / file
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(4096)  # version banners are always near the top
                for pattern, lib_name in STATIC_VERSION_PATTERNS:
                    m = re.search(pattern, content, re.IGNORECASE)
                    if m:
                        rel = str(filepath.relative_to(project_path))
                        assets.append({
                            "name": lib_name,
                            "version": m.group(1),
                            "source": f"static:{rel}",
                            "file": rel,
                        })
            except Exception:
                pass
    return assets


# ── CVE matching ──────────────────────────────────────────────────────────────

def extract_package_name_from_cpe(cpe: str) -> str:
    """Extract the product name from a CPE string like cpe:2.3:a:jquery:jquery:*"""
    parts = cpe.split(":")
    return parts[4] if len(parts) > 4 else ""


def match_packages_to_cve(packages: list, cve_info: dict) -> list:
    """
    Check each package against the CVE's affected CPE ranges.
    Returns list of dicts: {package, version, status, evidence}
    """
    results = []
    affected_cpes = cve_info.get("affected_cpe", [])

    for pkg in packages:
        name = pkg["name"].lower().replace("-", "").replace("_", "")
        version = pkg["version"]
        status = "NOT_AFFECTED"
        evidence = ""

        for cpe_entry in affected_cpes:
            cpe_product = extract_package_name_from_cpe(cpe_entry["cpe"]).lower().replace("-", "").replace("_", "")

            # Fuzzy name match: product appears in package name or vice versa
            if cpe_product and (cpe_product in name or name in cpe_product):
                if version == "unknown":
                    status = "POSSIBLY_AFFECTED"
                    evidence = f"Package name matches CVE CPE ({cpe_entry['cpe']}) but version unknown"
                elif version_in_range(version, cpe_entry["version_start"], cpe_entry["version_end"], cpe_entry["end_inclusive"]):
                    status = "AFFECTED"
                    end = cpe_entry["version_end"]
                    inclusive = cpe_entry["end_inclusive"]
                    evidence = f"v{version} is inside vulnerable range (< {'=' if inclusive else ''}{end or 'any'})"
                else:
                    status = "NOT_AFFECTED"
                    evidence = f"v{version} is outside vulnerable range"
                break

        if status in ("AFFECTED", "POSSIBLY_AFFECTED"):
            results.append({**pkg, "status": status, "evidence": evidence})
        else:
            results.append({**pkg, "status": status, "evidence": evidence})

    return results


# ── Exposure assessment ───────────────────────────────────────────────────────

def assess_exposure(cve_info: dict, on_kev: bool) -> dict:
    """
    Determine exploitation exposure level from CVSS metrics + KEV status.
    """
    av = cve_info.get("attack_vector", "").upper()
    ac = cve_info.get("attack_complexity", "").upper()
    pr = cve_info.get("privileges_required", "").upper()
    score = cve_info.get("cvss_score") or 0

    if on_kev:
        level = "ACTIVELY_EXPLOITED"
        rationale = "Listed on CISA Known Exploited Vulnerabilities (KEV) catalogue — confirmed in-the-wild exploitation"
    elif av == "NETWORK" and ac == "LOW" and pr == "NONE" and score >= 7.0:
        level = "HIGH_EXPOSURE"
        rationale = f"Network-accessible, low complexity, no auth required (CVSS {score})"
    elif av == "NETWORK" and score >= 7.0:
        level = "HIGH_EXPOSURE"
        rationale = f"Network-accessible attack vector with CVSS {score}"
    elif score >= 7.0:
        level = "MODERATE"
        rationale = f"High CVSS score ({score}) but requires local/adjacent access or elevated privileges"
    elif score >= 4.0:
        level = "MODERATE"
        rationale = f"Medium CVSS ({score})"
    else:
        level = "LOW"
        rationale = f"Low CVSS score ({score}), limited exploitability"

    return {"level": level, "rationale": rationale, "on_kev": on_kev}


# ── Patch track ───────────────────────────────────────────────────────────────

def determine_patch_track(cve_info: dict, exposure: dict, affected_count: int) -> dict:
    """
    Map CVE severity + exposure to a patch urgency track.
    """
    if affected_count == 0:
        return {
            "track": "NO_ACTION",
            "urgency": "None",
            "recommendation": "No affected assets found. Monitor NVD for new affected ranges and re-scan if new dependencies are added.",
        }

    severity = (cve_info.get("severity") or "UNKNOWN").upper()
    exposure_level = exposure.get("level", "")

    if exposure_level == "ACTIVELY_EXPLOITED" or (severity == "CRITICAL" and exposure_level == "HIGH_EXPOSURE"):
        return {
            "track": "EMERGENCY",
            "urgency": "Immediate — no maintenance window required",
            "recommendation": "Apply patch immediately. Escalate to security team. Consider taking affected service offline until patched.",
        }
    elif severity == "CRITICAL":
        return {
            "track": "HIGH",
            "urgency": "This sprint (within 7 days)",
            "recommendation": "Prioritize patch in current sprint. Escalate to team lead. Apply during next available deployment slot.",
        }
    elif severity == "HIGH":
        return {
            "track": "MEDIUM",
            "urgency": "Next maintenance window (within 30 days)",
            "recommendation": "Generate change ticket. Assign to responsible team. Apply at next scheduled maintenance window.",
        }
    else:
        return {
            "track": "LOW",
            "urgency": "Next patch cycle",
            "recommendation": "Track in backlog. Assess compensating controls. Apply at next regular patch cycle.",
        }


# ── npm audit fallback ────────────────────────────────────────────────────────

def run_npm_audit(project_path: Path) -> list:
    try:
        result = subprocess.run(
            ["npm", "audit", "--json"],
            cwd=str(project_path),
            capture_output=True,
            text=True,
            timeout=60,
        )
        audit = json.loads(result.stdout)
        findings = []
        for pkg_name, vuln_data in audit.get("vulnerabilities", {}).items():
            sev = vuln_data.get("severity", "low").lower()
            cves = []
            for via in vuln_data.get("via", []):
                if isinstance(via, dict):
                    url = via.get("url", "")
                    if "CVE-" in url:
                        cves.append(url.split("/")[-1])
            findings.append({
                "package": pkg_name,
                "severity": sev,
                "cves": cves,
                "range": vuln_data.get("range", ""),
                "fix_available": vuln_data.get("fixAvailable", False),
            })
        return findings
    except Exception:
        return []


# ── Main ──────────────────────────────────────────────────────────────────────

def _is_remote_target(s: str) -> bool:
    """Return True if the string looks like a URL, IP, or IP:port rather than a local path."""
    if s.startswith(("http://", "https://")):
        return True
    # IP:port pattern or hostname without path separators
    if re.match(r"^[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}(:\d+)?$", s):
        return True
    if re.match(r"^[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}(:\d+)?(/.*)?$", s):
        return True
    return False


def main():
    parser = argparse.ArgumentParser(description="GambitCyber CVE Lookup")
    parser.add_argument("project_path", nargs="?", default=None, help="Local project directory")
    parser.add_argument("--target", default=None,
                        help="Remote target: URL, IP, IP:port, or domain (e.g. https://1.2.3.4:2087)")
    parser.add_argument("--system", action="store_true",
                        help="Scan installed software on this Windows/Linux host and check against CVE")
    parser.add_argument("--network", default=None, metavar="IP",
                        help="Fingerprint a network device (firewall/router) at the given IP and check against CVE")
    parser.add_argument("--cve", help="Specific CVE ID to investigate (e.g. CVE-2022-29078)")
    parser.add_argument("--prioritize", metavar="CVE_LIST",
                        help="Batch prioritize CVEs: comma-separated IDs or path to a file "
                             "(one CVE per line). Ranks by KEV status, ransomware use, EPSS, CVSS.")
    parser.add_argument("--patch-audit", action="store_true",
                        help="Audit pending OS patches (apt/yum/Windows Update) with SLA compliance")
    parser.add_argument("--output", choices=["json", "summary"], default="summary")
    args = parser.parse_args()

    # Auto-detect: if project_path looks like a URL/IP, treat it as --target
    if args.project_path and _is_remote_target(args.project_path) and not args.target:
        args.target = args.project_path
        args.project_path = None

    # ── REMOTE TARGET MODE ─────────────────────────────────────────────────────
    if args.target:
        remote_scan_script = Path(__file__).parent / "remote_scan.py"
        cve_id = args.cve.upper() if args.cve else None

        print(f"\n{'='*64}")
        print(f"  GambitCyber CVE Lookup — Remote Target")
        print(f"  Target : {args.target}")
        if cve_id:
            print(f"  CVE    : {cve_id}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*64}")

        # Step 1: Run remote_scan.py to fingerprint the target
        print(f"\n[1/4] Fingerprinting remote target...")
        r = subprocess.run(
            [sys.executable, str(remote_scan_script), args.target, "--output", "json"],
            capture_output=True, text=True, timeout=60
        )
        try:
            scan_result = json.loads(r.stdout)
        except json.JSONDecodeError:
            print(f"      ERROR: remote_scan.py failed:\n{r.stderr[:300]}")
            sys.exit(1)

        detected = scan_result.get("detected_software", [])
        print(f"      Detected {len(detected)} software component(s):")
        for s in detected:
            ver = f"v{s['version']}" if s.get("version") else "(version unknown)"
            print(f"        [{s['confidence']:6}] {s['name']:20} {ver}  via {s['source']}")

        if scan_result.get("security_observations"):
            print(f"\n      Security observations:")
            for o in scan_result["security_observations"]:
                print(f"        [{o['severity']:8}] {o['message']}")

        # If no CVE specified, stop at fingerprint output
        if not cve_id:
            if args.output == "json":
                print(json.dumps(scan_result, indent=2))
            print(f"\n  Tip: add --cve CVE-XXXX-XXXXX to check a specific vulnerability\n")
            return

        # Step 2: Fetch CVE from NVD
        print(f"\n[2/4] Fetching {cve_id} from NVD...")
        time.sleep(0.6)
        cve_info = lookup_nvd(cve_id)
        if not cve_info:
            print(f"      WARNING: Could not fetch {cve_id} from NVD.")
            cve_info = {"id": cve_id, "description": "", "cvss_score": None,
                        "severity": "UNKNOWN", "attack_vector": "", "attack_complexity": "",
                        "privileges_required": "", "affected_cpe": []}
        else:
            score = cve_info.get("cvss_score", "N/A")
            sev = cve_info.get("severity", "UNKNOWN")
            print(f"      CVSS   : {score} ({sev})")
            desc = cve_info.get("description", "")
            print(f"      Summary: {desc[:120]}...")

        # Step 3: Exposure Assessment + enrichment
        print(f"\n[3/5] Checking CISA KEV + EPSS + exposure level...")
        on_kev = is_on_kev(cve_id)
        epss = fetch_epss(cve_id)
        exposure = assess_exposure(cve_info, on_kev)
        print(f"      CISA KEV : {'YES — ACTIVELY EXPLOITED' if on_kev else 'No'}")
        if epss:
            print(f"      EPSS     : {epss['probability']:.4f}  ({epss['probability']:.1%} exploitation probability)")
        print(f"      Exposure : {exposure['level']}")

        print(f"\n[4/5] Searching GitHub and Nuclei for public PoC exploits...")
        poc_repos = search_github_poc(cve_id)
        nuclei    = search_nuclei_template(cve_id)
        exploitdb = search_exploitdb(cve_id)
        print(f"      GitHub PoCs     : {len(poc_repos)} repositor{'y' if len(poc_repos)==1 else 'ies'} found")
        print(f"      Exploit-DB      : {len(exploitdb)} exploit(s) found")
        print(f"      Nuclei Template : {'FOUND — ' + nuclei.get('path','') if nuclei.get('found') else 'Not found'}")

        # Step 5: Match detected software against CVE affected ranges
        print(f"\n[5/5] Matching detected software against CVE affected ranges...")
        # Convert remote scan inventory to package list format
        packages = [
            {"name": s["name"], "version": s.get("version") or "unknown", "source": s["source"]}
            for s in detected
        ]
        match_results = match_packages_to_cve(packages, cve_info)
        affected   = [p for p in match_results if p["status"] == "AFFECTED"]
        possibly   = [p for p in match_results if p["status"] == "POSSIBLY_AFFECTED"]
        patch_track = determine_patch_track(cve_info, exposure, len(affected) + len(possibly))

        print(f"\n{'='*64}")
        print(f"  TARGET          : {args.target}")
        print(f"  CVE             : {cve_id} — CVSS {cve_info.get('cvss_score','?')} ({cve_info.get('severity','?')})")
        print(f"  AFFECTED        : {len(affected)} component(s)")
        print(f"  POSSIBLY AFFECTED: {len(possibly)} component(s)")
        print(f"  EXPOSURE        : {exposure['level']}")

        if affected:
            print(f"\n  [!!] CONFIRMED AFFECTED:")
            for p in affected:
                print(f"       - {p['name']} {p['version']}  ({p['source']})")
                print(f"         {p['evidence']}")
        if possibly:
            print(f"\n  [?] POSSIBLY AFFECTED:")
            for p in possibly:
                print(f"       - {p['name']} {p.get('version','?')}  ({p['source']})")
                print(f"         {p['evidence']}")
        if not affected and not possibly:
            print(f"\n  [OK] No components matched this CVE's affected range")
            print(f"       (version detection may be incomplete — verify manually if uncertain)")

        print(f"\n  PATCH TRACK     : {patch_track['track']}")
        print(f"  URGENCY         : {patch_track['urgency']}")
        print(f"  RECOMMENDATION  : {patch_track['recommendation']}")
        print(f"{'='*64}")

        _no_poc = not (poc_repos or nuclei.get("found") or exploitdb)
        poc_file = write_poc_skeleton(cve_id, cve_info, Path.cwd()) if _no_poc else None
        print_cve_intel(cve_id, cve_info, epss, on_kev, poc_repos, nuclei, exploitdb, poc_file,
                        target=args.target)

        if args.output == "json":
            report = {
                "cve_id": cve_id, "target": args.target, "target_type": "remote",
                "epss": epss, "poc_repos": poc_repos, "nuclei_template": nuclei,
                "timestamp": datetime.now().isoformat(),
                "remote_scan": scan_result, "cve_info": cve_info,
                "exposure": exposure, "affected": affected,
                "possibly_affected": possibly, "patch_track": patch_track,
            }
            print(json.dumps(report, indent=2))
        return

    # ── SYSTEM SCAN MODE ───────────────────────────────────────────────────────
    if args.system:
        system_scan_script = Path(__file__).parent / "system_scan.py"
        cve_id = args.cve.upper() if args.cve else None

        print(f"\n{'='*64}")
        print(f"  GambitCyber CVE Lookup — System Scan (Windows/Linux)")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        if cve_id:
            print(f"  CVE    : {cve_id}")
        print(f"{'='*64}")

        print(f"\n[1/4] Scanning installed software on this host...")
        r = subprocess.run(
            [sys.executable, str(system_scan_script), "--output", "json"],
            capture_output=True, text=True, timeout=120
        )
        try:
            sys_result = json.loads(r.stdout)
        except json.JSONDecodeError:
            # stdout may have non-JSON lines (progress output) — find the JSON blob
            json_match = re.search(r'(\{[\s\S]+\})', r.stdout)
            if json_match:
                try:
                    sys_result = json.loads(json_match.group(1))
                except json.JSONDecodeError:
                    print(f"      ERROR: system_scan.py output could not be parsed.\n{r.stderr[:300]}")
                    sys.exit(1)
            else:
                print(f"      ERROR: system_scan.py failed.\n{r.stderr[:300]}")
                sys.exit(1)

        packages = sys_result.get("packages", [])
        os_info = sys_result.get("os_info", {})
        hotfixes = sys_result.get("hotfixes", [])

        os_str = os_info.get("caption") or os_info.get("pretty_name") or "Unknown OS"
        print(f"      Host OS  : {os_str}")
        print(f"      Packages : {len(packages)}")
        if hotfixes:
            print(f"      KBs      : {len(hotfixes)} installed")

        if not cve_id:
            print(f"\n  Inventory collected. Add --cve CVE-XXXX-XXXXX to check a specific CVE.")
            if args.output == "json":
                print(json.dumps(sys_result, indent=2))
            return

        # Step 2: Fetch CVE from NVD
        print(f"\n[2/4] Fetching {cve_id} from NVD...")
        time.sleep(0.6)
        cve_info = lookup_nvd(cve_id)
        if not cve_info:
            print(f"      WARNING: Could not fetch {cve_id} from NVD.")
            cve_info = {"id": cve_id, "description": "", "cvss_score": None, "severity": "UNKNOWN",
                        "attack_vector": "", "attack_complexity": "", "privileges_required": "", "affected_cpe": []}
        else:
            print(f"      CVSS   : {cve_info.get('cvss_score','N/A')} ({cve_info.get('severity','?')})")
            print(f"      Summary: {cve_info.get('description','')[:120]}...")

        # Step 3: Exposure assessment + enrichment
        print(f"\n[3/5] Checking CISA KEV + EPSS + exposure level...")
        on_kev = is_on_kev(cve_id)
        epss = fetch_epss(cve_id)
        exposure = assess_exposure(cve_info, on_kev)
        print(f"      CISA KEV : {'YES — ACTIVELY EXPLOITED' if on_kev else 'No'}")
        if epss:
            print(f"      EPSS     : {epss['probability']:.4f}  ({epss['probability']:.1%} exploitation probability)")
        print(f"      Exposure : {exposure['level']}")

        print(f"\n[4/5] Searching GitHub and Nuclei for public PoC exploits...")
        poc_repos = search_github_poc(cve_id)
        nuclei    = search_nuclei_template(cve_id)
        exploitdb = search_exploitdb(cve_id)
        print(f"      GitHub PoCs     : {len(poc_repos)} repositor{'y' if len(poc_repos)==1 else 'ies'} found")
        print(f"      Exploit-DB      : {len(exploitdb)} exploit(s) found")
        print(f"      Nuclei Template : {'FOUND — ' + nuclei.get('path','') if nuclei.get('found') else 'Not found'}")

        # Step 5: Match system packages against CVE
        print(f"\n[5/5] Matching {len(packages)} installed packages against CVE affected ranges...")
        match_results = match_packages_to_cve(packages, cve_info)
        affected = [p for p in match_results if p["status"] == "AFFECTED"]
        possibly = [p for p in match_results if p["status"] == "POSSIBLY_AFFECTED"]
        patch_track = determine_patch_track(cve_info, exposure, len(affected) + len(possibly))

        print(f"\n{'='*64}")
        print(f"  HOST            : {sys_result.get('hostname', 'localhost')}")
        print(f"  OS              : {os_str}")
        print(f"  CVE             : {cve_id} — CVSS {cve_info.get('cvss_score','?')} ({cve_info.get('severity','?')})")
        print(f"  AFFECTED        : {len(affected)} package(s)")
        print(f"  POSSIBLY AFFECTED: {len(possibly)} package(s)")
        print(f"  EXPOSURE        : {exposure['level']}")

        if affected:
            print(f"\n  [!!] CONFIRMED AFFECTED:")
            for p in affected:
                print(f"       - {p['name']} {p.get('version','?')}  ({p.get('source','')})")
                print(f"         {p.get('evidence','')}")
        if possibly:
            print(f"\n  [?] POSSIBLY AFFECTED:")
            for p in possibly:
                print(f"       - {p['name']} {p.get('version','?')}  ({p.get('source','')})")
                print(f"         {p.get('evidence','')}")
        if not affected and not possibly:
            print(f"\n  [OK] No installed packages matched this CVE's affected range")

        # KB gap check: if Windows, note if relevant patch KB is missing
        if sys_result.get("os_type") == "windows" and hotfixes:
            installed_kbs = {h["id"] for h in hotfixes}
            print(f"\n  Installed KBs   : {len(installed_kbs)}")
            print(f"  (Cross-reference with Microsoft Security Bulletin for {cve_id} to verify patch status)")

        print(f"\n  PATCH TRACK     : {patch_track['track']}")
        print(f"  URGENCY         : {patch_track['urgency']}")
        print(f"  RECOMMENDATION  : {patch_track['recommendation']}")
        print(f"{'='*64}")

        _no_poc = not (poc_repos or nuclei.get("found") or exploitdb)
        poc_file = write_poc_skeleton(cve_id, cve_info, Path.cwd()) if _no_poc else None
        print_cve_intel(cve_id, cve_info, epss, on_kev, poc_repos, nuclei, exploitdb, poc_file,
                        target=args.target)

        if args.output == "json":
            print(json.dumps({
                "cve_id": cve_id, "target_type": "system",
                "epss": epss, "poc_repos": poc_repos, "nuclei_template": nuclei,
                "timestamp": datetime.now().isoformat(),
                "os_info": os_info, "hostname": sys_result.get("hostname"),
                "cve_info": cve_info, "exposure": exposure,
                "affected": affected, "possibly_affected": possibly,
                "patch_track": patch_track, "hotfixes": hotfixes,
            }, indent=2, default=str))

        # Auto-run OS patch audit after system CVE check
        patch_script = Path(__file__).parent / "patch_agent.py"
        if patch_script.exists():
            print(f"\n{'='*64}")
            print(f"  [+] Running OS Patch Audit (pending updates + SLA compliance)...")
            print(f"{'='*64}")
            cmd = [sys.executable, str(patch_script)]
            if cve_id:
                cmd += ["--cves", cve_id]
            subprocess.run(cmd)
        return

    # ── NETWORK DEVICE SCAN MODE ───────────────────────────────────────────────
    if args.network:
        network_scan_script = Path(__file__).parent / "network_scan.py"
        cve_id = args.cve.upper() if args.cve else None
        target_ip = args.network

        print(f"\n{'='*64}")
        print(f"  GambitCyber CVE Lookup — Network Device Scan")
        print(f"  Target : {target_ip}")
        if cve_id:
            print(f"  CVE    : {cve_id}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*64}")

        print(f"\n[1/4] Fingerprinting network device at {target_ip}...")
        r = subprocess.run(
            [sys.executable, str(network_scan_script), target_ip, "--output", "json"],
            capture_output=True, text=True, timeout=120
        )
        try:
            net_result = json.loads(r.stdout)
        except json.JSONDecodeError:
            json_match = re.search(r'(\{[\s\S]+\})', r.stdout)
            if json_match:
                try:
                    net_result = json.loads(json_match.group(1))
                except json.JSONDecodeError:
                    print(f"      ERROR: network_scan.py output could not be parsed.\n{r.stderr[:300]}")
                    sys.exit(1)
            else:
                print(f"      ERROR: network_scan.py failed.\n{r.stderr[:300]}")
                sys.exit(1)

        detected = net_result.get("detected_software", [])
        vendor_info = net_result.get("vendor_info", {})

        vendor_name = vendor_info.get("vendor", "Unknown")
        product = vendor_info.get("product", "")
        fw_version = vendor_info.get("version", "")
        print(f"      Vendor   : {vendor_name}")
        if product:
            print(f"      Product  : {product}")
        if fw_version:
            print(f"      Firmware : {fw_version}")
        print(f"      Software : {len(detected)} component(s) detected")

        for s in detected:
            ver = f"v{s['version']}" if s.get("version") else "(version unknown)"
            print(f"        [{s.get('confidence','MED'):6}] {s['name']:20} {ver}  via {s['source']}")

        if net_result.get("security_observations"):
            print(f"\n      Security observations:")
            for o in net_result["security_observations"]:
                print(f"        [{o['severity']:8}] {o['message']}")

        if not cve_id:
            print(f"\n  Device fingerprinted. Add --cve CVE-XXXX-XXXXX to check a specific CVE.")
            if args.output == "json":
                print(json.dumps(net_result, indent=2))
            return

        # Step 2: Fetch CVE from NVD
        print(f"\n[2/4] Fetching {cve_id} from NVD...")
        time.sleep(0.6)
        cve_info = lookup_nvd(cve_id)
        if not cve_info:
            print(f"      WARNING: Could not fetch {cve_id} from NVD.")
            cve_info = {"id": cve_id, "description": "", "cvss_score": None, "severity": "UNKNOWN",
                        "attack_vector": "", "attack_complexity": "", "privileges_required": "", "affected_cpe": []}
        else:
            print(f"      CVSS   : {cve_info.get('cvss_score','N/A')} ({cve_info.get('severity','?')})")
            print(f"      Summary: {cve_info.get('description','')[:120]}...")

        # Step 3: Exposure assessment + enrichment
        print(f"\n[3/5] Checking CISA KEV + EPSS + exposure level...")
        on_kev = is_on_kev(cve_id)
        epss = fetch_epss(cve_id)
        exposure = assess_exposure(cve_info, on_kev)
        print(f"      CISA KEV : {'YES — ACTIVELY EXPLOITED' if on_kev else 'No'}")
        if epss:
            print(f"      EPSS     : {epss['probability']:.4f}  ({epss['probability']:.1%} exploitation probability)")
        print(f"      Exposure : {exposure['level']}")

        print(f"\n[4/5] Searching GitHub and Nuclei for public PoC exploits...")
        poc_repos = search_github_poc(cve_id)
        nuclei    = search_nuclei_template(cve_id)
        exploitdb = search_exploitdb(cve_id)
        print(f"      GitHub PoCs     : {len(poc_repos)} repositor{'y' if len(poc_repos)==1 else 'ies'} found")
        print(f"      Exploit-DB      : {len(exploitdb)} exploit(s) found")
        print(f"      Nuclei Template : {'FOUND — ' + nuclei.get('path','') if nuclei.get('found') else 'Not found'}")

        # Step 5: Match detected network software against CVE
        print(f"\n[5/5] Matching detected firmware/software against CVE affected ranges...")
        packages = [
            {"name": s["name"], "version": s.get("version") or "unknown", "source": s["source"]}
            for s in detected
        ]
        match_results = match_packages_to_cve(packages, cve_info)
        affected = [p for p in match_results if p["status"] == "AFFECTED"]
        possibly = [p for p in match_results if p["status"] == "POSSIBLY_AFFECTED"]
        patch_track = determine_patch_track(cve_info, exposure, len(affected) + len(possibly))

        print(f"\n{'='*64}")
        print(f"  DEVICE          : {target_ip}  ({vendor_name} {product})")
        if fw_version:
            print(f"  FIRMWARE        : {fw_version}")
        print(f"  CVE             : {cve_id} — CVSS {cve_info.get('cvss_score','?')} ({cve_info.get('severity','?')})")
        print(f"  AFFECTED        : {len(affected)} component(s)")
        print(f"  POSSIBLY AFFECTED: {len(possibly)} component(s)")
        print(f"  EXPOSURE        : {exposure['level']}")

        if affected:
            print(f"\n  [!!] CONFIRMED AFFECTED:")
            for p in affected:
                print(f"       - {p['name']} {p.get('version','?')}  ({p.get('source','')})")
                print(f"         {p.get('evidence','')}")
        if possibly:
            print(f"\n  [?] POSSIBLY AFFECTED (version could not be fully confirmed):")
            for p in possibly:
                print(f"       - {p['name']} {p.get('version','?')}  ({p.get('source','')})")
                print(f"         {p.get('evidence','')}")
        if not affected and not possibly:
            print(f"\n  [OK] No components matched this CVE's affected range")

        print(f"\n  PATCH TRACK     : {patch_track['track']}")
        print(f"  URGENCY         : {patch_track['urgency']}")
        print(f"  RECOMMENDATION  : {patch_track['recommendation']}")
        if patch_track["track"] in ("EMERGENCY", "HIGH"):
            print(f"\n  FIRMWARE UPDATE: Log into the management console and apply the latest")
            print(f"  firmware update from the vendor's support portal. Refer to cve_remediation.py")
            print(f"  --plan --remote {target_ip} for vendor-specific patch commands.")
        print(f"{'='*64}")

        _no_poc = not (poc_repos or nuclei.get("found") or exploitdb)
        poc_file = write_poc_skeleton(cve_id, cve_info, Path.cwd()) if _no_poc else None
        print_cve_intel(cve_id, cve_info, epss, on_kev, poc_repos, nuclei, exploitdb, poc_file,
                        target=target_ip)

        if args.output == "json":
            print(json.dumps({
                "cve_id": cve_id, "target_type": "network_device",
                "epss": epss, "poc_repos": poc_repos, "nuclei_template": nuclei,
                "timestamp": datetime.now().isoformat(),
                "target": target_ip, "vendor_info": vendor_info,
                "network_scan": net_result, "cve_info": cve_info,
                "exposure": exposure, "affected": affected,
                "possibly_affected": possibly, "patch_track": patch_track,
            }, indent=2, default=str))
        return

    # ── KEV PRIORITIZATION MODE ────────────────────────────────────────────────
    if args.prioritize:
        kev_script = Path(__file__).parent / "kev_prioritizer.py"
        if not kev_script.exists():
            print(f"[!] kev_prioritizer.py not found at {kev_script}")
            sys.exit(1)

        print(f"\n{'='*64}")
        print(f"  GambitCyber CVE Prioritization Engine")
        print(f"  Input  : {args.prioritize}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*64}")

        cmd = [sys.executable, str(kev_script), "--cves", args.prioritize]
        if args.output == "json":
            out_file = Path(args.prioritize if os.path.isfile(args.prioritize)
                            else "cves").with_suffix(".kev-priority.json")
            cmd += ["--output", str(out_file)]
        result = subprocess.run(cmd)
        sys.exit(result.returncode)

    # ── PATCH AUDIT MODE ───────────────────────────────────────────────────────
    if args.patch_audit:
        patch_script = Path(__file__).parent / "patch_agent.py"
        if not patch_script.exists():
            print(f"[!] patch_agent.py not found at {patch_script}")
            sys.exit(1)

        print(f"\n{'='*64}")
        print(f"  GambitCyber Patch Management Audit")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*64}")

        cmd = [sys.executable, str(patch_script)]
        if args.cve:
            cmd += ["--cves", args.cve]
        if args.output == "json":
            cmd += ["--output", "patch-audit-report.json"]
        result = subprocess.run(cmd)
        sys.exit(result.returncode)

    # ── SBOM MODE (auto-detect: positional arg is a .json file) ───────────────
    _sbom_path = Path(args.project_path) if args.project_path else None
    if _sbom_path and _sbom_path.suffix.lower() == ".json" and _sbom_path.is_file():
        sbom_agent = Path(__file__).parent / "sbom_agent.py"
        if not sbom_agent.exists():
            print(f"[!] sbom_agent.py not found at {sbom_agent}")
            sys.exit(1)

        print(f"\n{'='*64}")
        print(f"  GambitCyber SBOM Vulnerability Analyser")
        print(f"  File   : {_sbom_path}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*64}")

        api_key = os.environ.get("NVD_API_KEY")
        cmd = [sys.executable, str(sbom_agent), "analyze", str(_sbom_path)]
        if api_key:
            cmd += ["--api-key", api_key]
        if args.output == "json":
            out_file = _sbom_path.with_suffix(".sbom-report.json")
            cmd += ["--output", str(out_file)]
            print(f"  Report : {out_file}")

        result = subprocess.run(cmd)
        sys.exit(result.returncode)

    # ── LOCAL PATH MODE ────────────────────────────────────────────────────────
    project_path = Path(args.project_path or ".")
    if not project_path.is_dir():
        print(json.dumps({"error": f"Directory not found: {project_path}"}))
        sys.exit(1)

    # ── Targeted CVE Mode ──────────────────────────────────────────────────────
    if args.cve:
        cve_id = args.cve.upper()
        print(f"\n{'='*64}")
        print(f"  GambitCyber CVE Investigator — {cve_id}")
        print(f"  Target : {project_path}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*64}")

        # Step 1: Asset Discovery
        print("\n[1/4] Collecting software inventory...")
        npm_pkgs = collect_npm_packages(project_path)
        py_pkgs = collect_python_packages(project_path)
        static_assets = collect_static_assets(project_path)
        all_packages = npm_pkgs + py_pkgs + static_assets
        print(f"      Found {len(npm_pkgs)} npm | {len(py_pkgs)} Python | {len(static_assets)} static assets")

        # Step 2: Fetch CVE from NVD
        print(f"\n[2/4] Fetching {cve_id} from NVD...")
        time.sleep(0.6)  # NVD rate limit courtesy
        cve_info = lookup_nvd(cve_id)
        if not cve_info:
            print(f"      WARNING: Could not fetch {cve_id} from NVD (network issue or CVE not found).")
            print("      Proceeding with pattern-based matching only.")
            cve_info = {"id": cve_id, "description": "", "cvss_score": None, "severity": "UNKNOWN",
                        "attack_vector": "", "attack_complexity": "", "privileges_required": "",
                        "affected_cpe": []}
        else:
            score = cve_info.get("cvss_score", "N/A")
            severity = cve_info.get("severity", "UNKNOWN")
            print(f"      CVSS: {score} ({severity})")
            print(f"      Description: {cve_info.get('description', '')[:120]}...")

        # Step 3: Exposure Assessment + enrichment
        print(f"\n[3/5] Checking CISA KEV + EPSS + exposure level...")
        on_kev = is_on_kev(cve_id)
        epss = fetch_epss(cve_id)
        exposure = assess_exposure(cve_info, on_kev)
        print(f"      CISA KEV : {'YES — ACTIVELY EXPLOITED' if on_kev else 'No'}")
        if epss:
            print(f"      EPSS     : {epss['probability']:.4f}  ({epss['probability']:.1%} exploitation probability)")
        print(f"      Exposure : {exposure['level']}")

        print(f"\n[4/5] Searching GitHub and Nuclei for public PoC exploits...")
        poc_repos = search_github_poc(cve_id)
        nuclei    = search_nuclei_template(cve_id)
        exploitdb = search_exploitdb(cve_id)
        print(f"      GitHub PoCs     : {len(poc_repos)} repositor{'y' if len(poc_repos)==1 else 'ies'} found")
        print(f"      Exploit-DB      : {len(exploitdb)} exploit(s) found")
        print(f"      Nuclei Template : {'FOUND — ' + nuclei.get('path','') if nuclei.get('found') else 'Not found'}")

        # Match packages
        print(f"\n[5/5] Matching inventory against CVE affected ranges...")
        match_results = match_packages_to_cve(all_packages, cve_info)
        affected = [p for p in match_results if p["status"] == "AFFECTED"]
        possibly = [p for p in match_results if p["status"] == "POSSIBLY_AFFECTED"]

        print(f"\n{'='*64}")
        print(f"  AFFECTED        : {len(affected)} package(s)")
        print(f"  POSSIBLY AFFECTED: {len(possibly)} package(s)")
        print(f"  EXPOSURE LEVEL  : {exposure['level']}")

        if affected:
            print(f"\n  [!] AFFECTED ASSETS:")
            for p in affected:
                print(f"      - {p['name']} v{p['version']}  ({p['source']})")
                print(f"        {p['evidence']}")

        if possibly:
            print(f"\n  [?] POSSIBLY AFFECTED (version unconfirmed):")
            for p in possibly:
                print(f"      - {p['name']}  ({p['source']})")
                print(f"        {p['evidence']}")

        # Patch track
        patch_track = determine_patch_track(cve_info, exposure, len(affected) + len(possibly))
        print(f"\n  PATCH TRACK     : {patch_track['track']}")
        print(f"  URGENCY         : {patch_track['urgency']}")
        print(f"  RECOMMENDATION  : {patch_track['recommendation']}")
        print(f"{'='*64}")

        _no_poc = not (poc_repos or nuclei.get("found") or exploitdb)
        poc_file = write_poc_skeleton(cve_id, cve_info, project_path) if _no_poc else None
        print_cve_intel(cve_id, cve_info, epss, on_kev, poc_repos, nuclei, exploitdb, poc_file,
                        target=str(project_path))

        if args.output == "json":
            report = {
                "cve_id": cve_id,
                "timestamp": datetime.now().isoformat(),
                "cve_info": cve_info,
                "exposure": exposure,
                "epss": epss,
                "poc_repos": poc_repos,
                "nuclei_template": nuclei,
                "inventory_count": len(all_packages),
                "affected": affected,
                "possibly_affected": possibly,
                "patch_track": patch_track,
            }
            print(json.dumps(report, indent=2))

        # After the targeted CVE check, sweep for any other recent CVEs on the
        # same package set — catches new 2026 CVEs the user didn't know to ask about.
        api_key = os.environ.get("NVD_API_KEY", "")
        print(f"\n  [+] Sweeping NVD for other CVEs published in the last 90 days"
              f" against detected packages…")
        recent_others = sweep_recent_cves_for_packages(all_packages, days=90,
                                                       api_key=api_key)
        # Filter out the CVE we just investigated
        recent_others = [r for r in recent_others if r["cve_id"] != cve_id]
        print_recent_cve_sweep(recent_others, days=90)

        return

    # ── General Scan Mode ──────────────────────────────────────────────────────
    npm_findings = run_npm_audit(project_path)
    npm_pkgs = collect_npm_packages(project_path)
    py_pkgs = collect_python_packages(project_path)
    static_assets = collect_static_assets(project_path)

    print(f"\n{'='*60}")
    print(f"  GambitCyber CVE Lookup (General)")
    print(f"  Target: {project_path}")
    print(f"{'='*60}")
    print(f"  npm packages  : {len(npm_pkgs)}")
    print(f"  Python packages: {len(py_pkgs)}")
    print(f"  Static assets : {len(static_assets)}")
    print(f"  npm audit CVEs: {len(npm_findings)}")
    print(f"{'='*60}")

    critical = [f for f in npm_findings if f["severity"] == "critical"]
    high = [f for f in npm_findings if f["severity"] in ("high", "moderate")]

    if critical:
        print(f"  [!!] CRITICAL findings:")
        for f in critical[:5]:
            cve_str = ", ".join(f["cves"]) if f["cves"] else "no CVE ID"
            fix = "fix available" if f["fix_available"] else "no fix"
            print(f"       {f['package']} — {cve_str} ({fix})")

    if static_assets:
        print(f"\n  Static library versions detected:")
        for a in static_assets:
            print(f"    {a['name']} v{a['version']}  ({a['file']})")

    print(f"\n  Tip: run with --cve CVE-XXXX-XXXXX for targeted investigation\n")

    # Always sweep NVD for CVEs published in the last 90 days for detected packages.
    # This catches brand-new CVEs (including 2026) that no one has named yet.
    all_general_pkgs = npm_pkgs + py_pkgs + static_assets
    if all_general_pkgs:
        api_key = os.environ.get("NVD_API_KEY", "")
        print(f"\n  [+] Sweeping NVD for CVEs published in the last 90 days"
              f" against {len(all_general_pkgs)} detected packages…")
        recent = sweep_recent_cves_for_packages(all_general_pkgs, days=90,
                                                api_key=api_key)
        print_recent_cve_sweep(recent, days=90)


if __name__ == "__main__":
    main()
