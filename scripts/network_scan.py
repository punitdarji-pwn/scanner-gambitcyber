#!/usr/bin/env python3
"""
GambitCyber Network Device Scanner
Fingerprints firewalls, routers, switches and other network devices via:
  - SSH banner grabbing
  - HTTPS management interface analysis
  - SNMP sysDescr (if snmpget available)
  - Vendor-specific web paths

Supported vendors: Cisco (IOS/ASA/FTD/NX-OS), Fortinet FortiOS, Palo Alto PAN-OS,
  SonicWall, pfSense, OPNsense, Check Point, F5 BIG-IP, Juniper JunOS,
  MikroTik RouterOS, Ubiquiti, VMware NSX, Barracuda

Usage:
  python network_scan.py <ip_or_host>
  python network_scan.py <ip_or_host> --ports 443,8443,22
  python network_scan.py <ip_or_host> --output json
"""

import sys
import re
import ssl
import json
import socket
import argparse
import subprocess
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except AttributeError:
    pass


# ── Vendor detection patterns ─────────────────────────────────────────────────

# Each vendor entry: list of (regex_pattern, version_group_index or None)
VENDOR_PATTERNS = {
    "fortinet_fortios": {
        "display_name": "Fortinet FortiOS",
        "cpe_product": "fortios",
        "cpe_vendor": "fortinet",
        "html_patterns": [
            (r"FortiGate[- ]?(\d+[\w-]*)", None),
            (r"FortiOS[^\d]*([\d.]+)", 1),
            (r"var\s+fgt_fw_version\s*=\s*['\"]([^'\"]+)['\"]", 1),
            (r"Fortinet[^<]*?(\d+\.\d+[\d.]*)", 1),
            (r'"version"\s*:\s*"FortiOS\s*([\d.]+)"', 1),
        ],
        "header_patterns": [
            (r"FortiGate", None),
        ],
        "paths": ["/", "/login", "/ng/", "/api/v2/monitor/system/firmware"],
        "ports": [443, 8443, 10443],
    },
    "cisco_asa": {
        "display_name": "Cisco ASA",
        "cpe_product": "adaptive_security_appliance_software",
        "cpe_vendor": "cisco",
        "html_patterns": [
            (r"Cisco Adaptive Security Appliance", None),
            (r"Cisco ASA\s*([\d.()]+)", 1),
            (r"Version\s+([\d.()]+)", 1),
        ],
        "header_patterns": [
            (r"webvpn", None),
        ],
        "paths": ["/+CSCOE+/logon.html", "/admin/public/index.html", "/"],
        "ports": [443, 8443],
    },
    "cisco_ios_xe": {
        "display_name": "Cisco IOS XE",
        "cpe_product": "ios_xe",
        "cpe_vendor": "cisco",
        "html_patterns": [
            (r"Cisco IOS[- ]XE[^\d]*([\d.()]+)", 1),
            (r"IOS-XE\s*([\d.]+)", 1),
            (r"Version\s+([\d.()]+)", 1),
        ],
        "header_patterns": [],
        "paths": ["/webui/", "/", "/restconf/data/Cisco-IOS-XE-native:native/version"],
        "ports": [443, 8443],
    },
    "cisco_ftd": {
        "display_name": "Cisco Firepower FTD",
        "cpe_product": "firepower_threat_defense",
        "cpe_vendor": "cisco",
        "html_patterns": [
            (r"Firepower\s+(?:Threat Defense|Management Center)", None),
            (r"FTD\s*([\d.]+)", 1),
            (r"Cisco\s+Firepower[^\d]*([\d.]+)", 1),
        ],
        "paths": ["/", "/ui/login"],
        "ports": [443, 8443],
    },
    "cisco_meraki": {
        "display_name": "Cisco Meraki",
        "cpe_product": "meraki_mx_firmware",
        "cpe_vendor": "cisco",
        "html_patterns": [
            (r"Meraki", None),
            (r"Dashboard.*Meraki", None),
        ],
        "paths": ["/"],
        "ports": [443],
    },
    "paloalto_panos": {
        "display_name": "Palo Alto PAN-OS",
        "cpe_product": "pan-os",
        "cpe_vendor": "paloaltonetworks",
        "html_patterns": [
            (r"Palo Alto Networks", None),
            (r"PAN-OS[^\d]*([\d.]+)", 1),
            (r"GlobalProtect", None),
            (r'"sw-version"\s*:\s*"([^"]+)"', 1),
        ],
        "header_patterns": [
            (r"pan", None),
        ],
        "paths": ["/php/login.php", "/global-protect/login.esp", "/", "/api/?type=version"],
        "ports": [443, 4443],
    },
    "sonicwall": {
        "display_name": "SonicWall SonicOS",
        "cpe_product": "sonicos",
        "cpe_vendor": "sonicwall",
        "html_patterns": [
            (r"SonicWall", None),
            (r"SonicOS[^\d]*([\d.]+)", 1),
            (r"Dell SonicWALL", None),
        ],
        "paths": ["/management", "/", "/auth.html"],
        "ports": [443, 8443, 4433],
    },
    "pfsense": {
        "display_name": "pfSense",
        "cpe_product": "pfsense",
        "cpe_vendor": "netgate",
        "html_patterns": [
            (r"pfSense", None),
            (r"pfSense[^\d]*([\d.]+)", 1),
            (r"Netgate", None),
        ],
        "paths": ["/", "/index.php", "/login.php"],
        "ports": [443, 80],
    },
    "opnsense": {
        "display_name": "OPNsense",
        "cpe_product": "opnsense",
        "cpe_vendor": "opnsense",
        "html_patterns": [
            (r"OPNsense", None),
            (r"OPNsense[^\d]*([\d.]+)", 1),
        ],
        "paths": ["/", "/index.php"],
        "ports": [443, 80],
    },
    "checkpoint": {
        "display_name": "Check Point",
        "cpe_product": "gaia_os",
        "cpe_vendor": "checkpoint",
        "html_patterns": [
            (r"Check Point", None),
            (r"Gaia[^\d]*([\d.]+)", 1),
            (r"R\d{2,3}(\.\d+)?", None),
        ],
        "paths": ["/", "/cgi-bin/home.tcl", "/SmartConsole/"],
        "ports": [443, 4434],
    },
    "f5_bigip": {
        "display_name": "F5 BIG-IP",
        "cpe_product": "big-ip",
        "cpe_vendor": "f5",
        "html_patterns": [
            (r"BIG-IP", None),
            (r"F5[^\d]*([\d.]+)", 1),
            (r"TMOS[^\d]*([\d.]+)", 1),
        ],
        "paths": ["/tmui/login.jsp", "/mgmt/shared/appsvcs/info", "/"],
        "ports": [443, 8443],
    },
    "juniper_junos": {
        "display_name": "Juniper JunOS",
        "cpe_product": "junos",
        "cpe_vendor": "juniper",
        "html_patterns": [
            (r"Juniper Networks", None),
            (r"Junos[^\d]*([\d.R]+)", 1),
            (r"JunOS", None),
        ],
        "paths": ["/", "/webapi/"],
        "ports": [443, 8080],
    },
    "mikrotik": {
        "display_name": "MikroTik RouterOS",
        "cpe_product": "routeros",
        "cpe_vendor": "mikrotik",
        "html_patterns": [
            (r"RouterOS", None),
            (r"RouterOS[^\d]*([\d.]+)", 1),
            (r"MikroTik", None),
        ],
        "paths": ["/", "/webfig/"],
        "ports": [443, 80, 8291],
    },
    "ubiquiti": {
        "display_name": "Ubiquiti UniFi",
        "cpe_product": "unifi",
        "cpe_vendor": "ubiquiti",
        "html_patterns": [
            (r"UniFi", None),
            (r"Ubiquiti", None),
            (r"UniFi[^\d]*([\d.]+)", 1),
        ],
        "paths": ["/", "/manage/account/login"],
        "ports": [443, 8443],
    },
    "barracuda": {
        "display_name": "Barracuda",
        "cpe_product": "barracuda_firewall",
        "cpe_vendor": "barracuda_networks",
        "html_patterns": [
            (r"Barracuda", None),
            (r"Barracuda[^\d]*([\d.]+)", 1),
        ],
        "paths": ["/", "/cgi-mod/index.cgi"],
        "ports": [443, 8000],
    },
    "vmware_nsx": {
        "display_name": "VMware NSX",
        "cpe_product": "nsx",
        "cpe_vendor": "vmware",
        "html_patterns": [
            (r"VMware NSX", None),
            (r"NSX[- ]?T[^\d]*([\d.]+)", 1),
        ],
        "paths": ["/", "/login.jsp"],
        "ports": [443],
    },
}

# SSH banner → vendor mapping
SSH_BANNER_PATTERNS = [
    (r"Cisco",           "cisco_ios_xe"),
    (r"FortiSSH",        "fortinet_fortios"),
    (r"Juniper",         "juniper_junos"),
    (r"MikroTik",        "mikrotik"),
    (r"Ubiquiti",        "ubiquiti"),
    (r"Check_Point",     "checkpoint"),
]

# SNMP sysDescr → vendor mapping
SNMP_DESCR_PATTERNS = [
    (r"Cisco IOS Software[,\s]+Version\s+([\d.()A-Z]+)", "cisco_ios_xe",    1),
    (r"Cisco Adaptive Security Appliance.*?Version\s+([\d.()]+)", "cisco_asa", 1),
    (r"Fortinet[^,]*?[Vv]ersion\s+([\d.]+)",              "fortinet_fortios", 1),
    (r"FortiGate.*?([\d]+\.\d+[\d.]*)",                    "fortinet_fortios", 1),
    (r"PAN-OS\s*([\d.]+)",                                 "paloalto_panos",  1),
    (r"Juniper Networks.*?JUNOS\s*([\d.R]+)",              "juniper_junos",   1),
    (r"MikroTik RouterOS\s*([\d.]+)",                      "mikrotik",        1),
    (r"SonicWALL\s*([\d.]+)",                              "sonicwall",       1),
]


# ── Helpers ───────────────────────────────────────────────────────────────────

def get_ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_url(url: str, timeout: int = 8) -> dict:
    result = {"status": None, "headers": {}, "body": "", "error": None}
    try:
        req = Request(url, headers={"User-Agent": "Mozilla/5.0 (GambitCyber-Scanner/2.0)"})
        with urlopen(req, timeout=timeout, context=get_ssl_ctx()) as resp:
            result["status"] = resp.status
            result["headers"] = dict(resp.headers)
            result["body"] = resp.read(32768).decode("utf-8", errors="ignore")
    except HTTPError as e:
        result["status"] = e.code
        result["headers"] = dict(e.headers)
        try:
            result["body"] = e.read(16384).decode("utf-8", errors="ignore")
        except Exception:
            pass
    except Exception as e:
        result["error"] = str(e)
    return result


def grab_ssh_banner(host: str, port: int = 22, timeout: int = 5) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            banner = s.recv(256).decode("utf-8", errors="ignore").strip()
            return banner
    except Exception:
        return ""


def snmp_sysdescr(host: str, community: str = "public", timeout: int = 5) -> str:
    """Try snmpget for sysDescr. Returns empty string if snmpget not available."""
    try:
        result = subprocess.run(
            ["snmpget", "-v2c", "-c", community, "-t", str(timeout), host,
             "1.3.6.1.2.1.1.1.0"],
            capture_output=True, text=True, timeout=timeout + 2
        )
        if result.returncode == 0:
            # Extract value after "STRING: "
            m = re.search(r'STRING:\s*"?([^"\n]+)"?', result.stdout)
            return m.group(1).strip() if m else result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return ""


def is_port_open(host: str, port: int, timeout: int = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


# ── Fingerprinting ────────────────────────────────────────────────────────────

def fingerprint_vendor_from_html(html: str, headers: dict, vendor_key: str, vendor: dict) -> str | None:
    """Try to extract version for a specific vendor from HTML + headers. Returns version or None."""
    # Check HTML patterns
    for pattern, version_group in vendor.get("html_patterns", []):
        m = re.search(pattern, html, re.IGNORECASE | re.DOTALL)
        if m:
            if version_group and m.lastindex and m.lastindex >= version_group:
                return m.group(version_group).strip()
            return None  # Detected but no version extracted
    # Check header patterns
    all_header_vals = " ".join(str(v) for v in headers.values())
    for pattern, version_group in vendor.get("header_patterns", []):
        m = re.search(pattern, all_header_vals, re.IGNORECASE)
        if m:
            if version_group and m.lastindex:
                return m.group(version_group).strip()
            return None
    return "NOT_MATCHED"


def scan_vendor_https(host: str, ports: list) -> list:
    """Probe vendor-specific HTTPS paths and return all detected software."""
    findings = []
    probed_urls = set()

    for vendor_key, vendor in VENDOR_PATTERNS.items():
        vendor_ports = [p for p in ports if p in vendor["ports"]] or [ports[0]]
        detected = False
        detected_version = None

        for port in vendor_ports:
            if detected:
                break
            scheme = "https" if port in (443, 4443, 4434, 8443, 10443) else "http"
            for path in vendor["paths"]:
                url = f"{scheme}://{host}:{port}{path}"
                if url in probed_urls:
                    continue
                probed_urls.add(url)

                resp = fetch_url(url)
                if not resp["status"] or resp["status"] >= 500:
                    continue

                result = fingerprint_vendor_from_html(
                    resp["body"], resp["headers"], vendor_key, vendor
                )
                if result != "NOT_MATCHED":
                    detected = True
                    detected_version = result
                    findings.append({
                        "name": vendor["cpe_product"],
                        "display_name": vendor["display_name"],
                        "version": detected_version,
                        "source": f"https:{port}{path}",
                        "confidence": "HIGH" if detected_version else "MEDIUM",
                        "vendor_key": vendor_key,
                        "cpe_vendor": vendor.get("cpe_vendor", ""),
                    })
                    break

    return findings


# ── Main scanner ──────────────────────────────────────────────────────────────

def scan_network_device(host: str, ports: list = None) -> dict:
    result = {
        "host": host,
        "timestamp": datetime.now().isoformat(),
        "open_ports": [],
        "detected_software": [],
        "ssh_banner": "",
        "snmp_sysdescr": "",
        "errors": [],
        "methods_used": [],
    }

    # Default ports to probe
    if not ports:
        ports = [22, 80, 443, 4443, 4434, 8080, 8443, 8291, 8888, 10443]

    # 1. Port scan (quick — just check reachability)
    print(f"  [PORTS]  Checking open ports on {host}...")
    open_ports = []
    for port in ports:
        if is_port_open(host, port):
            open_ports.append(port)
            print(f"           Port {port}: OPEN")
    result["open_ports"] = open_ports

    if not open_ports:
        result["errors"].append(f"No open ports found on {host} — host may be unreachable or firewall blocking")
        return result

    # 2. SSH banner
    if 22 in open_ports:
        print(f"  [SSH]    Grabbing SSH banner...")
        banner = grab_ssh_banner(host)
        if banner:
            result["ssh_banner"] = banner
            result["methods_used"].append("ssh_banner")
            print(f"           Banner: {banner[:80]}")

            # Match banner to vendor
            for pattern, vendor_key in SSH_BANNER_PATTERNS:
                if re.search(pattern, banner, re.IGNORECASE):
                    vendor = VENDOR_PATTERNS.get(vendor_key, {})
                    result["detected_software"].append({
                        "name": vendor.get("cpe_product", vendor_key),
                        "display_name": vendor.get("display_name", vendor_key),
                        "version": None,
                        "source": "ssh_banner",
                        "confidence": "MEDIUM",
                        "vendor_key": vendor_key,
                    })
                    break

    # 3. SNMP
    print(f"  [SNMP]   Trying SNMP sysDescr (community=public)...")
    sysdescr = snmp_sysdescr(host)
    if sysdescr:
        result["snmp_sysdescr"] = sysdescr
        result["methods_used"].append("snmp")
        print(f"           sysDescr: {sysdescr[:120]}")

        for pattern, vendor_key, ver_group in SNMP_DESCR_PATTERNS:
            m = re.search(pattern, sysdescr, re.IGNORECASE)
            if m:
                version = m.group(ver_group).strip() if ver_group and m.lastindex >= ver_group else None
                vendor = VENDOR_PATTERNS.get(vendor_key, {})
                result["detected_software"].append({
                    "name": vendor.get("cpe_product", vendor_key),
                    "display_name": vendor.get("display_name", vendor_key),
                    "version": version,
                    "source": "snmp:sysDescr",
                    "confidence": "HIGH" if version else "MEDIUM",
                    "vendor_key": vendor_key,
                })
                break

    # 4. HTTPS management interface fingerprinting
    web_ports = [p for p in open_ports if p in (80, 443, 4443, 4434, 8080, 8443, 8291, 10443)]
    if web_ports:
        print(f"  [HTTPS]  Probing management interfaces on ports {web_ports}...")
        https_findings = scan_vendor_https(host, web_ports)
        result["detected_software"].extend(https_findings)
        if https_findings:
            result["methods_used"].append("https_fingerprint")

    # Deduplicate: keep highest confidence per vendor_key
    seen = {}
    for s in result["detected_software"]:
        key = s.get("vendor_key", s["name"])
        conf_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
        if key not in seen:
            seen[key] = s
        elif s.get("version") and not seen[key].get("version"):
            seen[key] = s
        elif conf_rank.get(s["confidence"], 0) > conf_rank.get(seen[key]["confidence"], 0):
            seen[key] = s
    result["detected_software"] = list(seen.values())

    return result


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="GambitCyber Network Device Scanner")
    parser.add_argument("host", help="IP address or hostname of network device")
    parser.add_argument("--ports", default="", help="Comma-separated ports to probe (default: common mgmt ports)")
    parser.add_argument("--output", choices=["json", "summary"], default="summary")
    args = parser.parse_args()

    ports = [int(p.strip()) for p in args.ports.split(",") if p.strip().isdigit()] if args.ports else None

    print(f"\n{'='*64}")
    print(f"  GambitCyber Network Device Scanner")
    print(f"  Target : {args.host}")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*64}\n")

    result = scan_network_device(args.host, ports)

    if args.output == "json":
        print(json.dumps(result, indent=2))
        return

    print(f"\n{'='*64}")
    print(f"  HOST            : {result['host']}")
    print(f"  OPEN PORTS      : {result['open_ports']}")
    if result["ssh_banner"]:
        print(f"  SSH BANNER      : {result['ssh_banner'][:80]}")
    if result["snmp_sysdescr"]:
        print(f"  SNMP sysDescr   : {result['snmp_sysdescr'][:100]}")

    print(f"\n  Detected Software:")
    if result["detected_software"]:
        for s in result["detected_software"]:
            ver = f"v{s['version']}" if s.get("version") else "(version unknown)"
            print(f"    [{s['confidence']:6}] {s['display_name']:30} {ver:15}  via {s['source']}")
    else:
        print(f"    No device software detected")

    if result["errors"]:
        for e in result["errors"]:
            print(f"  WARNING: {e}")

    print(f"\n  Tip: run cve_lookup.py --network {args.host} --cve CVE-XXXX-XXXXX")
    print(f"{'='*64}\n")


if __name__ == "__main__":
    main()
