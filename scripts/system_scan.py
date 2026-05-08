#!/usr/bin/env python3
"""
GambitCyber System Scanner — Windows & Linux
Inventories installed software, kernel/OS version, hotfixes, and running services.
Usage:
  python system_scan.py                   # auto-detect OS
  python system_scan.py --os windows
  python system_scan.py --os linux
  python system_scan.py --output json
"""

import os
import sys
import re
import json
import argparse
import subprocess
import platform
from datetime import datetime
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except AttributeError:
    pass


# ── Windows Build → Version mapping ──────────────────────────────────────────

WINDOWS_BUILD_MAP = {
    "22631": ("windows_11", "23H2", "10.0.22631"),
    "22621": ("windows_11", "22H2", "10.0.22621"),
    "22000": ("windows_11", "21H2", "10.0.22000"),
    "19045": ("windows_10", "22H2", "10.0.19045"),
    "19044": ("windows_10", "21H2", "10.0.19044"),
    "19043": ("windows_10", "21H1", "10.0.19043"),
    "19042": ("windows_10", "20H2", "10.0.19042"),
    "19041": ("windows_10", "2004", "10.0.19041"),
    "18363": ("windows_10", "1909", "10.0.18363"),
    "18362": ("windows_10", "1903", "10.0.18362"),
    "17763": ("windows_10", "1809", "10.0.17763"),
    "17134": ("windows_10", "1803", "10.0.17134"),
    "20348": ("windows_server_2022", "21H2", "10.0.20348"),
    "17763": ("windows_server_2019", "1809", "10.0.17763"),
    "14393": ("windows_server_2016", "1607", "10.0.14393"),
    "9600":  ("windows_server_2012_r2", "RTM", "6.3.9600"),
}


def run(cmd, shell=False, timeout=30) -> str:
    """Run a command and return stdout as string."""
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True,
            timeout=timeout, encoding="utf-8", errors="ignore"
        )
        return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
        return ""


# ── Windows Scanner ───────────────────────────────────────────────────────────

def scan_windows() -> dict:
    inventory = {
        "os_type": "windows",
        "os_info": {},
        "packages": [],
        "hotfixes": [],
        "services": [],
        "dotnet": [],
        "errors": [],
    }

    print("  [OS]       Reading Windows version...")
    # OS version via PowerShell
    ps_os = run([
        "powershell", "-NonInteractive", "-Command",
        "Get-WmiObject Win32_OperatingSystem | "
        "Select-Object Caption,Version,BuildNumber,OSArchitecture,ServicePackMajorVersion "
        "| ConvertTo-Json"
    ], timeout=20)

    if ps_os:
        try:
            os_data = json.loads(ps_os)
            build = str(os_data.get("BuildNumber", ""))
            known = WINDOWS_BUILD_MAP.get(build, ("windows", "", os_data.get("Version", "")))
            inventory["os_info"] = {
                "caption": os_data.get("Caption", ""),
                "version": os_data.get("Version", ""),
                "build": build,
                "arch": os_data.get("OSArchitecture", ""),
                "cpe_product": known[0],
                "release": known[1],
            }
            inventory["packages"].append({
                "name": known[0],
                "version": known[2] or os_data.get("Version", ""),
                "source": "wmi:Win32_OperatingSystem",
                "confidence": "HIGH",
            })
        except json.JSONDecodeError:
            inventory["errors"].append("Could not parse OS info JSON")

    # Installed software via registry (faster than wmic)
    print("  [SOFTWARE] Enumerating installed software (registry)...")
    ps_sw = run([
        "powershell", "-NonInteractive", "-Command",
        "$paths = @("
        "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'"
        ");"
        "$paths | ForEach-Object { "
        "  try { Get-ItemProperty $_ -ErrorAction SilentlyContinue } catch {} "
        "} | Where-Object { $_.DisplayName } "
        "| Select-Object DisplayName,DisplayVersion,Publisher "
        "| ConvertTo-Json -Depth 2"
    ], timeout=60)

    if ps_sw:
        try:
            sw_list = json.loads(ps_sw)
            if isinstance(sw_list, dict):
                sw_list = [sw_list]
            for sw in sw_list:
                name = (sw.get("DisplayName") or "").strip()
                ver = (sw.get("DisplayVersion") or "").strip()
                if name:
                    inventory["packages"].append({
                        "name": name,
                        "version": ver or "unknown",
                        "source": "registry:Uninstall",
                        "confidence": "HIGH" if ver else "MEDIUM",
                    })
        except json.JSONDecodeError:
            inventory["errors"].append("Could not parse software registry JSON")

    # Installed hotfixes / KBs
    print("  [HOTFIXES] Enumerating Windows Update KBs...")
    ps_kb = run([
        "powershell", "-NonInteractive", "-Command",
        "Get-HotFix | Select-Object HotFixID,Description,InstalledOn | ConvertTo-Json"
    ], timeout=30)

    if ps_kb:
        try:
            kb_list = json.loads(ps_kb)
            if isinstance(kb_list, dict):
                kb_list = [kb_list]
            for kb in kb_list:
                hfid = kb.get("HotFixID", "")
                if hfid:
                    inventory["hotfixes"].append({
                        "id": hfid,
                        "description": kb.get("Description", ""),
                        "installed_on": str(kb.get("InstalledOn", "")),
                    })
        except json.JSONDecodeError:
            inventory["errors"].append("Could not parse hotfix JSON")

    # .NET versions
    ps_dotnet = run([
        "powershell", "-NonInteractive", "-Command",
        "Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP' -Recurse "
        "| Get-ItemProperty -Name Version,Release -ErrorAction SilentlyContinue "
        "| Where-Object { $_.Version } "
        "| Select-Object Version | Sort-Object Version -Unique | ConvertTo-Json"
    ], timeout=20)

    if ps_dotnet:
        try:
            dn_list = json.loads(ps_dotnet)
            if isinstance(dn_list, dict):
                dn_list = [dn_list]
            seen = set()
            for dn in dn_list:
                ver = dn.get("Version", "")
                if ver and ver not in seen:
                    seen.add(ver)
                    inventory["packages"].append({
                        "name": "dotnet_framework",
                        "version": ver,
                        "source": "registry:DotNet",
                        "confidence": "HIGH",
                    })
                    inventory["dotnet"].append(ver)
        except json.JSONDecodeError:
            pass

    # Running services (names that may correspond to vulnerable software)
    ps_svc = run([
        "powershell", "-NonInteractive", "-Command",
        "Get-Service | Where-Object {$_.Status -eq 'Running'} "
        "| Select-Object Name,DisplayName | ConvertTo-Json"
    ], timeout=20)

    if ps_svc:
        try:
            svc_list = json.loads(ps_svc)
            if isinstance(svc_list, dict):
                svc_list = [svc_list]
            for svc in svc_list:
                inventory["services"].append({
                    "name": svc.get("Name", ""),
                    "display_name": svc.get("DisplayName", ""),
                })
        except json.JSONDecodeError:
            pass

    print(f"  [DONE]     Found {len(inventory['packages'])} packages, {len(inventory['hotfixes'])} KBs")
    return inventory


# ── Linux Scanner ─────────────────────────────────────────────────────────────

def scan_linux() -> dict:
    inventory = {
        "os_type": "linux",
        "os_info": {},
        "packages": [],
        "errors": [],
    }

    print("  [OS]       Reading Linux OS info...")
    # Kernel version
    kernel = run(["uname", "-r"])
    arch = run(["uname", "-m"])
    if kernel:
        inventory["os_info"]["kernel"] = kernel
        inventory["packages"].append({
            "name": "linux_kernel",
            "version": kernel.split("-")[0],  # strip distro suffix like -generic
            "source": "uname:kernel",
            "confidence": "HIGH",
            "raw_version": kernel,
        })

    # Distro info from /etc/os-release
    os_release = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        if os.path.exists(path):
            try:
                with open(path) as f:
                    for line in f:
                        if "=" in line:
                            k, _, v = line.strip().partition("=")
                            os_release[k] = v.strip('"')
                break
            except Exception:
                pass

    if os_release:
        inventory["os_info"].update({
            "distro": os_release.get("NAME", ""),
            "version": os_release.get("VERSION_ID", ""),
            "id": os_release.get("ID", ""),
            "pretty_name": os_release.get("PRETTY_NAME", ""),
        })
        distro_id = os_release.get("ID", "").lower()
        version_id = os_release.get("VERSION_ID", "")
        if distro_id and version_id:
            inventory["packages"].append({
                "name": distro_id,
                "version": version_id,
                "source": "etc:os-release",
                "confidence": "HIGH",
            })

    # Debian/Ubuntu packages
    print("  [PACKAGES] Enumerating installed packages...")
    dpkg_out = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
    if dpkg_out:
        for line in dpkg_out.splitlines():
            parts = line.split("\t")
            if len(parts) == 2 and parts[0] and parts[1]:
                inventory["packages"].append({
                    "name": parts[0],
                    "version": parts[1].split("+")[0].split("~")[0],  # strip epoch/distro suffix
                    "source": "dpkg",
                    "confidence": "HIGH",
                })
        print(f"  [dpkg]     Found {len([p for p in inventory['packages'] if p['source']=='dpkg'])} packages")

    # RPM-based (RHEL/CentOS/Fedora/Amazon Linux)
    if not dpkg_out:
        rpm_out = run(["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n"])
        if rpm_out:
            for line in rpm_out.splitlines():
                parts = line.split("\t")
                if len(parts) == 2 and parts[0]:
                    ver = parts[1].split("-")[0] if "-" in parts[1] else parts[1]
                    inventory["packages"].append({
                        "name": parts[0],
                        "version": ver,
                        "source": "rpm",
                        "confidence": "HIGH",
                    })
            print(f"  [rpm]      Found {len([p for p in inventory['packages'] if p['source']=='rpm'])} packages")

    # Snap packages
    snap_out = run(["snap", "list"])
    if snap_out:
        for line in snap_out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                inventory["packages"].append({
                    "name": parts[0],
                    "version": parts[1],
                    "source": "snap",
                    "confidence": "HIGH",
                })

    # Flatpak
    flat_out = run(["flatpak", "list", "--columns=application,version"])
    if flat_out:
        for line in flat_out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                inventory["packages"].append({
                    "name": parts[0].split(".")[-1].lower(),
                    "version": parts[1],
                    "source": "flatpak",
                    "confidence": "MEDIUM",
                })

    # Python packages (pip3)
    pip_out = run([sys.executable, "-m", "pip", "list", "--format=freeze"])
    if pip_out:
        for line in pip_out.splitlines():
            if "==" in line:
                name, _, ver = line.partition("==")
                inventory["packages"].append({
                    "name": name.lower(),
                    "version": ver.strip(),
                    "source": "pip",
                    "confidence": "HIGH",
                })

    print(f"  [DONE]     Total: {len(inventory['packages'])} packages")
    return inventory


# ── Auto-detect and scan ──────────────────────────────────────────────────────

def scan_system(force_os: str = None) -> dict:
    detected_os = force_os or platform.system().lower()

    if "windows" in detected_os:
        print("\n  Detected OS: Windows")
        return scan_windows()
    elif detected_os in ("linux", "darwin"):
        label = "macOS" if detected_os == "darwin" else "Linux"
        print(f"\n  Detected OS: {label}")
        return scan_linux()
    else:
        return {"os_type": "unknown", "packages": [], "errors": [f"Unknown OS: {detected_os}"]}


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="GambitCyber System Scanner")
    parser.add_argument("--os", choices=["windows", "linux", "auto"], default="auto")
    parser.add_argument("--output", choices=["json", "summary"], default="summary")
    args = parser.parse_args()

    print(f"\n{'='*64}")
    print(f"  GambitCyber System Scanner")
    print(f"  Host   : {platform.node()}")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*64}")

    os_arg = None if args.os == "auto" else args.os
    result = scan_system(force_os=os_arg)
    result["hostname"] = platform.node()
    result["timestamp"] = datetime.now().isoformat()

    if args.output == "json":
        print(json.dumps(result, indent=2, default=str))
        return

    print(f"\n  OS       : {result.get('os_info', {}).get('caption') or result.get('os_info', {}).get('pretty_name', 'Unknown')}")
    print(f"  Packages : {len(result.get('packages', []))}")
    if result.get("hotfixes"):
        print(f"  KBs      : {len(result['hotfixes'])} installed")
    if result.get("errors"):
        for e in result["errors"]:
            print(f"  WARNING  : {e}")
    print(f"\n  Tip: run cve_lookup.py --system --cve CVE-XXXX-XXXXX to check against a CVE\n")


if __name__ == "__main__":
    main()
