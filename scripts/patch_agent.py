#!/usr/bin/env python3
"""GambitCyber Patch Management Agent.

Full lifecycle:
  1. Audit  — detect all pending OS patches with severity
  2. Report — show prioritised list with KEV / SLA status
  3. Human Gate — operator must approve EACH patch before it is applied
  4. Pre-patch Snapshot — capture current package state for rollback
  5. Apply  — run the actual package manager command
  6. Verify — confirm new version is installed
  7. Rollback — if apply or verify fails, restore previous state + explain why
  8. Summary — complete log of applied / failed / deferred patches
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone, timedelta

try:
    import requests
except ImportError:
    requests = None


# ── Severity → SLA days ───────────────────────────────────────────────────────

DEFAULT_SLA = {"CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 180}


# ── Audit helpers ─────────────────────────────────────────────────────────────

def check_apt_updates():
    findings = []
    print("[*] Refreshing apt package lists...")
    subprocess.run(["apt-get", "update", "-qq"], capture_output=True, timeout=120)

    result = subprocess.run(
        ["apt", "list", "--upgradable"],
        capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        return [{"package": "apt", "status": "ERROR", "severity": "HIGH",
                 "detail": result.stderr[:200]}]

    for line in result.stdout.strip().splitlines():
        if "Listing..." in line:
            continue
        parts = line.split("/")
        if len(parts) < 2:
            continue
        pkg_name = parts[0]
        tokens = line.split()
        available = tokens[1] if len(tokens) > 1 else "unknown"
        is_security = "security" in line.lower()
        findings.append({
            "package": pkg_name,
            "available_version": available,
            "is_security_update": is_security,
            "severity": "CRITICAL" if is_security else "MEDIUM",
            "platform": "apt",
        })

    sec = sum(1 for f in findings if f.get("is_security_update"))
    print(f"[+] {len(findings)} updates available ({sec} security)")
    return findings


def check_yum_updates():
    findings = []
    print("[*] Checking yum/dnf security updates...")
    for mgr in ["dnf", "yum"]:
        result = subprocess.run(
            [mgr, "check-update", "--security", "-q"],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode in (0, 100):
            for line in result.stdout.strip().splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    findings.append({
                        "package": parts[0],
                        "available_version": parts[1],
                        "repository": parts[2] if len(parts) > 2 else "",
                        "is_security_update": True,
                        "severity": "HIGH",
                        "platform": mgr,
                    })
            break

    print(f"[+] {len(findings)} security updates available")
    return findings


def check_windows_updates():
    """List installed hotfixes and check for pending updates via PowerShell."""
    findings = []
    print("[*] Checking Windows Update status...")

    # Installed hotfixes (history)
    ps_installed = (
        "Get-HotFix | Sort-Object InstalledOn -Descending | "
        "Select-Object -First 20 HotFixID,Description,InstalledOn | "
        "ConvertTo-Json -Compress"
    )
    r = subprocess.run(["powershell", "-Command", ps_installed],
                       capture_output=True, text=True, timeout=120)
    if r.returncode == 0 and r.stdout.strip():
        try:
            hfs = json.loads(r.stdout)
            if isinstance(hfs, dict):
                hfs = [hfs]
            for hf in hfs:
                findings.append({
                    "package": hf.get("HotFixID", ""),
                    "description": hf.get("Description", ""),
                    "installed_on": str(hf.get("InstalledOn", "")),
                    "status": "installed",
                    "severity": "INFO",
                    "platform": "windows",
                })
        except json.JSONDecodeError:
            pass

    # Pending updates (requires PSWindowsUpdate module if available)
    ps_pending = (
        "if (Get-Module -ListAvailable -Name PSWindowsUpdate) { "
        "  Import-Module PSWindowsUpdate; "
        "  Get-WindowsUpdate | Select-Object KB,Title,Size,MsrcSeverity | ConvertTo-Json -Compress "
        "} else { '[]' }"
    )
    r2 = subprocess.run(["powershell", "-Command", ps_pending],
                        capture_output=True, text=True, timeout=120)
    if r2.returncode == 0 and r2.stdout.strip() not in ("", "[]", "null"):
        try:
            pending = json.loads(r2.stdout)
            if isinstance(pending, dict):
                pending = [pending]
            for u in pending:
                sev_map = {
                    "Critical": "CRITICAL", "Important": "HIGH",
                    "Moderate": "MEDIUM", "Low": "LOW",
                }
                raw_sev = u.get("MsrcSeverity") or "Medium"
                findings.append({
                    "package": u.get("KB", ""),
                    "description": u.get("Title", "")[:80],
                    "available_version": u.get("KB", ""),
                    "severity": sev_map.get(raw_sev, "MEDIUM"),
                    "is_security_update": raw_sev in ("Critical", "Important"),
                    "platform": "windows",
                    "status": "pending",
                })
        except json.JSONDecodeError:
            pass

    installed = [f for f in findings if f.get("status") == "installed"]
    pending = [f for f in findings if f.get("status") == "pending"]
    if installed:
        print(f"[+] Latest installed: {installed[0]['package']} ({installed[0].get('installed_on', '')})")
    print(f"[+] {len(pending)} pending Windows updates found")
    return findings


def check_kev_exposure(cve_ids):
    if not requests or not cve_ids:
        return []
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        kev_set = {v["cveID"] for v in resp.json().get("vulnerabilities", [])}
    except Exception:
        return []
    return [
        {"cve_id": c, "in_kev": True, "severity": "CRITICAL",
         "description": "Actively exploited — CISA KEV"}
        for c in cve_ids if c.upper() in kev_set
    ]


# ── Pre-patch snapshot ────────────────────────────────────────────────────────

def capture_snapshot(pkg: dict) -> dict:
    """
    Record the current installed version of a package so we can roll back if
    the patch fails.  Returns a snapshot dict.
    """
    snapshot = {"package": pkg["package"], "platform": pkg.get("platform", ""),
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "previous_version": None}

    platform = pkg.get("platform", "")

    if platform == "apt":
        r = subprocess.run(
            ["dpkg", "-l", pkg["package"]],
            capture_output=True, text=True, timeout=30,
        )
        for line in r.stdout.splitlines():
            if line.startswith("ii"):
                parts = line.split()
                snapshot["previous_version"] = parts[2] if len(parts) > 2 else None
                break

    elif platform in ("dnf", "yum"):
        r = subprocess.run(
            ["rpm", "-q", "--queryformat", "%{VERSION}-%{RELEASE}", pkg["package"]],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode == 0:
            snapshot["previous_version"] = r.stdout.strip()

    elif platform == "windows":
        snapshot["previous_version"] = pkg.get("installed_on", "pre-patch")

    return snapshot


# ── Apply helpers ─────────────────────────────────────────────────────────────

def apply_apt(package: str) -> tuple[bool, str]:
    r = subprocess.run(
        ["apt-get", "install", "--only-upgrade", "-y", package],
        capture_output=True, text=True, timeout=300,
    )
    if r.returncode == 0:
        return True, "apt-get install succeeded"
    return False, (r.stderr or r.stdout)[:400]


def apply_yum(package: str, mgr: str = "dnf") -> tuple[bool, str]:
    r = subprocess.run(
        [mgr, "update", "-y", package],
        capture_output=True, text=True, timeout=300,
    )
    if r.returncode == 0:
        return True, f"{mgr} update succeeded"
    return False, (r.stderr or r.stdout)[:400]


def apply_windows(kb: str) -> tuple[bool, str]:
    ps = (
        f"if (Get-Module -ListAvailable -Name PSWindowsUpdate) {{"
        f"  Import-Module PSWindowsUpdate; "
        f"  Install-WindowsUpdate -KBArticleID '{kb}' -AcceptAll -AutoReboot:$false | Out-String"
        f"}} else {{"
        f"  Write-Output 'PSWindowsUpdate module not installed. Run: Install-Module PSWindowsUpdate'"
        f"}}"
    )
    r = subprocess.run(
        ["powershell", "-Command", ps],
        capture_output=True, text=True, timeout=600,
    )
    output = (r.stdout + r.stderr).strip()
    if r.returncode == 0 and "not installed" not in output.lower():
        return True, output[:400]
    return False, output[:400]


# ── Verify helpers ────────────────────────────────────────────────────────────

def verify_patch(pkg: dict, snapshot: dict) -> tuple[bool, str]:
    """Confirm the new version differs from the pre-patch snapshot."""
    platform = pkg.get("platform", "")
    package = pkg["package"]

    if platform == "apt":
        r = subprocess.run(["dpkg", "-l", package],
                           capture_output=True, text=True, timeout=30)
        for line in r.stdout.splitlines():
            if line.startswith("ii"):
                parts = line.split()
                new_ver = parts[2] if len(parts) > 2 else ""
                if new_ver and new_ver != snapshot.get("previous_version"):
                    return True, f"Updated to {new_ver}"
                return False, f"Version unchanged ({new_ver}) — patch may have failed silently"
        return False, "Package not found after apply — unexpected state"

    elif platform in ("dnf", "yum"):
        r = subprocess.run(
            ["rpm", "-q", "--queryformat", "%{VERSION}-%{RELEASE}", package],
            capture_output=True, text=True, timeout=30,
        )
        new_ver = r.stdout.strip()
        if new_ver and new_ver != snapshot.get("previous_version"):
            return True, f"Updated to {new_ver}"
        return False, f"Version unchanged ({new_ver})"

    elif platform == "windows":
        # For Windows, trust the apply step's return code
        return True, "Windows Update reported success"

    return True, "Verification skipped (unsupported platform)"


# ── Rollback helpers ──────────────────────────────────────────────────────────

def rollback_patch(pkg: dict, snapshot: dict) -> tuple[bool, str]:
    """
    Restore the package to its pre-patch version.  Returns (success, detail).
    """
    platform = pkg.get("platform", "")
    package = pkg["package"]
    prev = snapshot.get("previous_version")

    if not prev:
        return False, "No previous version recorded — cannot rollback automatically"

    if platform == "apt":
        r = subprocess.run(
            ["apt-get", "install", "-y", f"{package}={prev}"],
            capture_output=True, text=True, timeout=300,
        )
        if r.returncode == 0:
            return True, f"Rolled back {package} to {prev}"
        # If exact version is gone from repos, use apt-get's history
        r2 = subprocess.run(
            ["apt-get", "install", "--only-upgrade", "-y", package],
            capture_output=True, text=True, timeout=300,
        )
        return r2.returncode == 0, (r2.stderr or r2.stdout)[:300]

    elif platform in ("dnf", "yum"):
        # dnf history undo is the safest rollback
        r = subprocess.run(
            [platform, "history", "undo", "last", "-y"],
            capture_output=True, text=True, timeout=300,
        )
        if r.returncode == 0:
            return True, f"Rolled back via {platform} history undo"
        # Fallback: downgrade
        r2 = subprocess.run(
            [platform, "downgrade", "-y", f"{package}-{prev}"],
            capture_output=True, text=True, timeout=300,
        )
        return r2.returncode == 0, (r2.stderr or r2.stdout)[:300]

    elif platform == "windows":
        kb_num = package.replace("KB", "").replace("kb", "")
        msg = (
            f"Windows patches cannot be rolled back automatically. "
            f"Manually uninstall {package} from Control Panel > "
            f"View Installed Updates, or run: "
            f"wusa /uninstall /kb:{kb_num} /quiet /norestart"
        )
        return False, msg

    return False, "Rollback not supported on this platform"


# ── Human patch approval gate ─────────────────────────────────────────────────

FAILURE_REASONS = {
    "dependency_conflict": (
        "Package dependency conflict detected. Applying this update would "
        "break one or more currently installed packages. Resolve dependency "
        "conflicts before retrying."
    ),
    "insufficient_space": (
        "Insufficient disk space to download or extract the update. "
        "Free at least 500 MB and retry."
    ),
    "network_error": (
        "Could not reach the package repository. Check network connectivity "
        "and proxy settings, then retry."
    ),
    "signature_mismatch": (
        "Package signature verification failed. The package may be corrupt "
        "or tampered. Do not install — contact your package maintainer."
    ),
    "service_restart_required": (
        "The patch requires a service restart that was blocked by a running "
        "process. Schedule a maintenance window and retry with services stopped."
    ),
    "reboot_required": (
        "A system reboot is required to complete the patch. Schedule a "
        "maintenance window and apply during the next reboot cycle."
    ),
    "unknown": (
        "The package manager returned a non-zero exit code with an unrecognised "
        "error. Review the error output above, check the system logs "
        "(journalctl -xe / Event Viewer), and retry after resolving the root cause."
    ),
}


def classify_failure(error_output: str) -> str:
    """Map raw error output to a known failure category."""
    out = error_output.lower()
    if "dependency" in out or "conflict" in out or "breaks" in out:
        return "dependency_conflict"
    if "no space" in out or "disk" in out or "enospc" in out:
        return "insufficient_space"
    if "network" in out or "unable to connect" in out or "could not resolve" in out:
        return "network_error"
    if "signature" in out or "gpg" in out or "hash sum mismatch" in out:
        return "signature_mismatch"
    if "reboot" in out or "restart required" in out:
        return "reboot_required"
    if "locked" in out or "lock" in out or "running" in out:
        return "service_restart_required"
    return "unknown"


def request_patch_approval(pkg: dict, sla_days: dict) -> str:
    """
    Print a patch summary and ask the operator for approval.
    Returns: 'yes' | 'no' | 'quit'
    """
    severity = pkg.get("severity", "MEDIUM")
    package = pkg.get("package", "unknown")
    available = pkg.get("available_version", "latest")
    is_security = pkg.get("is_security_update", False)
    sla = sla_days.get(severity, 90)
    kev_flag = "  [CISA KEV — ACTIVELY EXPLOITED]" if pkg.get("kev_match") else ""

    print(f"\n{'!'*64}")
    print(f"  [!] HUMAN INTERVENTION REQUIRED — PATCH APPROVAL GATE")
    print(f"{'!'*64}")
    print(f"  Package   : {package}")
    print(f"  Update to : {available}")
    print(f"  Severity  : {severity}{kev_flag}")
    print(f"  Security  : {'YES' if is_security else 'No'}")
    print(f"  SLA target: Patch within {sla} days")
    if pkg.get("description"):
        print(f"  Details   : {pkg['description'][:80]}")
    print(f"{'!'*64}")

    try:
        answer = input(
            f"\n  Options: YES = apply patch now | NO = defer (enter reason) | QUIT = stop all\n"
            f"  Your choice: "
        ).strip().upper()
    except (EOFError, KeyboardInterrupt):
        answer = "QUIT"

    return answer


def record_deferral_reason(package: str) -> str:
    """Ask operator why they are deferring this patch."""
    try:
        reason = input(
            f"  Why are you deferring '{package}'? (press Enter to use 'Deferred by operator'): "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        reason = ""
    return reason or "Deferred by operator"


# ── Print helpers ─────────────────────────────────────────────────────────────

def print_audit_table(findings: list, kev_ids: set) -> None:
    print(f"\n{'='*64}")
    print(f"  PENDING PATCHES — sorted by severity")
    print(f"{'='*64}")
    print(f"  {'Severity':<10} {'Package':<30} {'Available':<20} KEV")
    print(f"  {'─'*9} {'─'*29} {'─'*19} {'─'*3}")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    for f in sorted(findings, key=lambda x: order.get(x.get("severity", "INFO"), 5)):
        if f.get("status") == "installed":
            continue
        kev = "YES" if f.get("package", "") in kev_ids else ""
        print(f"  {f.get('severity','?'):<10} {f.get('package',''):<30}"
              f" {f.get('available_version','latest'):<20} {kev}")
    print(f"{'='*64}")


def print_patch_summary(results: list) -> None:
    applied  = [r for r in results if r["outcome"] == "APPLIED"]
    failed   = [r for r in results if r["outcome"] == "FAILED"]
    deferred = [r for r in results if r["outcome"] == "DEFERRED"]
    rolled   = [r for r in results if r["outcome"] == "ROLLED_BACK"]

    print(f"\n{'='*64}")
    print(f"  PATCH SESSION SUMMARY")
    print(f"{'='*64}")
    print(f"  Applied   : {len(applied)}")
    print(f"  Failed    : {len(failed)}")
    print(f"  Rolled back: {len(rolled)}")
    print(f"  Deferred  : {len(deferred)}")

    if applied:
        print(f"\n  APPLIED:")
        for r in applied:
            print(f"    [OK] {r['package']} — {r['detail']}")

    if failed or rolled:
        print(f"\n  FAILED / ROLLED BACK:")
        for r in failed + rolled:
            print(f"    [FAIL] {r['package']}")
            print(f"      Error  : {r['error'][:120]}")
            print(f"      Reason : {r['reason']}")
            if r.get("rollback_detail"):
                print(f"      Rollback: {r['rollback_detail']}")

    if deferred:
        print(f"\n  DEFERRED:")
        for r in deferred:
            print(f"    [SKIP] {r['package']} — {r['reason']}")

    print(f"{'='*64}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="GambitCyber patch management agent — audit, approve, apply, verify, rollback"
    )
    parser.add_argument("--platform", choices=["auto", "apt", "yum", "windows"],
                        default="auto")
    parser.add_argument("--cves", nargs="+", help="CVE IDs to cross-reference against CISA KEV")
    parser.add_argument("--sla-critical", type=int, default=7)
    parser.add_argument("--sla-high", type=int, default=30)
    parser.add_argument("--output", "-o", help="Save JSON report to this path")
    parser.add_argument("--audit-only", action="store_true",
                        help="Report pending patches without applying anything")
    args = parser.parse_args()

    # ── Detect platform ───────────────────────────────────────────────────────
    platform = args.platform
    if platform == "auto":
        if sys.platform == "win32":
            platform = "windows"
        elif os.path.isfile("/usr/bin/apt") or os.path.isfile("/usr/bin/apt-get"):
            platform = "apt"
        elif os.path.isfile("/usr/bin/dnf") or os.path.isfile("/usr/bin/yum"):
            platform = "yum"
        else:
            print("[!] Cannot detect package manager", file=sys.stderr)
            sys.exit(1)

    print(f"\n{'='*64}")
    print(f"  GambitCyber Patch Management Agent")
    print(f"  Platform : {platform.upper()}  |  {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    print(f"{'='*64}")

    # ── Phase 1: Audit ────────────────────────────────────────────────────────
    if platform == "apt":
        findings = check_apt_updates()
    elif platform == "yum":
        findings = check_yum_updates()
    else:
        findings = check_windows_updates()

    kev_findings = check_kev_exposure(args.cves or [])
    kev_ids = {k["cve_id"] for k in kev_findings}

    # Tag KEV matches onto findings
    for f in findings:
        f["kev_match"] = f.get("package", "") in kev_ids

    sla_days = {
        "CRITICAL": args.sla_critical,
        "HIGH": args.sla_high,
        "MEDIUM": 90,
        "LOW": 180,
    }

    # Filter to actionable (not already-installed history entries)
    actionable = [f for f in findings if f.get("status") != "installed"]

    if not actionable:
        print("\n  [+] System is fully patched. No pending updates found.")
        return

    print_audit_table(findings, kev_ids)

    if args.audit_only:
        print("\n  [--audit-only] Reporting complete. No patches applied.")
        return

    # ── Phase 2: Human gate + apply loop ─────────────────────────────────────
    results = []
    quit_all = False

    # Process CRITICAL + KEV first
    priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    ordered = sorted(actionable, key=lambda x: priority_order.get(x.get("severity", "INFO"), 5))

    for pkg in ordered:
        if quit_all:
            results.append({
                "package": pkg["package"],
                "outcome": "DEFERRED",
                "reason": "Operator quit the patch session",
                "detail": "",
                "error": "",
                "rollback_detail": None,
            })
            continue

        answer = request_patch_approval(pkg, sla_days)

        if answer == "QUIT":
            quit_all = True
            results.append({
                "package": pkg["package"],
                "outcome": "DEFERRED",
                "reason": "Operator quit the patch session",
                "detail": "",
                "error": "",
                "rollback_detail": None,
            })
            continue

        if answer != "YES":
            reason = record_deferral_reason(pkg["package"])
            results.append({
                "package": pkg["package"],
                "outcome": "DEFERRED",
                "reason": reason,
                "detail": "",
                "error": "",
                "rollback_detail": None,
            })
            print(f"  [DEFERRED] {pkg['package']} — {reason}")
            continue

        # ── Phase 3: Pre-patch snapshot ───────────────────────────────────────
        print(f"\n  [1/3] Capturing pre-patch state for {pkg['package']}...")
        snapshot = capture_snapshot(pkg)
        print(f"        Previous version: {snapshot.get('previous_version') or 'unknown'}")

        # ── Phase 4: Apply ────────────────────────────────────────────────────
        print(f"  [2/3] Applying patch: {pkg['package']} → {pkg.get('available_version', 'latest')}...")
        package = pkg["package"]
        if platform == "apt":
            ok, detail = apply_apt(package)
        elif platform in ("dnf", "yum"):
            ok, detail = apply_yum(package, mgr=platform)
        else:
            ok, detail = apply_windows(package)

        if not ok:
            # ── Phase 5a: Apply failed → rollback ─────────────────────────────
            failure_cat = classify_failure(detail)
            reason_text = FAILURE_REASONS[failure_cat]
            print(f"\n  [FAIL] Patch failed — {failure_cat.replace('_',' ').upper()}")
            print(f"  Error   : {detail[:200]}")
            print(f"  Reason  : {reason_text}")
            print(f"\n  [ROLLBACK] Restoring {package} to {snapshot.get('previous_version')}...")
            rb_ok, rb_detail = rollback_patch(pkg, snapshot)
            if rb_ok:
                print(f"  [OK] Rollback successful — {rb_detail}")
            else:
                print(f"  [!] Rollback failed — {rb_detail}")
                print(f"  MANUAL ACTION REQUIRED: restore {package} "
                      f"to version {snapshot.get('previous_version')} manually.")

            results.append({
                "package": package,
                "outcome": "ROLLED_BACK" if rb_ok else "FAILED",
                "reason": reason_text,
                "error": detail[:300],
                "detail": "",
                "rollback_detail": rb_detail,
            })
            continue

        # ── Phase 5b: Verify ──────────────────────────────────────────────────
        print(f"  [3/3] Verifying patch for {package}...")
        ver_ok, ver_detail = verify_patch(pkg, snapshot)

        if not ver_ok:
            failure_cat = "unknown"
            reason_text = (
                f"Patch appeared to apply (exit 0) but version did not change. "
                f"{ver_detail}. "
                + FAILURE_REASONS["unknown"]
            )
            print(f"  [FAIL] Verification failed — {ver_detail}")
            print(f"  [ROLLBACK] Rolling back {package}...")
            rb_ok, rb_detail = rollback_patch(pkg, snapshot)
            print(f"  Rollback: {'OK' if rb_ok else 'FAILED'} — {rb_detail}")
            results.append({
                "package": package,
                "outcome": "ROLLED_BACK" if rb_ok else "FAILED",
                "reason": reason_text,
                "error": ver_detail,
                "detail": "",
                "rollback_detail": rb_detail,
            })
            continue

        print(f"  [OK] Patch applied and verified — {ver_detail}")
        results.append({
            "package": package,
            "outcome": "APPLIED",
            "reason": "",
            "error": "",
            "detail": ver_detail,
            "rollback_detail": None,
        })

    # ── Phase 6: Summary ──────────────────────────────────────────────────────
    print_patch_summary(results)

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": "GambitCyber Patch Management Agent",
        "platform": platform,
        "audit": findings,
        "kev_exposure": kev_findings,
        "patch_session": results,
        "totals": {
            "applied": sum(1 for r in results if r["outcome"] == "APPLIED"),
            "failed": sum(1 for r in results if r["outcome"] == "FAILED"),
            "rolled_back": sum(1 for r in results if r["outcome"] == "ROLLED_BACK"),
            "deferred": sum(1 for r in results if r["outcome"] == "DEFERRED"),
        },
    }

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[+] Full report saved to {args.output}")


if __name__ == "__main__":
    main()
