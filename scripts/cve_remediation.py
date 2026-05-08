#!/usr/bin/env python3
"""
GambitCyber CVE Remediation Engine — Steps 4-6
Handles: patch planning, execution (with human approval gate), validation, rollback.
Works for local projects AND remote targets (provides specific remote patching commands).

Usage:
  --plan       Generate patch plan (read this before asking user to approve)
  --execute    Apply patches (run only after human approval)
  --validate   Verify patch was successful
  --rollback   Restore from backup if validation fails
  --remote     Remote target URL/IP (adds remote-specific patch commands to plan)

Examples:
  python cve_remediation.py --plan --cve CVE-2022-29078 --project ./myapp --packages ejs:3.1.6:3.1.10
  python cve_remediation.py --plan --cve CVE-2026-41940 --remote https://1.2.3.4:2087 --packages cpanel:11.102:latest
  python cve_remediation.py --execute --cve CVE-2022-29078 --project ./myapp --packages ejs:3.1.6:3.1.10
  python cve_remediation.py --validate --cve CVE-2022-29078 --project ./myapp
  python cve_remediation.py --rollback --project ./myapp --backup-id <timestamp>
"""

import os
import sys
import json
import re
import shutil
import argparse
import subprocess
import time
from pathlib import Path
from datetime import datetime

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except AttributeError:
    pass

# Where backups are stored (relative to the project)
BACKUP_ROOT = ".gambitcyber-backups"


# ── Backup helpers ────────────────────────────────────────────────────────────

def create_backup(project_path: Path, packages: list, cve_id: str) -> str:
    """
    Snapshot the files that will be changed before patching.
    Returns a backup ID (timestamp string).
    """
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = project_path / BACKUP_ROOT / f"{cve_id}_{ts}"
    backup_dir.mkdir(parents=True, exist_ok=True)

    backed_up = []

    # Always backup package manifests
    for fname in ("package.json", "package-lock.json", "requirements.txt", "Pipfile.lock", "poetry.lock"):
        src = project_path / fname
        if src.exists():
            shutil.copy2(src, backup_dir / fname)
            backed_up.append(fname)

    # Backup static asset files if packages are static-origin
    for pkg in packages:
        if pkg.get("source", "").startswith("static:"):
            rel_path = pkg["source"].replace("static:", "")
            src = project_path / rel_path
            if src.exists():
                dest = backup_dir / Path(rel_path).name
                shutil.copy2(src, dest)
                backed_up.append(rel_path)

    # Save metadata
    meta = {
        "backup_id": ts,
        "cve_id": cve_id,
        "timestamp": datetime.now().isoformat(),
        "project": str(project_path),
        "packages_to_patch": packages,
        "files_backed_up": backed_up,
    }
    with open(backup_dir / "backup_meta.json", "w") as f:
        json.dump(meta, f, indent=2)

    return ts


def restore_backup(project_path: Path, backup_id: str, cve_id: str) -> dict:
    """Restore files from a backup. Returns result dict."""
    backup_dir = project_path / BACKUP_ROOT / f"{cve_id}_{backup_id}"
    if not backup_dir.exists():
        # Try partial match
        for d in (project_path / BACKUP_ROOT).iterdir():
            if backup_id in d.name:
                backup_dir = d
                break
        else:
            return {"success": False, "error": f"Backup not found: {backup_id}"}

    try:
        meta_path = backup_dir / "backup_meta.json"
        with open(meta_path) as f:
            meta = json.load(f)
    except Exception:
        meta = {"files_backed_up": []}

    restored = []
    for fname in meta.get("files_backed_up", []):
        src = backup_dir / Path(fname).name
        dest = project_path / fname
        if src.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            restored.append(fname)

    return {"success": True, "restored": restored, "backup_id": backup_id}


# ── Package parsing ───────────────────────────────────────────────────────────

def parse_packages_arg(packages_str: str) -> list:
    """
    Parse --packages argument.
    Format: name:current_version:safe_version[,name:current:safe]
    Returns list of dicts.
    """
    packages = []
    for item in packages_str.split(","):
        parts = item.strip().split(":")
        if len(parts) >= 3:
            packages.append({
                "name": parts[0],
                "current_version": parts[1],
                "safe_version": parts[2],
                "source": parts[3] if len(parts) > 3 else "unknown",
            })
        elif len(parts) == 2:
            packages.append({
                "name": parts[0],
                "current_version": parts[1],
                "safe_version": "latest",
                "source": "unknown",
            })
    return packages


# ── Remote patching guides ────────────────────────────────────────────────────

REMOTE_PATCH_GUIDES = {
    "cpanel": {
        "method": "WHM Update Interface or SSH",
        "steps": [
            "WHM UI: Login → Server Configuration → Update Preferences → Force Update",
            "SSH:   /scripts/upcp --force",
            "Verify: /usr/local/cpanel/cpanel --version",
        ],
        "rollback": "WHM UI: Server Configuration → Update Preferences → set to Stable tier and rollback",
        "docs": "https://docs.cpanel.net/whm/server-configuration/update-preferences/",
    },
    "whm": {
        "method": "WHM auto-update or SSH",
        "steps": [
            "SSH: /scripts/upcp --force",
            "WHM UI: Home → Server Configuration → Update Preferences",
        ],
        "rollback": "cPanel/WHM does not support automatic rollback — restore from server snapshot",
        "docs": "https://docs.cpanel.net/installation-guide/system-requirements-cloudlinux/",
    },
    "wordpress": {
        "method": "WP Admin Dashboard or WP-CLI",
        "steps": [
            "WP Admin: Dashboard → Updates → Update Now",
            "WP-CLI:  wp core update",
            "WP-CLI:  wp plugin update --all",
            "WP-CLI:  wp theme update --all",
        ],
        "rollback": "Restore from backup: wp db import backup.sql && wp core download --version=<prev>",
        "docs": "https://wordpress.org/support/article/updating-wordpress/",
    },
    "apache": {
        "method": "OS package manager",
        "steps": [
            "Debian/Ubuntu: apt update && apt upgrade apache2",
            "RHEL/CentOS:   yum update httpd  (or dnf update httpd)",
            "Verify:        apache2 -v  or  httpd -v",
        ],
        "rollback": "apt install apache2=<previous-version>  or  yum downgrade httpd",
        "docs": "https://httpd.apache.org/security/vulnerabilities_24.html",
    },
    "nginx": {
        "method": "OS package manager",
        "steps": [
            "Debian/Ubuntu: apt update && apt upgrade nginx",
            "RHEL/CentOS:   yum update nginx",
            "Verify:        nginx -v",
        ],
        "rollback": "apt install nginx=<previous-version>",
        "docs": "https://nginx.org/en/security_advisories.html",
    },
    "php": {
        "method": "OS package manager or phpbrew",
        "steps": [
            "Debian/Ubuntu: apt update && apt upgrade php<version>",
            "RHEL/CentOS:   yum update php",
            "cPanel server: WHM → Software → EasyApache 4 → update PHP profile",
            "Verify:        php -v",
        ],
        "rollback": "apt install php=<previous-version> or revert EasyApache profile",
        "docs": "https://www.php.net/supported-versions.php",
    },
    "drupal": {
        "method": "Composer or Admin UI",
        "steps": [
            "Composer: composer update drupal/core --with-dependencies",
            "Drush:    drush up drupal",
            "Verify:   drush status | grep 'Drupal version'",
        ],
        "rollback": "git revert or composer install from previous composer.lock",
        "docs": "https://www.drupal.org/security",
    },
    "joomla": {
        "method": "Joomla Admin Panel",
        "steps": [
            "Admin: Extensions → Update → Find Updates → Update Selected",
            "CLI:   php cli/joomla.php extension:updatesite",
        ],
        "rollback": "Restore from Akeeba Backup or file/DB snapshot",
        "docs": "https://developer.joomla.org/security-centre/",
    },
    "jenkins": {
        "method": "Jenkins Update Center or package manager",
        "steps": [
            "Web UI: Manage Jenkins → Manage Plugins → Updates tab → Update all",
            "Debian: apt update && apt upgrade jenkins",
            "WAR:    Download new jenkins.war and replace existing",
        ],
        "rollback": "Restore jenkins.war backup and restart service",
        "docs": "https://www.jenkins.io/security/advisories/",
    },
    "gitlab": {
        "method": "OS package manager",
        "steps": [
            "Omnibus: apt update && apt install gitlab-ee  (or gitlab-ce)",
            "Verify:  gitlab-rake gitlab:env:info | grep 'GitLab version'",
            "Follow GitLab upgrade path for major version jumps",
        ],
        "rollback": "gitlab-ctl stop && restore from backup",
        "docs": "https://about.gitlab.com/releases/categories/releases/",
    },
}


def get_remote_patch_guide(software_name: str) -> dict:
    """Return patching guide for the detected remote software."""
    name = software_name.lower().replace("-", "").replace("_", "")
    for key, guide in REMOTE_PATCH_GUIDES.items():
        if key in name or name in key:
            return guide
    return {
        "method": "Manual patch — refer to vendor advisory",
        "steps": [
            "Check the vendor's security advisory for this CVE",
            "Apply the recommended patch or upgrade to the fixed version",
            "Restart affected services after patching",
        ],
        "rollback": "Restore from system snapshot or backup taken before patching",
        "docs": "https://nvd.nist.gov/",
    }


def generate_remote_actions(remote_target: str, packages: list, cve_id: str) -> list:
    """Build patch actions for a remote target."""
    actions = []
    for pkg in packages:
        name = pkg["name"]
        current = pkg.get("current_version", "?")
        safe = pkg.get("safe_version", "latest")
        guide = get_remote_patch_guide(name)
        actions.append({
            "type": "remote",
            "target": remote_target,
            "package": name,
            "current_version": current,
            "safe_version": safe,
            "patch_method": guide["method"],
            "steps": guide["steps"],
            "rollback": guide["rollback"],
            "docs": guide.get("docs", ""),
            "risk": "Review vendor changelog for breaking changes before applying",
        })
    return actions


# ── Patch plan ────────────────────────────────────────────────────────────────

def generate_plan(project_path: Path, cve_id: str, packages: list,
                  remote_target: str = None) -> dict:
    """Build a human-readable patch plan. This is shown to the user for approval."""
    actions = []

    # Remote target: use software-specific patching guides
    if remote_target:
        actions = generate_remote_actions(remote_target, packages, cve_id)
    else:
        for pkg in packages:
            name = pkg["name"]
            current = pkg.get("current_version", "?")
            safe = pkg.get("safe_version", "latest")
            source = pkg.get("source", "")

            if "static:" in source:
                rel_path = source.replace("static:", "")
                actions.append({
                    "type": "static_asset",
                    "package": name,
                    "file": rel_path,
                    "current_version": current,
                    "safe_version": safe,
                    "command": f"Replace {rel_path} with {name}@{safe} (download from CDN or npm)",
                    "risk": "LOW — static file replacement, no dependency graph changes",
                    "breaking_changes": "Verify API compatibility between versions",
                })
            elif (project_path / "package.json").exists():
                actions.append({
                    "type": "npm",
                    "package": name,
                    "current_version": current,
                    "safe_version": safe,
                    "command": f"npm install {name}@{safe}",
                    "risk": "MEDIUM — updates package-lock.json and node_modules",
                    "breaking_changes": f"Check {name} changelog for breaking changes between {current} → {safe}",
                })
            elif (project_path / "requirements.txt").exists():
                actions.append({
                    "type": "pip",
                    "package": name,
                    "current_version": current,
                    "safe_version": safe,
                    "command": f"pip install {name}=={safe}",
                    "risk": "MEDIUM — may affect other packages that depend on this version",
                    "breaking_changes": f"Check {name} changelog for breaking changes between {current} → {safe}",
                })

    # Check for test command
    test_command = None
    pkg_json = project_path / "package.json"
    if pkg_json.exists():
        try:
            with open(pkg_json) as f:
                data = json.load(f)
            test_cmd = data.get("scripts", {}).get("test")
            if test_cmd and "no test" not in test_cmd.lower():
                test_command = f"npm test"
        except Exception:
            pass

    plan = {
        "cve_id": cve_id,
        "project": str(project_path),
        "generated_at": datetime.now().isoformat(),
        "total_actions": len(actions),
        "actions": actions,
        "backup_plan": f"Backup will be created at {project_path / BACKUP_ROOT / f'{cve_id}_<timestamp>'}",
        "test_command": test_command or "No test command configured — manual validation required",
        "approval_required": True,
        "rollback_available": True,
        "estimated_time": f"{len(actions) * 30} – {len(actions) * 120} seconds",
    }

    return plan


def print_plan(plan: dict):
    print(f"\n{'='*66}")
    print(f"  PATCH PLAN — {plan['cve_id']}")
    print(f"  Project: {plan['project']}")
    print(f"  Actions: {plan['total_actions']}")
    print(f"{'='*66}")
    for i, action in enumerate(plan["actions"], 1):
        print(f"\n  [{i}] {action['package']} {action['current_version']} → {action['safe_version']}")
        print(f"      Type    : {action['type']}")
        print(f"      Command : {action['command']}")
        print(f"      Risk    : {action['risk']}")
        print(f"      Notes   : {action['breaking_changes']}")
    print(f"\n  Backup  : {plan['backup_plan']}")
    print(f"  Tests   : {plan['test_command']}")
    print(f"  Est. time: {plan['estimated_time']}")
    print(f"\n  *** HUMAN APPROVAL REQUIRED BEFORE EXECUTION ***")
    print(f"  Tell the agent 'proceed', 'approve', or 'yes' to execute.")
    print(f"{'='*66}\n")


# ── Execute patches ───────────────────────────────────────────────────────────

def run_cmd(cmd: list, cwd: str, timeout: int = 120) -> dict:
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "success": result.returncode == 0,
            "stdout": result.stdout[-2000:],
            "stderr": result.stderr[-1000:],
            "returncode": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Command timed out", "stdout": "", "stderr": ""}
    except FileNotFoundError as e:
        return {"success": False, "error": str(e), "stdout": "", "stderr": ""}


def execute_npm_patch(project_path: Path, pkg_name: str, safe_version: str) -> dict:
    print(f"  → npm install {pkg_name}@{safe_version}")
    return run_cmd(["npm", "install", f"{pkg_name}@{safe_version}"], str(project_path))


def execute_pip_patch(project_path: Path, pkg_name: str, safe_version: str) -> dict:
    print(f"  → pip install {pkg_name}=={safe_version}")
    spec = f"{pkg_name}=={safe_version}" if safe_version != "latest" else pkg_name
    result = run_cmd([sys.executable, "-m", "pip", "install", spec], str(project_path))
    if result["success"]:
        # Update requirements.txt
        req_file = project_path / "requirements.txt"
        if req_file.exists():
            with open(req_file) as f:
                lines = f.readlines()
            with open(req_file, "w") as f:
                for line in lines:
                    if re.match(rf"^{re.escape(pkg_name)}\s*[=><!]", line, re.IGNORECASE):
                        f.write(f"{pkg_name}=={safe_version}\n")
                    else:
                        f.write(line)
    return result


def execute_patches(project_path: Path, cve_id: str, packages: list) -> dict:
    """Apply all patches. Requires backup to be created first."""
    print(f"\n{'='*66}")
    print(f"  EXECUTING PATCHES — {cve_id}")
    print(f"{'='*66}")

    # Create backup before touching anything
    print("\n  Creating backup...")
    backup_id = create_backup(project_path, packages, cve_id)
    print(f"  Backup ID: {backup_id}")

    results = []
    all_success = True

    for pkg in packages:
        name = pkg["name"]
        safe = pkg.get("safe_version", "latest")
        source = pkg.get("source", "")

        print(f"\n  Patching: {name} → {safe}")

        if "static:" in source:
            rel_path = source.replace("static:", "")
            results.append({
                "package": name,
                "action": "static_asset",
                "file": rel_path,
                "success": None,
                "note": f"Static file replacement requires manual download of {name}@{safe}. "
                        f"Replace {rel_path} with the patched version.",
            })
            print(f"  [MANUAL] Static asset — see note above")

        elif (project_path / "package.json").exists():
            r = execute_npm_patch(project_path, name, safe)
            results.append({"package": name, "action": "npm", **r})
            if not r["success"]:
                all_success = False
                print(f"  [FAIL] {r.get('stderr', r.get('error', ''))[:200]}")
            else:
                print(f"  [OK]")

        elif (project_path / "requirements.txt").exists():
            r = execute_pip_patch(project_path, name, safe)
            results.append({"package": name, "action": "pip", **r})
            if not r["success"]:
                all_success = False
                print(f"  [FAIL] {r.get('stderr', r.get('error', ''))[:200]}")
            else:
                print(f"  [OK]")

    log = {
        "cve_id": cve_id,
        "executed_at": datetime.now().isoformat(),
        "backup_id": backup_id,
        "all_success": all_success,
        "results": results,
    }

    log_path = project_path / BACKUP_ROOT / f"{cve_id}_{backup_id}" / "execution_log.json"
    try:
        with open(log_path, "w") as f:
            json.dump(log, f, indent=2)
    except Exception:
        pass

    status = "SUCCESS" if all_success else "PARTIAL FAILURE"
    print(f"\n  Execution status: {status}")
    print(f"  Backup ID (for rollback): {backup_id}")
    print(f"{'='*66}\n")

    return log


# ── Validate ──────────────────────────────────────────────────────────────────

def validate_patch(project_path: Path, cve_id: str, packages: list) -> dict:
    """
    Re-run cve_lookup against the patched project and run tests if available.
    """
    print(f"\n{'='*66}")
    print(f"  VALIDATING PATCH — {cve_id}")
    print(f"{'='*66}")

    result = {"cve_id": cve_id, "validated_at": datetime.now().isoformat(),
              "cve_check": {}, "tests": {}, "overall": "UNKNOWN"}

    # Re-run CVE lookup
    cve_lookup_script = Path(__file__).parent / "cve_lookup.py"
    print(f"\n  Re-scanning with cve_lookup.py --cve {cve_id}...")
    r = run_cmd(
        [sys.executable, str(cve_lookup_script), str(project_path), "--cve", cve_id, "--output", "json"],
        str(project_path),
        timeout=60,
    )

    if r["success"]:
        try:
            cve_result = json.loads(r["stdout"])
            affected = cve_result.get("affected", [])
            possibly = cve_result.get("possibly_affected", [])
            if not affected and not possibly:
                result["cve_check"] = {"status": "PASS", "message": "No affected packages found after patch"}
                print("  CVE check: PASS — no affected packages detected")
            else:
                remaining = [p["name"] for p in affected + possibly]
                result["cve_check"] = {
                    "status": "FAIL",
                    "message": f"Still affected: {', '.join(remaining)}",
                }
                print(f"  CVE check: FAIL — still affected: {', '.join(remaining)}")
        except json.JSONDecodeError:
            result["cve_check"] = {"status": "UNKNOWN", "message": "Could not parse CVE lookup output"}
    else:
        result["cve_check"] = {"status": "UNKNOWN", "message": "CVE lookup script failed to run"}

    # Run tests if available
    pkg_json = project_path / "package.json"
    if pkg_json.exists():
        try:
            with open(pkg_json) as f:
                pkg_data = json.load(f)
            test_cmd = pkg_data.get("scripts", {}).get("test", "")
            if test_cmd and "no test" not in test_cmd.lower() and "echo" not in test_cmd.lower():
                print(f"\n  Running: npm test")
                tr = run_cmd(["npm", "test", "--", "--forceExit"], str(project_path), timeout=180)
                result["tests"] = {
                    "status": "PASS" if tr["success"] else "FAIL",
                    "output": tr.get("stdout", "")[-500:],
                }
                print(f"  Tests: {'PASS' if tr['success'] else 'FAIL'}")
            else:
                result["tests"] = {"status": "SKIPPED", "message": "No test command configured"}
        except Exception:
            result["tests"] = {"status": "SKIPPED", "message": "Could not read package.json"}

    # Overall
    cve_ok = result["cve_check"].get("status") == "PASS"
    tests_ok = result["tests"].get("status") in ("PASS", "SKIPPED")

    if cve_ok and tests_ok:
        result["overall"] = "PASS"
        print(f"\n  Overall: PASS — patch is validated")
    elif not cve_ok:
        result["overall"] = "FAIL"
        print(f"\n  Overall: FAIL — CVE still present, consider rollback")
    else:
        result["overall"] = "FAIL"
        print(f"\n  Overall: FAIL — tests failing post-patch, consider rollback")

    print(f"{'='*66}\n")
    return result


# ── Rollback ──────────────────────────────────────────────────────────────────

def rollback(project_path: Path, cve_id: str, backup_id: str) -> dict:
    print(f"\n{'='*66}")
    print(f"  ROLLBACK — {cve_id} (backup: {backup_id})")
    print(f"{'='*66}")

    result = restore_backup(project_path, backup_id, cve_id)

    if result["success"]:
        # Re-run npm install to restore node_modules state from restored package-lock.json
        if (project_path / "package-lock.json").exists():
            print("\n  Restoring node_modules from package-lock.json...")
            r = run_cmd(["npm", "ci"], str(project_path), timeout=180)
            if not r["success"]:
                print(f"  WARNING: npm ci failed — node_modules may be inconsistent")
                print(f"  Run 'npm install' manually to restore dependencies")

        print(f"\n  Restored: {', '.join(result['restored'])}")
        print(f"  Rollback: SUCCESS")

        # Log rollback
        log_path = project_path / BACKUP_ROOT / f"{cve_id}_{backup_id}" / "rollback_log.json"
        try:
            with open(log_path, "w") as f:
                json.dump({
                    "rollback_at": datetime.now().isoformat(),
                    **result
                }, f, indent=2)
        except Exception:
            pass
    else:
        print(f"  Rollback FAILED: {result.get('error')}")
        print(f"  Manual intervention required.")
        print(f"  Backup location: {project_path / BACKUP_ROOT}")

    print(f"{'='*66}\n")
    return result


# ── Remediation Certificate ───────────────────────────────────────────────────

def print_certificate(cve_id: str, project_path: Path, execution_log: dict, validation: dict):
    patched = [r["package"] for r in execution_log.get("results", []) if r.get("success")]
    print(f"\n{'='*66}")
    print(f"  REMEDIATION CERTIFICATE")
    print(f"{'='*66}")
    print(f"  CVE ID          : {cve_id}")
    print(f"  Project         : {project_path}")
    print(f"  Patched at      : {execution_log.get('executed_at', 'N/A')}")
    print(f"  Validated at    : {validation.get('validated_at', 'N/A')}")
    print(f"  Packages patched: {', '.join(patched) if patched else 'None'}")
    print(f"  CVE check       : {validation.get('cve_check', {}).get('status', 'N/A')}")
    print(f"  Test suite      : {validation.get('tests', {}).get('status', 'N/A')}")
    print(f"  Final status    : {validation.get('overall', 'UNKNOWN')}")
    print(f"  Backup ID       : {execution_log.get('backup_id', 'N/A')}")
    print(f"{'='*66}\n")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="GambitCyber CVE Remediation Engine")
    parser.add_argument("--plan",     action="store_true", help="Generate patch plan (Step 4)")
    parser.add_argument("--execute",  action="store_true", help="Apply patches (Step 5, post-approval)")
    parser.add_argument("--validate", action="store_true", help="Validate patch (Step 6)")
    parser.add_argument("--rollback", action="store_true", help="Rollback to backup (Step 6 failure path)")
    parser.add_argument("--cve",      required=False, default="", help="CVE ID (e.g. CVE-2022-29078)")
    parser.add_argument("--project",  default=".", help="Local project directory path")
    parser.add_argument("--remote",   default="", help="Remote target URL/IP (e.g. https://1.2.3.4:2087)")
    parser.add_argument("--packages", default="", help="name:current:safe[,name:current:safe] — packages to patch")
    parser.add_argument("--backup-id", dest="backup_id", default="", help="Backup ID for rollback")
    parser.add_argument("--output",  choices=["json", "human"], default="human")
    args = parser.parse_args()

    project_path = Path(args.project).resolve()
    if not project_path.is_dir():
        print(json.dumps({"error": f"Directory not found: {project_path}"}))
        sys.exit(1)

    packages = parse_packages_arg(args.packages) if args.packages else []
    cve_id = args.cve.upper() if args.cve else "UNKNOWN-CVE"

    remote_target = args.remote or None

    if args.plan:
        plan = generate_plan(project_path, cve_id, packages, remote_target=remote_target)
        if args.output == "json":
            print(json.dumps(plan, indent=2))
        else:
            print_plan(plan)

    elif args.execute:
        if not packages:
            print("ERROR: --packages required for --execute")
            sys.exit(1)
        exec_log = execute_patches(project_path, cve_id, packages)
        if args.output == "json":
            print(json.dumps(exec_log, indent=2))

    elif args.validate:
        validation = validate_patch(project_path, cve_id, packages)
        if args.output == "json":
            print(json.dumps(validation, indent=2))

    elif args.rollback:
        if not args.backup_id:
            # Try to find the most recent backup for this CVE
            backup_root = project_path / BACKUP_ROOT
            if backup_root.exists():
                dirs = sorted([d for d in backup_root.iterdir() if cve_id in d.name], reverse=True)
                if dirs:
                    args.backup_id = dirs[0].name.split("_", 1)[1] if "_" in dirs[0].name else dirs[0].name
                    print(f"  Using most recent backup: {args.backup_id}")
                else:
                    print(f"ERROR: No backups found for {cve_id} in {backup_root}")
                    sys.exit(1)
            else:
                print(f"ERROR: --backup-id required for --rollback (no backup directory found)")
                sys.exit(1)
        result = rollback(project_path, cve_id, args.backup_id)
        if args.output == "json":
            print(json.dumps(result, indent=2))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
