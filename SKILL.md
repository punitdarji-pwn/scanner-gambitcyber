---
name: scanner-gambitcyber
description: |
  GambitCyber unified security scanner AND penetration testing platform. Works on ANY target — local codebases, remote websites, IP addresses, IP:port combinations, cloud endpoints, Windows/Linux systems (installed software, kernel, KBs), and network devices (Fortinet, Cisco, Palo Alto, SonicWall, pfSense, Check Point, F5, Juniper, MikroTik, Ubiquiti, and more). Performs OWASP 2025 analysis, live CVE detection via NVD API, remote software fingerprinting (headers, HTML, version paths, SSL), system package scanning (registry, dpkg, rpm, snap), network device fingerprinting (SSH banner, SNMP, HTTPS management panels), dependency auditing, secret detection, dangerous code pattern analysis, and full penetration testing (web app, network, API). When given a CVE number (e.g. "check CVE-2022-29078") against any target, runs the full 6-step pipeline: asset/software discovery, vulnerability confirmation, CISA KEV exposure assessment, decision & planning, automated remediation with human approval, and validation with rollback. ALWAYS trigger this skill for ANY of: scan this URL/IP/website/server, check if X is vulnerable to CVE-Y, is this site affected by CVE-Z, audit my cloud server, check this IP for vulnerabilities, patch this CVE, find vulnerabilities on this endpoint, test this server, scan my Windows system, scan my Linux system, check my firewall, check this router/switch for CVE, check network devices, look for new CVEs, find new CVEs, go and look for CVEs, find vulnerabilities in this project, check this codebase for CVEs, are there any CVEs here, what vulnerabilities exist, hunt for CVEs, search for security issues, do a pentest, penetration test this, red team this, ethical hack, attack surface analysis, hack this (authorized), test if this can be hacked. The target can be anything — github repo, local folder, https://x.x.x.x:port, a domain, a cloud VM endpoint, a Windows or Linux host, or a network appliance IP. If no target is mentioned, infer it from conversation context (e.g., a project being discussed) or ask.
allowed-tools: Read, Glob, Grep, PowerShell, Write, Edit, Bash, WebFetch
---

# GambitCyber Security Scanner + Pentest Platform

> Think like an attacker, defend like an expert. Any target. Any CVE. OWASP 2025 unified.

---

## Mode Routing — Read This First

Decide which mode to run based on what the user asked:

| User Intent | Mode | Action |
|-------------|------|--------|
| "look for new CVEs", "find CVEs", "are there CVEs here", "check for vulnerabilities", "go and look for CVEs", "hunt for CVEs", "search for security issues" | **CVE Scan** | Run `cve_lookup.py <target>` — see General Scan Mode below |
| `check CVE-XXXX-XXXXX`, `is this affected by CVE-...` | **CVE Investigation** | Run 6-step CVE pipeline below |
| `do a pentest`, `penetration test this`, `red team`, `ethical hack`, `test if this can be hacked`, `attack surface` | **Pentest** | Read `agents/penetration-testing.md` and follow it |
| `scan for secrets / misconfigs / code patterns` | **Code Audit** | Run `security_scan.py <path>` |
| `patch this CVE`, `fix CVE-...`, `remediate` | **Remediation** | Run Steps 4–6 of CVE pipeline |

### Target Inference

When the user does not explicitly state a target:
1. Check if the current conversation has a project path, URL, or IP already mentioned — use that.
2. Check the current working directory — if it looks like a project (has `package.json`, `requirements.txt`, etc.), use it.
3. If neither works, ask: *"What should I scan? — a local folder, URL, IP address, or this machine?"*

Never silently skip scanning because no target was given; always either infer or ask.

---

## Runtime Scripts

| Script | Purpose | Usage |
|--------|---------|-------|
| `scripts/remote_scan.py` | Fingerprint any remote URL/IP — software versions, headers, SSL | `python remote_scan.py <url-or-ip>` |
| `scripts/system_scan.py` | Scan installed software on Windows or Linux host | `python system_scan.py [--os windows\|linux] [--output json]` |
| `scripts/network_scan.py` | Fingerprint network devices — Fortinet, Cisco, Palo Alto, pfSense, etc. | `python network_scan.py <ip> [--output json]` |
| `scripts/cve_lookup.py` | Master orchestrator — all target types, NVD + CISA KEV + EPSS pipeline | `python cve_lookup.py --prioritize CVE-list` or `--patch-audit` |
| `scripts/kev_prioritizer.py` | Batch CVE prioritization — KEV + EPSS + CVSS weighted ranking, ransomware tagging | `python kev_prioritizer.py --cves CVE-2024-1234,CVE-2023-999 [-o report.json]` |
| `scripts/patch_agent.py` | OS patch audit — pending apt/yum/Windows updates, SLA compliance | `python patch_agent.py [--cves CVE-XXX] [--sla-critical 7]` |
| `scripts/sbom_agent.py` | SBOM supply chain analyser — CycloneDX/SPDX, dep graph, license check | `python sbom_agent.py analyze <sbom.json> [--api-key KEY] [-o report.json]` |
| `scripts/security_scan.py` | Full local scan: deps, secrets, code patterns, config | `python security_scan.py <project_path>` |
| `scripts/cve_remediation.py` | Steps 4–6: plan, patch, validate, rollback | `python cve_remediation.py --plan/--execute/--validate/--rollback` |
| `scripts/report_formatter.py` | Format raw scan JSON into structured report | `python report_formatter.py <scan_output.json>` |

## Target Types — Use the Right Mode

| Target Given | Script Command | What Happens |
|--------------|----------------|--------------|
| SBOM JSON file (`sbom.json`) | `cve_lookup.py <sbom.json>` | Auto-detected; full SBOM analysis pipeline |
| Batch CVE list (prioritize many at once) | `cve_lookup.py --prioritize CVE-2024-1234,CVE-2023-999` | KEV + EPSS + CVSS weighted ranking |
| OS patch audit (pending updates) | `cve_lookup.py --patch-audit` | apt/yum/Windows Update SLA check |
| Local folder (`./app`, `D:\myapp`) | `cve_lookup.py <path> --cve CVE-XXX` | Scans npm/pip/static deps |
| Remote URL (`https://example.com`) | `cve_lookup.py --target <url> --cve CVE-XXX` | Fingerprints via headers/HTML/SSL |
| IP address (`192.168.1.1`) | `cve_lookup.py --target <ip> --cve CVE-XXX` | Port probes + software detection |
| IP:port (`1.2.3.4:2087`) | `cve_lookup.py --target <ip:port> --cve CVE-XXX` | Fingerprints specific service |
| Windows system (this host) | `cve_lookup.py --system --cve CVE-XXX` | Registry + WMI + KBs + .NET |
| Linux system (this host) | `cve_lookup.py --system --cve CVE-XXX` | dpkg/rpm/snap/kernel/pip |
| Network device IP (firewall/router) | `cve_lookup.py --network <ip> --cve CVE-XXX` | SSH banner + SNMP + HTTPS panels |
| Cloud endpoint / VM | `cve_lookup.py --target <endpoint> --cve CVE-XXX` | Same as remote URL/IP |
| Just CVE, no target yet | Ask the user | "What is the target — URL, IP, SBOM file, Windows/Linux system, network device?" |

### When the user says "scan my system" or "check Windows/Linux for CVE":
```
python scripts/cve_lookup.py --system --cve CVE-XXXX-XXXXX
```

### When the user says "scan my firewall/router" or gives a network device IP:
```
python scripts/cve_lookup.py --network <device-ip> --cve CVE-XXXX-XXXXX
```

### Supported Network Device Vendors
Fortinet FortiOS, Cisco ASA/IOS-XE/FTD/Meraki, Palo Alto PAN-OS, SonicWall, pfSense, OPNsense, Check Point, F5 BIG-IP, Juniper JunOS, MikroTik RouterOS, Ubiquiti UniFi, Barracuda, VMware NSX

### When the user gives a list of CVEs to prioritize:
```
python scripts/cve_lookup.py --prioritize CVE-2024-1234,CVE-2023-999,CVE-2022-29078
# or pass a file (one CVE per line):
python scripts/cve_lookup.py --prioritize my-cves.txt
```

### When the user wants an OS patch audit:
```
python scripts/cve_lookup.py --patch-audit
# combine with --system CVE check for full picture:
python scripts/cve_lookup.py --system --cve CVE-2024-1234
# (patch audit runs automatically after --system scans)
```

---

## CVE Prioritization Engine

Activated with `--prioritize`. Takes any number of CVE IDs and ranks them using a weighted multi-factor model aligned with BOD 22-01.

### Weighted Risk Model

| Factor | Weight | Source | Why It Matters |
|--------|--------|--------|---------------|
| CISA KEV Listed | 30% | CISA KEV JSON feed | Confirmed active exploitation — highest urgency |
| EPSS Score | 25% | FIRST EPSS API | ML-predicted exploitation probability in next 30 days |
| CVSS Base Score | 20% | NVD API | Intrinsic severity of the vulnerability |
| Asset Criticality | 15% | Provided by caller | Business impact context |
| Network Exposure | 10% | Scan results | Attack surface accessibility |

### Priority Tiers and SLA

| Priority | Condition | Patch SLA |
|----------|-----------|-----------|
| **P1-Emergency** | KEV-listed OR (EPSS > 0.5 AND CVSS >= 9.0) | 48 hours |
| **P1-Emergency** | KEV + known ransomware campaign use | 48 hours |
| **P2-Critical** | EPSS > 0.5 OR CVSS >= 9.0 | 7 days |
| **P3-High** | CVSS >= 7.0 | 14 days |
| **P4-Medium** | CVSS >= 4.0 | 30 days |
| **P5-Low** | CVSS < 4.0 | 90 days |

Special flags in output:
- `[OVERDUE]` — KEV due date has already passed → immediate escalation
- `[RANSOMWARE]` — ransomware groups actively use this CVE → treat as P1 regardless of CVSS

### Commands
```bash
# Prioritize a comma-separated CVE list
python scripts/kev_prioritizer.py --cves CVE-2024-1234,CVE-2023-999

# Prioritize from a file (one CVE per line or CSV)
python scripts/kev_prioritizer.py --cves my-scan-results.txt

# Show KEV catalog statistics (top vendors, ransomware counts)
python scripts/kev_prioritizer.py --cves CVE-2024-1234 --stats

# Save ranked output to JSON
python scripts/kev_prioritizer.py --cves my-cves.txt -o priority-report.json
```

---

## Patch Management Audit

Activated with `--patch-audit` or automatically appended to every `--system` scan. Audits what OS patches are currently pending, checks them against CISA KEV, and reports SLA compliance.

### What It Checks

| Platform | Method | Output |
|----------|--------|--------|
| Windows | `Get-HotFix` via PowerShell | Installed KBs, latest patch date |
| Ubuntu/Debian | `apt list --upgradable` | Pending packages, security flag |
| RHEL/CentOS | `dnf check-update --security` | Available security advisories |

### SLA Targets (BOD 22-01 aligned)

| Severity | Internet-Facing | Internal | Air-Gapped |
|----------|----------------|----------|------------|
| Critical (CVSS 9+) | 48 hours | 7 days | 14 days |
| High (CVSS 7-8.9) | 7 days | 14 days | 30 days |
| Medium (CVSS 4-6.9) | 30 days | 30 days | 60 days |
| Low (CVSS 0.1-3.9) | 90 days | 90 days | 90 days |

### Deployment Rings (Phased Rollout)

When guiding a client through patching, recommend this ring-based approach to avoid outages:

| Ring | Environment | Fleet % | Soak Time | Purpose |
|------|------------|---------|-----------|---------|
| Ring 0 | Lab / Test | N/A | 24–48 hrs | Functional validation |
| Ring 1 | IT Early Adopters | 5% | 48–72 hrs | Real-world pilot |
| Ring 2 | Business Pilot | 15% | 5–7 days | Broader compatibility |
| Ring 3 | General Deployment | 50% | 7–14 days | Main rollout |
| Ring 4 | Mission Critical | 30% | After Ring 3 | Final deployment |

### Commands
```bash
# Full OS patch audit (auto-detects Windows / apt / yum)
python scripts/patch_agent.py

# Audit + cross-check specific CVE against KEV
python scripts/patch_agent.py --cves CVE-2024-1234

# Custom SLA thresholds
python scripts/patch_agent.py --sla-critical 48 --sla-high 7

# Save full report to JSON
python scripts/patch_agent.py -o patch-audit.json
```

---

### When the user gives a JSON file (SBOM / asset inventory):
```
python scripts/cve_lookup.py <path/to/sbom.json>
```
The `.json` extension is detected automatically — no extra flags needed. The file is parsed as CycloneDX or SPDX format and routed through the full SBOM pipeline.

---

## SBOM Vulnerability Analysis Mode

Activated automatically when the positional argument is a `.json` file. Supports:
- **CycloneDX JSON** v1.4+ (`"bomFormat": "CycloneDX"`)
- **SPDX JSON** v2.3+ (`"spdxVersion": "SPDX-2.3"`)

### Pipeline

1. **Parse** — extract all components (name, version, PURL, CPE, licenses) from the SBOM
2. **Correlate** — query NVD API for each component by CPE (precise) or keyword (fallback)
3. **Dependency Graph** — build directed graph with networkx; calculate blast radius, chain depth, bottleneck centrality
4. **Risk Scoring** — CVSS-based per-component risk; weighted by number of dependents
5. **CISA KEV Check** — flag any component with a CVE confirmed actively exploited in the wild
6. **License Compliance** — identify copyleft (GPL/AGPL) and unknown licenses
7. **Report** — structured console output + optional JSON report saved alongside the input file

### Commands

```bash
# Full analysis (auto-triggered by cve_lookup.py when given a .json file)
python scripts/cve_lookup.py sbom-cyclonedx.json

# With JSON report output
python scripts/cve_lookup.py sbom-cyclonedx.json --output json

# Direct agent usage (advanced options)
python scripts/sbom_agent.py analyze sbom.json --api-key $NVD_API_KEY -o report.json
python scripts/sbom_agent.py diff old-sbom.json new-sbom.json   # compare two SBOMs
python scripts/sbom_agent.py parse sbom.json                     # list components only
python scripts/sbom_agent.py licenses sbom.json                  # license report only

# Generate an SBOM from a project directory or container image (requires syft)
syft dir:./myapp -o cyclonedx-json > sbom.json
syft alpine:latest -o cyclonedx-json > sbom.json
```

### Risk Score Model

| Factor | Weight |
|--------|--------|
| Max CVSS across all CVEs for that component | Base score |
| Number of other components that depend on it | +0.1 per dependent (blast radius) |
| CISA KEV listing | Elevates to CRITICAL regardless of CVSS |

### Output: What to Report

For each CRITICAL/HIGH component:
- Component name + version + ecosystem (npm/pip/maven/…)
- CVE IDs, CVSS scores, brief description
- Whether it is on CISA KEV
- How many other components depend on it (blast radius)
- Fix: the safe patched version

For the overall SBOM:
- Summary table: CRITICAL / HIGH / MEDIUM / LOW counts by components and CVEs
- Dependency graph stats: deepest chain, most-depended-on, bottleneck components
- License compliance: copyleft and unknown-license counts
- Remediation priority order (sort by risk level, then blast radius)

### Required Python Packages

```
pip install requests networkx packaging
```

NVD API key (optional but recommended for speed): set `NVD_API_KEY` env var.
Without a key: 5 requests / 30 seconds. With a key: 50 requests / 30 seconds.
Get a free key at: https://nvd.nist.gov/developers/request-an-api-key

See `references/sbom-api-reference.md` for full NVD API, CycloneDX, SPDX, syft, and grype reference.

---

## Reference Files

| File | Purpose |
|------|---------|
| [checklists.md](checklists.md) | OWASP Top 10, Auth, API, Data protection checklists |
| [references/README.md](references/README.md) | Vulnerability types, CVE schema, config best practices |
| [references/poc-methodology.md](references/poc-methodology.md) | CWE-specific PoC probe patterns and Python script template |
| [references/sbom-api-reference.md](references/sbom-api-reference.md) | NVD API, CycloneDX/SPDX format specs, syft/grype CLI reference |
| [assets/README.md](assets/README.md) | Report templates and example output |

---

## CVE-Targeted Investigation Mode

When the user provides a specific CVE ID (e.g. `check CVE-2022-29078` or `is this repo affected by CVE-2023-26136`), follow this 6-step pipeline:

### Step 1 — Asset Discovery

Run `cve_lookup.py --cve <CVE-ID>` against the target. This will:
- Parse `package.json`, `package-lock.json`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`
- Scan **static asset files** (JS, CSS) for embedded version strings (e.g. `jQuery v1.11.1`)
- Build a complete software inventory with resolved versions
- Query the NVD API for the CVE's affected version ranges

Output: inventory of all software versions + which ones fall inside the vulnerable range.

### Step 2 — Vulnerability Confirmation

For each asset found in Step 1:
- AFFECTED: version is inside the CVE's vulnerable range
- POSSIBLY AFFECTED: version could not be confirmed (static file, no version string)
- NOT AFFECTED: version is outside the vulnerable range or has the fix applied

Also check whether the vulnerable code path is actually reachable (e.g. CVE-2019-11358 requires `$.extend(true, ...)` — grep for that pattern and report if it exists).

### Step 3 — Exposure Assessment

Check active exploitation status using two signals:

1. **CISA KEV check**: fetch `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` and search for the CVE ID. KEV listing = confirmed active exploitation in the wild.
2. **CVSS Exploitability**: from the NVD response, examine `attackVector`, `attackComplexity`, `privilegesRequired`. Network + Low + None = maximum exposure.

Report one of:
- `ACTIVELY EXPLOITED` — on CISA KEV list
- `HIGH EXPOSURE` — CVSS AV:Network, low complexity, not on KEV
- `MODERATE` — requires some conditions (auth, local access, specific config)
- `LOW` — complex to exploit or requires physical access

### Step 4 — Decision & Planning

Determine the patch track based on severity + exposure:

| Condition | Action |
|-----------|--------|
| Critical CVSS + ACTIVELY EXPLOITED | Emergency patch — no maintenance window, immediate |
| Critical CVSS (not KEV) | High urgency — patch this sprint, escalate to security team |
| High CVSS | Medium urgency — generate change ticket, next maintenance window |
| Medium/Low CVSS | Low urgency — next patch cycle, assess compensating controls |
| No assets affected | No patch needed — note in audit log, monitor for new findings |
| Compensating control exists | Document control, defer patch to next cycle |

Always tell the user which track you're recommending and why before moving to Step 5.

### Step 5 — Execution (Human Approval Required)

**This step requires explicit user approval. Never execute patches automatically.**

Present the patch plan output from `cve_remediation.py --plan` to the user. The plan includes:
- Which packages/files will be changed
- What the safe/patched version is
- Whether a backup will be created
- Estimated risk of the change (breaking changes?)

Wait for the user to say "proceed", "approve", "yes", or equivalent. Then run `cve_remediation.py --execute`.

Execution order:
1. Create a timestamped backup of all files to be changed
2. If a test/staging environment path is provided, apply there first
3. Validate in test (Step 6)
4. If test validation passes, apply to production path
5. Validate in production

For npm dependencies: `npm install <package>@<safe_version>`
For Python: `pip install <package>==<safe_version>`
For static JS assets: download patched version, replace file, update `<script src>` references

### Step 6 — Validation & Rollback

After execution, run `cve_remediation.py --validate`:
- Re-run `cve_lookup.py --cve <CVE-ID>` on the patched project
- Confirm status changed from AFFECTED → NOT AFFECTED
- Run the project's test suite if a test command is configured
- If tests exist and fail: automatically trigger rollback

If validation fails or user requests rollback, run `cve_remediation.py --rollback`:
- Restore all files from the timestamped backup
- Log the failure with full details
- Escalate: tell the user exactly what failed and what needs manual intervention

Always end with a Remediation Certificate summarizing: CVE ID, assets patched, versions before/after, validation result, timestamp.

---

## PoC Discovery and Generation

After every CVE lookup, `cve_lookup.py` automatically:
1. Searches **GitHub** for public PoC repositories and code snippets
2. Searches the **ProjectDiscovery Nuclei template repo** for ready-made templates
3. Searches **Exploit-DB** for published exploit code

Results are shown inline in the CVE intel output under sections `[Nuclei]`, `[EDB]`, and `[GitHub]`.

### Human Exploitation Gate (mandatory)

When **any** PoC source is found, the scanner **halts** and prints:

```
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  [!] HUMAN INTERVENTION REQUIRED — EXPLOITATION GATE
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  CVE     : CVE-XXXX-XXXXX
  Target  : <target>
  ...
  Type YES (all caps) to authorise controlled exploitation...
```

The operator must type **`YES`** exactly to proceed. Any other input — including pressing Enter alone — declines and the session continues without executing any PoC.

**Why this gate exists:** Locating a PoC is passive intelligence gathering; running it against a live system is active exploitation. Legal frameworks (CFAA, Computer Misuse Act, and equivalents) require explicit written scope authorisation for every exploitation step. The gate enforces that the human operator consciously approves each test against each specific target, making the decision point visible and auditable.

**If YES is entered**, the scanner prints the exact commands to execute the PoC safely:
- Nuclei: `nuclei -t <template-path> -u <target>`
- Exploit-DB: link + instructions to download and inspect before running
- GitHub: `git clone` command + reminder to read the README

**If declined**, the finding is written to the report as `exploitation_authorised: false` and the scan continues with remediation guidance only.

### When no public PoC is found

If none of the three sources yields a result, the script writes a Python skeleton to:
```
artifacts/cve-pocs/<CVE-ID>/poc.py
```

**You must complete the skeleton.** Do the following:

1. Read `references/poc-methodology.md` — it contains CWE-specific safe probe strategies.
2. Identify the CVE's CWE ID(s) from the intel output (e.g. `CWE-89`, `CWE-79`).
3. Find the matching probe pattern in the methodology reference.
4. Implement `check_vulnerable()` in the generated skeleton using that exact probe strategy — keeping it read-only and non-destructive by default.
5. Write the completed `poc.py` back to the same path.

### CWE → Safe Probe at a Glance

| CWE | Vulnerability | Safe Probe |
|-----|--------------|------------|
| CWE-89 | SQL Injection | Time-based blind: `' OR SLEEP(5)-- -`, measure response delta |
| CWE-79 | XSS | Reflection canary: `"><xss-canary-{rand}>` in raw response |
| CWE-22 | Path Traversal | Read `....//....//etc/passwd` or `win.ini` |
| CWE-918 | SSRF | DNS-only callback to controlled listener |
| CWE-287 | Auth Bypass | Remove/forge JWT/cookie, access authenticated endpoint |
| CWE-94 | Code Injection | Arithmetic canary: `${7*7}` → check for `49` |
| CWE-78 | OS Command Injection | Time-based: `; sleep 5 #` / `\| timeout 5` |
| CWE-611 | XXE | Out-of-band DNS callback via external entity |
| CWE-502 | Insecure Deserialization | Java URLDNS / sleep gadget — no command execution |
| CWE-434 | Unrestricted Upload | Upload benign `.txt` with executable extension, check URL |
| CWE-352 | CSRF | Forge cross-origin request without token |
| CWE-400 | DoS | Single amplified request, measure time vs baseline |

### Safety rules for all generated PoCs

- Default to read-only, non-destructive checks.
- Any write/modify action requires explicit `--confirm` flag.
- No lateral movement, no persistence, no data exfiltration.
- All network calls must have a configurable `--timeout` (default 10 s).
- Exit codes: `0` = vulnerable, `1` = not vulnerable, `2` = error.

---

## General Scan Mode

When no specific CVE is given, use the general scanning methodology:

```
1. RECONNAISSANCE   → Technology stack, entry points, data flows
2. DISCOVERY        → Configuration review, dependency analysis, code pattern search
3. CVE ANALYSIS     → Match dependencies against known CVE databases
4. ANALYSIS         → False positive elimination, risk scoring, attack chain mapping
5. REPORTING        → Clear reproduction steps, business impact, remediation guidance
```

---

## OWASP Top 10:2025

| Rank | Category | Think About |
|------|----------|-------------|
| **A01** | Broken Access Control | IDOR, SSRF, missing auth gates |
| **A02** | Security Misconfiguration | Defaults, headers, exposed services |
| **A03** | Software Supply Chain | Dependencies, CI/CD, build integrity |
| **A04** | Cryptographic Failures | Weak crypto, exposed secrets |
| **A05** | Injection | User input → system commands |
| **A06** | Insecure Design | Flawed architecture |
| **A07** | Authentication Failures | Session, credential management |
| **A08** | Integrity Failures | Unsigned updates, tampered data |
| **A09** | Logging & Alerting | Blind spots, no monitoring |
| **A10** | Exceptional Conditions | Error handling, fail-open states |

---

## CVE Severity & Patch Urgency

| CVSS Score | Severity | Patch Track |
|------------|----------|-------------|
| 9.0 – 10.0 | Critical | Emergency (if KEV) / This sprint |
| 7.0 – 8.9 | High | This sprint / Next window |
| 4.0 – 6.9 | Medium | Next maintenance cycle |
| 0.1 – 3.9 | Low | Track and monitor |

---

## Code Pattern Analysis

### High-Risk Patterns

| Pattern | Risk | Look For |
|---------|------|----------|
| String concat in queries | SQL Injection | `"SELECT * FROM " + user_input` |
| Dynamic code execution | RCE | `eval()`, `exec()`, `Function()` |
| Unsafe deserialization | RCE | `pickle.loads()`, `unserialize()` |
| Path manipulation | Traversal | User input in file paths |
| Disabled security | Various | `verify=False`, `--insecure` |

### Secret Patterns

| Type | Indicators |
|------|-----------|
| API Keys | `api_key`, high entropy strings |
| Tokens | `token`, `bearer`, `jwt` |
| Cloud | `AWS_`, `AZURE_`, `GCP_` prefixes |
| DB Strings | `mongodb://`, `postgres://`, `mysql://` |

---

## Reporting Principles

Each finding must answer:
1. **What?** — Clear vulnerability description
2. **Where?** — Exact location (file, line, endpoint)
3. **Why?** — Root cause explanation
4. **Impact?** — Business consequence
5. **How to fix?** — Specific remediation with version

---

## Anti-Patterns

| Don't | Do |
|-------|----|
| Patch production without testing | Test → validate → deploy |
| Skip human approval on automated patches | Always gate on explicit approval |
| Alert on every CVE blindly | Prioritize by exploitability + asset reach |
| Fix symptoms only | Address root causes |
| Patch without rollback plan | Always create backup before patching |

---

> **GambitCyber Scanner** — Vulnerability scanning finds issues. Expert thinking prioritizes what matters. Automated remediation fixes them safely.
