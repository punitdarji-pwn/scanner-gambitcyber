# Assets

Report templates and examples for scanner-gambitcyber.

## Usage

Generate a JSON scan output, then pipe through report_formatter.py:

```powershell
# Step 1 — run full scan, save JSON
python scripts/security_scan.py "D:\my-project" --output json > scan_output.json

# Step 2 — format into Markdown report
python scripts/report_formatter.py scan_output.json --output report.md

# Step 3 — run CVE lookup separately
python scripts/cve_lookup.py "D:\my-project"
```

## report_template.html
HTML report template — customize with company branding.
Fields: `{{project}}`, `{{date}}`, `{{status}}`, `{{findings_table}}`

## example_report.md
Example output from a scan of the Auth-Bypass lab:
- Critical: Cookie forgery via shared session secret
- Critical: Missing auth check on GET /login
- High: Plaintext password storage
- High: Default admin/admin credentials
- Medium: No security headers

## logo.png
Place GambitCyber logo here for inclusion in HTML reports.
