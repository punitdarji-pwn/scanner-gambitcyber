# References

Reference material for scanner-gambitcyber skill.

## vulnerability_types.md
Descriptions of common vulnerability types detected by this scanner:
- **SQL Injection (A05)** — User input concatenated into SQL queries. Parameterized queries are the fix.
- **XSS (A05)** — Unescaped output rendered as HTML. Output encoding and CSP are the fix.
- **Code Injection (A05)** — `eval()`, `exec()`, or `Function()` with user-controlled input.
- **Auth Bypass (A07)** — Missing session validation before protected resources.
- **Hardcoded Secrets (A04)** — API keys, passwords, tokens committed to source code.
- **Insecure Deserialization (A08)** — `pickle.loads()`, `unserialize()` with untrusted data.
- **Supply Chain (A03)** — Outdated or CVE-affected dependencies.

## cve_database_schema.md
CVE fields used by cve_lookup.py (sourced from npm audit JSON output):
```
vulnerability {
  name        string   — package name
  severity    string   — critical | high | moderate | low
  via         array    — upstream advisory objects
    .url      string   — advisory URL (contains CVE ID)
    .title    string   — short description
    .cvss     object   — CVSS score details
  range       string   — affected version range
  fixAvailable bool|object — whether a fix exists
}
```

## configuration_best_practices.md
- Load secrets from environment variables, never source code
- Set `httpOnly: true` and `secure: true` on all session cookies
- Use `helmet` middleware in Express for automatic security headers
- Run `npm audit --fix` regularly and pin to patched versions
- Store session signing keys in a secrets manager (Vault, AWS Secrets Manager)
- Separate signing keys per environment (dev, staging, prod)
