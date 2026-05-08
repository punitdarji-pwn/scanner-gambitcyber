# Security Checklists

> Quick reference for security audits. Use alongside scanner-gambitcyber scan results.

---

## OWASP Top 10:2025 Checklist

### A01: Broken Access Control
- [ ] Authorization enforced on all protected routes
- [ ] Deny by default — no implicit allow
- [ ] Rate limiting implemented
- [ ] CORS properly configured (no wildcard + credentials)
- [ ] IDOR mitigations in place

### A02: Security Misconfiguration
- [ ] Security headers configured (CSP, HSTS, X-Frame-Options)
- [ ] Error messages sanitized — no stack traces to client
- [ ] Unnecessary features/services disabled
- [ ] Default credentials changed

### A03: Software Supply Chain
- [ ] Lock file committed (`package-lock.json`, `yarn.lock`, etc.)
- [ ] Dependencies audited (`npm audit`, `pip-audit`)
- [ ] No pinned dependencies with known CVEs
- [ ] CI/CD pipeline access controlled

### A04: Cryptographic Failures
- [ ] Passwords hashed with bcrypt/argon2 (cost 12+)
- [ ] Sensitive data encrypted at rest
- [ ] TLS 1.2+ for all connections
- [ ] No secrets hardcoded in source or committed to git
- [ ] Session secrets loaded from environment variables

### A05: Injection
- [ ] Parameterized queries (no string concatenation in SQL)
- [ ] Input validation on all user-controlled data
- [ ] Output encoding for XSS prevention
- [ ] No `eval()`, `exec()`, or dynamic `Function()` with user input

### A06: Insecure Design
- [ ] Threat modeling completed
- [ ] Security requirements defined before implementation
- [ ] Business logic validated against abuse cases

### A07: Authentication Failures
- [ ] MFA available
- [ ] Session invalidated on logout
- [ ] Session timeout implemented
- [ ] Brute force / rate limiting on login
- [ ] `httpOnly: true` and `secure: true` on session cookies
- [ ] Session secret not stored inside the session payload

### A08: Integrity Failures
- [ ] Dependency integrity verified (checksums/SRI)
- [ ] CI/CD pipeline secured
- [ ] Signed artifacts for deployments

### A09: Logging Failures
- [ ] Security events logged (login failures, access denied, errors)
- [ ] Logs protected from tampering
- [ ] No sensitive data (passwords, tokens) in logs
- [ ] Alerting configured for anomalies

### A10: Exceptional Conditions
- [ ] Auth failures → deny, not allow
- [ ] Errors handled explicitly — no catch-all that opens access
- [ ] Null/undefined checked before accessing sensitive properties
- [ ] Resource exhaustion limits in place

---

## Authentication Checklist

- [ ] Strong password policy enforced
- [ ] Account lockout after N failures
- [ ] Secure password reset (token expiry, single-use)
- [ ] Session management (rotation, invalidation)
- [ ] Token expiration and refresh handled
- [ ] Logout fully invalidates server-side session

---

## API Security Checklist

- [ ] Authentication required on all endpoints
- [ ] Authorization per endpoint (not just login check)
- [ ] Input validation on all parameters
- [ ] Rate limiting per user/IP
- [ ] Output sanitized — no data leakage
- [ ] Error responses generic (no internal details)

---

## Data Protection Checklist

- [ ] Encryption at rest for sensitive data
- [ ] Encryption in transit (TLS)
- [ ] Key management documented
- [ ] Data minimization applied
- [ ] Secure deletion policy

---

## Security Headers Reference

| Header | Value | Purpose |
|--------|-------|---------|
| `Content-Security-Policy` | `default-src 'self'` | XSS prevention |
| `X-Content-Type-Options` | `nosniff` | MIME sniffing |
| `X-Frame-Options` | `DENY` | Clickjacking |
| `Strict-Transport-Security` | `max-age=31536000` | Force HTTPS |
| `Referrer-Policy` | `no-referrer` | Referrer control |

---

## Quick Pattern Reference

| Risk | Pattern to Search | OWASP |
|------|-------------------|-------|
| SQL Injection | String concat in queries | A05 |
| XSS | `innerHTML =`, `document.write` | A05 |
| Code Injection | `eval()`, `exec()` | A05 |
| Secrets | `password =`, `api_key =` | A04 |
| Auth bypass | Missing session check before protected resource | A07 |
| Insecure cookie | `httpOnly: false` | A07 |

---

> Copy relevant checklists into your security report to track remediation progress.
