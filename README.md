# VaultProbe

> Find the leak before they do.

A CLI security scanner for developers — especially useful for AI-generated (vibecoded) codebases. Scans your source for secrets, auth issues, and injection vulnerabilities, then confirms findings with live probes against your running app.

---

## Install

```bash
# Clone and install dependencies
git clone <your-repo-url>
cd vaultprobe
npm install
```

---

## Commands

### `scan` — scan your codebase
```bash
# Scan current directory
npx tsx src/index.ts scan

# Scan a specific project
npx tsx src/index.ts scan ./my-project

# Only show critical issues
npx tsx src/index.ts scan --quiet

# Output as JSON for CI/CD pipelines
npx tsx src/index.ts scan --json
```

### `probe` — test a live running app
```bash
# Probe your local dev server
npx tsx src/index.ts probe --url http://localhost:3000

# Probe a staging URL
npx tsx src/index.ts probe --url https://staging.myapp.com

# Output as JSON for CI/CD pipelines
npx tsx src/index.ts probe --url http://localhost:3000 --json
```

### `check` — scan + probe in one shot
```bash
npx tsx src/index.ts check --url http://localhost:3000
npx tsx src/index.ts check ./my-project --url http://localhost:3000

# Output as JSON for CI/CD pipelines
npx tsx src/index.ts check --url http://localhost:3000 --json
```

---

## What it detects

### Static scan (source code)
| Rule | Severity |
|------|----------|
| Hardcoded API keys / secrets | Critical |
| JWT secret in source | Critical |
| AWS access keys | Critical |
| Private key blocks | Critical |
| Supabase service_role keys | Critical |
| Disabled auth checks | Critical |
| SQL injection patterns | Critical |
| NoSQL injection (MongoDB) | High |
| Path traversal | Critical |
| Command injection | Critical |
| eval() with user input | Critical |
| XSS via innerHTML | High |
| Prototype pollution | High |
| CORS wildcard (`*`) | High |
| Unvalidated redirects | Medium |
| Supabase RLS bypass | Critical |
| Supabase admin client exposed | High |
| Next.js dangerouslySetInnerHTML | High |
| Next.js server action without auth | High |
| Next.js unprotected route handler | High |
| .env.local file in repo | Critical |

**Ignored by default:**
- Generated files (Prisma, etc.)
- Files matching `.gitignore` patterns
- Standard directories: `node_modules`, `.git`, `dist`, `build`, `.next`, `coverage`, `.turbo`

### Live probes (against running app)
- CORS wildcard confirmation
- Sensitive endpoint exposure (`/api/users`, `/.env`, `/config.json`, etc.)
- SQL injection error leakage
- Security headers audit

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | No critical issues |
| `1` | Critical issues found |

This means you can use VaultProbe in CI/CD:

```yaml
# GitHub Actions example
- name: Security scan
  run: npx tsx src/index.ts scan .
```

---

## ⚠ Important

Only run `probe` against apps **you own** or have explicit permission to test. VaultProbe sends real HTTP requests to the target URL.

---

Built by Kexcel Labs.
