# launchlatam-audit

Zero-dependency CLI & GitHub Action to run a fast passive security & launch-readiness check on AI-built apps (Lovable, Bolt, Cursor, v0 + Supabase + Mercado Pago / Pix / Stripe).

> **Note:** Automated passive static & HTTP check — not a manual audit or penetration test. Never exploits vulnerabilities or accesses private data.

## Quick Start (CLI)

```bash
# Scan a local project folder
npx launchlatam-audit .

# Scan a live public URL (headers, HTTPS, exposed client secrets, legal links)
npx launchlatam-audit https://yourapp.com

# JSON output for CI / scripts
npx launchlatam-audit . --json --fail-on-critical
```

## GitHub Actions (5-Line CI Integration)

Drop passive security & launch-readiness checks into any repository in 5 lines:

```yaml
- uses: actions/checkout@v4
- uses: <YOUR_ORG>/launchlatam-audit@v0.1.0
  with:
    target: '.'
    fail-on-critical: 'true'
```

Or run directly via `npx` without pinning an Action repo:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
  with:
    node-version: '20'
- run: npx --yes launchlatam-audit . --fail-on-critical
```

See the full sample workflow in [`.github/workflows/launchlatam-audit.yml`](.github/workflows/launchlatam-audit.yml).

### Action Inputs & Outputs

| Input | Default | Description |
|---|---|---|
| `target` | `.` | Local directory path or public HTTPS URL to scan |
| `fail-on-critical` | `true` | Exit non-zero if any `CRITICAL` finding is detected |
| `output-format` | `text` | Console output format (`text` or `json`) |

| Output | Description |
|---|---|
| `score` | Launch readiness score (`0`–`100`) |
| `critical-count` | Count of `CRITICAL` findings |
| `high-count` | Count of `HIGH` findings |
| `report-path` | Path to `launchlatam-audit-report.json` |

The Action also writes a Markdown summary table directly to your GitHub Actions Job Summary.

## What It Checks
- **Exposed secrets & keys:** Supabase `service_role` keys (including `VITE_` / `NEXT_PUBLIC_` leaks), Mercado Pago `APP_USR-` tokens, Stripe `sk_live_` keys, committed `.env` secrets.
- **Supabase RLS coverage:** SQL migrations with `CREATE TABLE` missing `ENABLE ROW LEVEL SECURITY`, plus wide-open `USING (true)` write policies.
- **Payment webhook hygiene:** Webhook handlers processing `approved` payments without signature verification (`x-signature` / `hmac` / `stripe-signature`).
- **Launch readiness:** Security headers (HSTS, CSP, X-Content-Type-Options, Referrer-Policy) and Privacy/Terms links.

## Fix Pack & Production Security Kit
- Automated browser scanner (free): https://launchlatam.pages.dev/escaneo/
- Fix Pack ($29 USD — up to 5 critical scan findings fixed via PR in 72 business hours) & Supabase RLS + Mercado Pago Kit: https://launchlatam.pages.dev/planes/?ref=cli
