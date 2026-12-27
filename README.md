# launchlatam-audit

Zero-dependency CLI and GitHub Action by **Quiposa** for a fast, passive security and checkout-readiness check on AI-built apps (Lovable, Bolt, Cursor, v0 + Supabase, plus Mercado Pago / Pix / Stripe).

> **Passive checks only.** Automated static and HTTP checks — not a manual audit or penetration test. This tool never exploits vulnerabilities or accesses private data. Use it only on repositories and URLs you own or are authorized to review.

Quiposa: [https://launchlatam.pages.dev/en/](https://launchlatam.pages.dev/en/)

## Quick Start (CLI)

```bash
# Scan a local project folder
npx launchlatam-audit .

# Scan a live public URL (headers, HTTPS, exposed client secrets, legal links)
npx launchlatam-audit https://yourapp.com

# JSON output for CI / scripts
npx launchlatam-audit . --json --fail-on-critical
```

## GitHub Actions

> Prefer the dedicated Action? Use [`quiposa/quiposa-audit-action@v1`](https://github.com/quiposa/quiposa-audit-action): `uses: quiposa/quiposa-audit-action@v1`. It scans a deployed URL or this repository, checks exposed secrets, test-mode checkout keys, public source maps and security headers, and writes a Job Summary.

Drop passive security and checkout-readiness checks into a repository you own or are authorized to review:

```yaml
- uses: actions/checkout@v4
- uses: quiposa/launchlatam-audit@v0.1.1
  with:
    target: '.'
    fail-on-critical: 'true'
```

Or run directly via `npx` without pinning the Action:

```yaml
name: Passive security check
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: npx --yes launchlatam-audit . --fail-on-critical
```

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

## Next step with Quiposa

This CLI is a passive first pass. For an authorized review of your own app:

- Free authorized scan (consent form): https://launchlatam.pages.dev/en/#escaneo
- 24h Security & Checkout Audit (USD 199): https://launchlatam.pages.dev/en/security-audit-24h/
- Home: https://launchlatam.pages.dev/en/
- Support: quiposaglobal@gmail.com

**Zero-risk guarantee (USD 199 audit only):** if the authorized review does not find at least one real risk, you get a 100% refund. A real risk is at least one verifiable medium- or high-severity finding: open or missing RLS policies, exposed secret keys, checkout or webhook failures, or missing critical server-side validations. Isolated minor HTTP header notices do not count.

## License

MIT © Quiposa
