import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", ".nuxt", ".output",
  ".svelte-kit", ".wrangler", "coverage", "__pycache__", ".cache", "vendor"
]);

const TEXT_EXTS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sql", ".env", ".json",
  ".html", ".htm", ".md", ".yaml", ".yml", ".toml", ".py", ".svelte", ".vue"
]);

const MAX_FILE_BYTES = 512 * 1024;

const SECRET_RULES = [
  {
    id: "SUPABASE_SERVICE_ROLE_EXPOSED",
    severity: "CRITICAL",
    title: "Supabase service_role key exposed in frontend/source",
    regex: /(?:VITE_|NEXT_PUBLIC_|PUBLIC_)[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\s*[:=]\s*["']?([A-Za-z0-9._-]{20,})/g,
    hint: "Move service_role strictly to server/Edge Function secrets; never expose it with VITE_/NEXT_PUBLIC_ prefixes."
  },
  {
    id: "SUPABASE_SERVICE_ROLE_JWT",
    severity: "CRITICAL",
    title: "Hardcoded Supabase service_role JWT detected",
    regex: /service_role["']?\s*[:=]\s*["']eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}["']/g,
    hint: "Rotate your Supabase service_role key immediately and load it only from server environment variables."
  },
  {
    id: "MERCADOPAGO_LIVE_TOKEN",
    severity: "CRITICAL",
    title: "Hardcoded Mercado Pago live access token (APP_USR-)",
    regex: /APP_USR-[0-9]{8,}-[0-9]{4,}-[a-f0-9]{16,}-[0-9]{5,}/g,
    hint: "Store MERCADOPAGO_ACCESS_TOKEN in Supabase Edge Function secrets, never in source code."
  },
  {
    id: "STRIPE_LIVE_SECRET",
    severity: "CRITICAL",
    title: "Hardcoded Stripe live secret key (sk_live_/rk_live_)",
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g,
    hint: "Rotate the Stripe key and store it exclusively in server-side secrets."
  },
  {
    id: "AWS_ACCESS_KEY",
    severity: "HIGH",
    title: "Hardcoded AWS Access Key ID (AKIA...)",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    hint: "Revoke the IAM key and use environment secrets."
  }
];

function walkFiles(rootDir, files = []) {
  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return files;
  }
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, files);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      const isEnv = entry.name === ".env" || entry.name.startsWith(".env.");
      if (isEnv || TEXT_EXTS.has(ext)) {
        try {
          const stat = fs.statSync(full);
          if (stat.size <= MAX_FILE_BYTES) files.push(full);
        } catch { /* ignore unreadable */ }
      }
    }
  }
  return files;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function scanDirectory(targetDir) {
  const start = performance.now();
  const absDir = path.resolve(targetDir);
  const files = walkFiles(absDir);
  const findings = [];

  const createdTables = new Map();
  const rlsEnabledTables = new Set();
  let hasPrivacyRef = false;
  let hasTermsRef = false;

  for (const file of files) {
    const rel = path.relative(absDir, file);
    const base = path.basename(file);
    let content;
    try {
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }

    if (/\b(privacy|privacidad|privacidade)\b/i.test(rel) || /\/(privacy|privacidad|privacidade)/i.test(content)) {
      hasPrivacyRef = true;
    }
    if (/\b(terms|terminos|termos)\b/i.test(rel) || /\/(terms|terminos|termos)/i.test(content)) {
      hasTermsRef = true;
    }

    if ((base === ".env" || base.startsWith(".env.")) && !/\.(example|sample|template)$/i.test(base)) {
      if (/(SERVICE_ROLE|APP_USR-|sk_live_|WEBHOOK_SECRET|PASSWORD\s*=\s*\S+)/i.test(content)) {
        findings.push({
          id: "COMMITTED_ENV_SECRETS",
          severity: "CRITICAL",
          title: "Local .env file contains sensitive secrets",
          file: rel,
          line: 1,
          hint: "Add .env* to .gitignore and ensure secrets are not committed to Git."
        });
      }
    }

    const isTestFile = /(^|\/)(test|tests|__tests__)\//i.test(rel) || /\.(test|spec)\.[mc]?[jt]sx?$/i.test(rel);
    if (!isTestFile) {
      for (const rule of SECRET_RULES) {
        rule.regex.lastIndex = 0;
        const m = rule.regex.exec(content);
        if (m) {
          findings.push({
            id: rule.id,
            severity: rule.severity,
            title: rule.title,
            file: rel,
            line: lineNumberAt(content, m.index),
            hint: rule.hint
          });
        }
      }
    }

    const isPostgresOrSupabaseSql = file.endsWith(".sql") && (
      /supabase/i.test(rel) ||
      /\b(public\.|auth\.users|timestamptz|jsonb|gen_random_uuid|ENABLE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY)\b/i.test(content)
    );
    if (isPostgresOrSupabaseSql) {
      const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["']?([a-zA-Z_][a-zA-Z0-9_]*)["']?/gi;
      let m;
      while ((m = createRe.exec(content)) !== null) {
        const tbl = m[1].toLowerCase();
        if (!createdTables.has(tbl)) {
          createdTables.set(tbl, { file: rel, line: lineNumberAt(content, m.index) });
        }
      }
      const rlsRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?["']?([a-zA-Z_][a-zA-Z0-9_]*)["']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
      while ((m = rlsRe.exec(content)) !== null) {
        rlsEnabledTables.add(m[1].toLowerCase());
      }
      const openWriteRe = /CREATE\s+POLICY\s+[^;]+?\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b[^;]+?\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
      while ((m = openWriteRe.exec(content)) !== null) {
        findings.push({
          id: "SUPABASE_OPEN_WRITE_POLICY",
          severity: "CRITICAL",
          title: "Wide-open Supabase write RLS policy (USING/WITH CHECK true)",
          file: rel,
          line: lineNumberAt(content, m.index),
          hint: "Scope write policies strictly to auth.uid() = user_id or a verified org-admin role."
        });
      }
    }

    if (!isTestFile && /webhook/i.test(rel) && /\.(js|mjs|ts|tsx)$/i.test(rel)) {
      const touchesPayment = /(mercadopago|mercado_pago|pix|stripe|approved|payment_intent)/i.test(content);
      const hasVerify = /(x-signature|stripe-signature|hmac|timingSafeEqual|constructEvent|verifySignature)/i.test(content);
      if (touchesPayment && !hasVerify) {
        findings.push({
          id: "UNVERIFIED_PAYMENT_WEBHOOK",
          severity: "HIGH",
          title: "Payment webhook handler without signature verification",
          file: rel,
          line: 1,
          hint: "Verify x-signature (Mercado Pago HMAC-SHA256) or stripe-signature before unlocking paid access."
        });
      }
    }
  }

  for (const [tbl, loc] of createdTables.entries()) {
    if (!rlsEnabledTables.has(tbl)) {
      findings.push({
        id: "SUPABASE_TABLE_MISSING_RLS",
        severity: "CRITICAL",
        title: 'SQL table "' + tbl + '" created without ENABLE ROW LEVEL SECURITY',
        file: loc.file,
        line: loc.line,
        hint: "Run: ALTER TABLE public." + tbl + " ENABLE ROW LEVEL SECURITY; and add least-privilege policies."
      });
    }
  }

  if (!hasPrivacyRef) {
    findings.push({
      id: "MISSING_PRIVACY_POLICY",
      severity: "MEDIUM",
      title: "No Privacy Policy page or link detected",
      file: ".",
      line: 0,
      hint: "Add a public Privacy Policy (LGPD/LATAM/GDPR basics) before collecting user emails or payments."
    });
  }
  if (!hasTermsRef) {
    findings.push({
      id: "MISSING_TERMS_OF_SERVICE",
      severity: "MEDIUM",
      title: "No Terms of Service page or link detected",
      file: ".",
      line: 0,
      hint: "Publish Terms of Service & Refund Policy linked before checkout."
    });
  }

  return buildReport({ target: absDir, mode: "directory", filesScanned: files.length, findings, durationMs: Math.round(performance.now() - start) });
}

export async function scanUrl(targetUrl) {
  const start = performance.now();
  const findings = [];
  const parsed = new URL(targetUrl);

  if (parsed.protocol !== "https:") {
    findings.push({
      id: "NO_HTTPS",
      severity: "CRITICAL",
      title: "Site URL does not use HTTPS",
      file: targetUrl,
      line: 0,
      hint: "Serve production apps exclusively over HTTPS."
    });
  }

  const res = await fetch(targetUrl, { redirect: "follow", signal: AbortSignal.timeout(10000) });
  const html = await res.text();

  const requiredHeaders = [
    ["strict-transport-security", "MEDIUM", "Missing Strict-Transport-Security (HSTS) header"],
    ["x-content-type-options", "MEDIUM", "Missing X-Content-Type-Options: nosniff header"],
    ["content-security-policy", "LOW", "Missing Content-Security-Policy (CSP) header"],
    ["referrer-policy", "LOW", "Missing Referrer-Policy header"]
  ];
  for (const [hdr, sev, title] of requiredHeaders) {
    if (!res.headers.get(hdr)) {
      findings.push({ id: "MISSING_HEADER_" + hdr.toUpperCase().replace(/-/g, "_"), severity: sev, title, file: targetUrl, line: 0, hint: "Configure " + hdr + " at your CDN/host." });
    }
  }

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    if (rule.regex.test(html)) {
      findings.push({ id: rule.id, severity: rule.severity, title: rule.title, file: targetUrl, line: 0, hint: rule.hint });
    }
  }

  if (!/(privacy|privacidad|privacidade)/i.test(html)) {
    findings.push({ id: "MISSING_PRIVACY_POLICY", severity: "MEDIUM", title: "No Privacy Policy link found on homepage", file: targetUrl, line: 0, hint: "Link your Privacy Policy in the footer." });
  }
  if (!/(terms|terminos|términos|termos)/i.test(html)) {
    findings.push({ id: "MISSING_TERMS_OF_SERVICE", severity: "MEDIUM", title: "No Terms of Service link found on homepage", file: targetUrl, line: 0, hint: "Link your Terms of Service in the footer." });
  }

  return buildReport({ target: targetUrl, mode: "url", httpStatus: res.status, filesScanned: 1, findings, durationMs: Math.round(performance.now() - start) });
}

function buildReport(meta) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of meta.findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const penalty = counts.CRITICAL * 25 + counts.HIGH * 15 + counts.MEDIUM * 5 + counts.LOW * 2;
  const score = Math.max(0, 100 - penalty);
  return { ...meta, score, counts };
}
