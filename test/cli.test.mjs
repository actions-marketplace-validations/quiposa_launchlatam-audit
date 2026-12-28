import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanDirectory } from "../src/scanner.mjs";

// Test 1: Scan real /workspace/launchlatam repo (must complete in <2000ms, 0 critical)
const llReport = scanDirectory("/workspace/launchlatam");
assert.ok(llReport.durationMs < 2000, "Expected <2000ms, got " + llReport.durationMs + "ms");
assert.equal(llReport.counts.CRITICAL, 0, "Unexpected CRITICAL in /workspace/launchlatam: " + JSON.stringify(llReport.findings));
assert.ok(llReport.filesScanned > 20, "Expected >20 files scanned in /workspace/launchlatam");

// Test 2: Vulnerable AI-built Lovable/Supabase fixture
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ll-vuln-"));
try {
  fs.mkdirSync(path.join(tmp, "supabase/migrations"), { recursive: true });
  fs.mkdirSync(path.join(tmp, "supabase/functions/mp-webhook"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".env"),
    "SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.fakeSig1234567890\n"
  );
  fs.writeFileSync(
    path.join(tmp, "src.ts"),
    [
      'const k = "APP_USR-1234567890-1217-abcdef0123456789abcdef0123456789-999999";',
      'const VITE_SUPABASE_SERVICE_ROLE_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123";'
    ].join("\n") + "\n"
  );
  fs.writeFileSync(
    path.join(tmp, "supabase/migrations/001.sql"),
    [
      "CREATE TABLE public.orders (id uuid primary key, status text);",
      "CREATE TABLE public.notes (id uuid);",
      "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;",
      "CREATE POLICY open_all ON public.notes FOR ALL TO authenticated USING (true);"
    ].join("\n") + "\n"
  );
  fs.writeFileSync(
    path.join(tmp, "supabase/functions/mp-webhook/index.ts"),
    'export async function handler(req) { const b = await req.json(); if (b.status === "approved") unlock(); }\n'
  );

  const vReport = scanDirectory(tmp);
  assert.ok(vReport.durationMs < 2000, "Fixture scan took " + vReport.durationMs + "ms");
  const ids = new Set(vReport.findings.map(f => f.id));
  for (const expected of [
    "COMMITTED_ENV_SECRETS",
    "SUPABASE_SERVICE_ROLE_EXPOSED",
    "MERCADOPAGO_LIVE_TOKEN",
    "SUPABASE_TABLE_MISSING_RLS",
    "SUPABASE_OPEN_WRITE_POLICY",
    "UNVERIFIED_PAYMENT_WEBHOOK",
    "MISSING_PRIVACY_POLICY",
    "MISSING_TERMS_OF_SERVICE"
  ]) {
    assert.ok(ids.has(expected), "Missing expected finding: " + expected + ". Got: " + [...ids].join(", "));
  }

  // Test 3: CLI binary execution & CTA output + exit code 2 on --fail-on-critical
  const binPath = path.resolve("bin/launchlatam-audit.mjs");
  let exitCode = 0;
  let stdout = "";
  try {
    stdout = execFileSync(process.execPath, [binPath, tmp, "--fail-on-critical"], { encoding: "utf8" });
  } catch (err) {
    exitCode = err.status;
    stdout = err.stdout;
  }
  assert.equal(exitCode, 2, "Expected exit code 2 with --fail-on-critical");
  assert.ok(stdout.includes("https://launchlatam.pages.dev/en/#escaneo"), "Missing free scan CTA in CLI output");
  assert.ok(stdout.includes("https://launchlatam.pages.dev/en/security-audit-24h/"), "Missing audit CTA in CLI output");

  console.log("ALL CLI TESTS PASSED:", {
    launchlatamRepo: { files: llReport.filesScanned, score: llReport.score, critical: llReport.counts.CRITICAL, durationMs: llReport.durationMs },
    vulnerableFixture: { files: vReport.filesScanned, score: vReport.score, critical: vReport.counts.CRITICAL, high: vReport.counts.HIGH, medium: vReport.counts.MEDIUM, durationMs: vReport.durationMs, detectedIds: [...ids] }
  });
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
