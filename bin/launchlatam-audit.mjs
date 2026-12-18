#!/usr/bin/env node
import { scanDirectory, scanUrl } from "../src/scanner.mjs";

const args = process.argv.slice(2);
const flags = new Set(args.filter(a => a.startsWith("--")));
const target = args.find(a => !a.startsWith("--")) || ".";

if (flags.has("--help") || flags.has("-h")) {
  console.log(`launchlatam-audit — Automated security & launch-readiness check for AI-built apps

Usage:
  npx launchlatam-audit [path|url] [--json] [--fail-on-critical]

Examples:
  npx launchlatam-audit .
  npx launchlatam-audit https://yourapp.com
`);
  process.exit(0);
}

const isUrl = /^https?:\/\//i.test(target);
const report = isUrl ? await scanUrl(target) : scanDirectory(target);

if (flags.has("--json")) {
  console.log(JSON.stringify(report, null, 2));
} else {
  const icon = { CRITICAL: "[CRITICAL]", HIGH: "[HIGH]", MEDIUM: "[MEDIUM]", LOW: "[LOW]" };
  console.log(`\nLaunchLatam Security & Launch Check — ${report.target}`);
  console.log(`Score: ${report.score}/100 | Files: ${report.filesScanned} | Time: ${report.durationMs}ms`);
  console.log(`Summary: ${report.counts.CRITICAL} critical, ${report.counts.HIGH} high, ${report.counts.MEDIUM} medium, ${report.counts.LOW} low\n`);

  if (report.findings.length === 0) {
    console.log("PASS: No critical, high, or medium issues detected by automated checks.");
  } else {
    for (const f of report.findings) {
      const loc = f.line ? `${f.file}:${f.line}` : f.file;
      console.log(`${icon[f.severity]} ${f.title} (${loc})`);
      console.log(`   -> ${f.hint}`);
    }
  }

  console.log("\nNote: Automated check, not a manual audit or pentest.");
  console.log("Need up to 5 critical findings fixed via PR in 72 business hours ($29 USD) or the Supabase RLS + Mercado Pago Kit?");
  console.log("-> https://launchlatam.pages.dev/planes/?ref=cli\n");
}

if (flags.has("--fail-on-critical") && report.counts.CRITICAL > 0) {
  process.exit(2);
}
