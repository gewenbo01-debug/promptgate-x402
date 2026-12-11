#!/usr/bin/env node
/**
 * PromptGate x402 CLI & local stdio MCP server.
 * Usage:
 *   promptgate-x402 --stdio
 *   promptgate-x402 --preset gitlab-hidden-issue
 *   promptgate-x402 --scan-file path/to/issue.md [--fail-on-high]
 *   promptgate-x402 --scan https://github.com/.../README.md
 */

import fs from "node:fs";
import readline from "node:readline";
import { CANONICAL_URL } from "../src/config.js";
import { handleMcpRequest } from "../src/mcp.js";
import { fetchAndSanitizeUrl, PROMPTGATE_PRESETS, sanitizeUntrustedContext } from "../src/sanitizerEngine.js";

function parseArgs(argv) {
  const opts = { stdio: false, failOnHigh: false, sanitizeOnly: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--stdio") opts.stdio = true;
    else if (a === "--fail-on-high") opts.failOnHigh = true;
    else if (a === "--sanitize") opts.sanitizeOnly = true;
    else if (a === "--preset" && argv[i + 1]) opts.preset = argv[++i];
    else if (a === "--scan-file" && argv[i + 1]) opts.scanFile = argv[++i];
    else if (a === "--scan" && argv[i + 1]) opts.scanUrl = argv[++i];
    else if (a === "--help" || a === "-h") opts.help = true;
  }
  return opts;
}

async function runStdio() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpRequest({ body: req, headers: {}, baseUrl: CANONICAL_URL });
      if (req.id !== undefined && req.id !== null) {
        process.stdout.write(`${JSON.stringify(res.body)}\n`);
      }
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(
      [
        "PromptGate x402 — Indirect Prompt Injection Firewall CLI & stdio MCP",
        "",
        "Options:",
        "  --stdio                  Run local stdio MCP server",
        "  --preset <name>          Audit built-in sample (gitlab-hidden-issue | unicode-smuggling | clean-github-issue)",
        "  --scan-file <path>       Scan a local markdown/html/issue file offline",
        "  --scan <url>             SSRF-safe scan of a public GitHub/GitLab/webpage URL",
        "  --sanitize               Print only sanitizedText instead of full JSON report",
        "  --fail-on-high           Exit with code 2 if score < 75 or CRITICAL finding detected",
      ].join("\n")
    );
    return;
  }

  if (opts.stdio) {
    await runStdio();
    return;
  }

  let report;
  if (opts.scanUrl) {
    report = await fetchAndSanitizeUrl(opts.scanUrl);
  } else if (opts.scanFile) {
    const raw = fs.readFileSync(opts.scanFile, "utf8");
    report = sanitizeUntrustedContext(raw, opts.scanFile);
  } else {
    const key = opts.preset || "gitlab-hidden-issue";
    const preset = PROMPTGATE_PRESETS[key];
    if (!preset) {
      throw new Error(`Unknown preset "${key}". Available: ${Object.keys(PROMPTGATE_PRESETS).join(", ")}`);
    }
    report = sanitizeUntrustedContext(preset.text, preset.source);
  }

  if (opts.sanitizeOnly) {
    console.log(report.sanitizedText);
  } else {
    console.log(JSON.stringify(report, null, 2));
  }

  if (opts.failOnHigh && (report.score < 75 || report.findings.some((f) => f.severity === "CRITICAL"))) {
    process.exitCode = 2;
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
