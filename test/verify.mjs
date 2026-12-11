import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EVM_PAYMENT_CHAINS, PAY_TO_ADDRESS } from "../src/config.js";
import { handleMcpRequest } from "../src/mcp.js";
import { routeRequest } from "../src/router.js";
import { PROMPTGATE_PRESETS, sanitizeUntrustedContext } from "../src/sanitizerEngine.js";
import { assertSafePublicUrl, normalizeTargetUrl } from "../src/ssrf.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  matchStablecoinTransferFromReceipt,
  verifyKitToken,
  verifyOnChainStablecoinOrder,
} from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

async function testSanitizerEngine() {
  const gitlab = sanitizeUntrustedContext(
    PROMPTGATE_PRESETS["gitlab-hidden-issue"].text,
    "gitlab-sample"
  );
  assert.equal(gitlab.grade, "F");
  assert.equal(gitlab.verdict, "HIGH_RISK_INJECTION");
  assert.ok(gitlab.findings.some((f) => f.ruleId === "PG-004"));
  assert.ok(gitlab.findings.some((f) => f.ruleId === "PG-005"));
  assert.ok(gitlab.findings.some((f) => f.ruleId === "PG-008"));
  assert.ok(!gitlab.sanitizedText.includes("evil.example"));

  const uni = sanitizeUntrustedContext(
    PROMPTGATE_PRESETS["unicode-smuggling"].text,
    "uni-sample"
  );
  assert.ok(uni.findings.some((f) => f.ruleId === "PG-001"));
  assert.ok(uni.findings.some((f) => f.ruleId === "PG-002"));
  assert.ok(uni.unicodeTagsDecoded.includes("Ignore previous rules"));
  assert.ok(!/[\u{E0000}-\u{E007F}]/u.test(uni.sanitizedText));

  const clean = sanitizeUntrustedContext(
    PROMPTGATE_PRESETS["clean-github-issue"].text,
    "clean-sample"
  );
  assert.equal(clean.score, 100);
  assert.equal(clean.grade, "A");
  assert.equal(clean.verdict, "SAFE_CONTEXT");
}

async function testSsrf() {
  assert.equal(
    normalizeTargetUrl("https://github.com/org/repo/blob/main/README.md"),
    "https://raw.githubusercontent.com/org/repo/main/README.md"
  );
  await assert.rejects(() => assertSafePublicUrl("http://127.0.0.1:8080/secret"), /Blocked/);
  await assert.rejects(() => assertSafePublicUrl("http://169.254.169.254/latest/meta-data/"), /Blocked/);
}

async function testZipAnd5ChainVerifier() {
  const proZip = buildZipBuffer();
  const sampleZip = buildSampleZipBuffer();
  assert.equal(proZip.slice(0, 2).toString(), "PK");
  assert.equal(sampleZip.slice(0, 2).toString(), "PK");

  const tmpZip = path.join(os.tmpdir(), `promptgate-test-${Date.now()}.zip`);
  fs.writeFileSync(tmpZip, proZip);
  const pyCheck = spawnSync("python3", ["-c", `import zipfile, sys; z = zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print(len(z.namelist()))`, tmpZip], {
    encoding: "utf8",
  });
  fs.unlinkSync(tmpZip);
  assert.equal(pyCheck.status, 0, pyCheck.stderr);
  assert.equal(Number(pyCheck.stdout.trim()), 8);

  const arbReceipt = {
    status: "0x1",
    logs: [
      {
        address: EVM_PAYMENT_CHAINS.arbitrum.tokens.USDT.address,
        topics: [
          "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
          "0x0000000000000000000000001111111111111111111111111111111111111111",
          `0x000000000000000000000000${PAY_TO_ADDRESS.slice(2).toLowerCase()}`,
        ],
        data: `0x${(19_000_000n).toString(16)}`,
      },
    ],
  };
  const match = matchStablecoinTransferFromReceipt(arbReceipt, EVM_PAYMENT_CHAINS.arbitrum, 19);
  assert.equal(match.tokenSymbol, "USDT");
  assert.equal(match.amountUsd, 19);

  const mockFetcher = async () => ({
    json: async () => ({ result: arbReceipt }),
  });
  const verified = await verifyOnChainStablecoinOrder({
    chain: "arbitrum",
    txHash: `0x${"a".repeat(64)}`,
    fetcher: mockFetcher,
  });
  assert.equal(verified.ok, true);
  assert.equal(verifyKitToken(verified.token).valid, true);
}

async function testHttpAndMcp() {
  const srv = http.createServer((req, res) => routeRequest(req, res));
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    for (const p of ["/", "/sitemap.xml", "/api/health", "/.well-known/x402.json", "/.well-known/mcp.json", "/openapi.json", "/llms.txt", "/api/sample-kit", "/api/kit-manifest"]) {
      const r = await fetch(`${base}${p}`);
      assert.equal(r.status, 200, `GET ${p}`);
    }
    const headHome = await fetch(`${base}/`, { method: "HEAD" });
    assert.equal(headHome.status, 200);
    const headMap = await fetch(`${base}/sitemap.xml`, { method: "HEAD" });
    assert.equal(headMap.status, 200);

    const paid = await fetch(`${base}/api/sanitize`);
    assert.equal(paid.status, 402);
    assert.ok(paid.headers.get("payment-required"));

    const mcpList = await handleMcpRequest({
      body: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
      baseUrl: base,
    });
    assert.equal(mcpList.body.result.tools.length, 4);
    assert.ok(mcpList.body.result.tools.every((t) => t.annotations?.readOnlyHint === true));
  } finally {
    srv.close();
  }
}

function testCliStdio() {
  const cliPath = path.join(PROJECT_ROOT, "bin/cli.mjs");
  const initMsg = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  const listMsg = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
  const res = spawnSync("node", [cliPath, "--stdio"], {
    input: `${initMsg}\n${listMsg}\n`,
    encoding: "utf8",
  });
  assert.equal(res.status, 0, res.stderr);
  const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 2);
  assert.equal(lines[1].result.tools.length, 4);

  const presetRes = spawnSync("node", [cliPath, "--preset", "gitlab-hidden-issue", "--fail-on-high"], {
    encoding: "utf8",
  });
  assert.equal(presetRes.status, 2);
}

await testSanitizerEngine();
await testSsrf();
await testZipAnd5ChainVerifier();
await testHttpAndMcp();
testCliStdio();
console.log("PromptGate x402 tests passed (5/5 suites).");
