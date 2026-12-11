/**
 * Machine-readable discovery documents for PromptGate x402.
 */

import { PAY_TO_ADDRESS, PRICING, PROMPTGATE_GUIDES, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";

export function buildX402Discovery(baseUrl) {
  return {
    version: 2,
    service: SERVICE_ID,
    name: SERVICE_NAME,
    network: "eip155:8453",
    payTo: PAY_TO_ADDRESS,
    resources: [`${baseUrl}/api/sanitize`],
    endpoints: [
      {
        path: "/api/sanitize",
        method: "GET",
        priceUsd: "0.005",
        amountAtomic: PRICING.sanitizeAtomic,
        description:
          "SSRF-safe 14-rule indirect prompt injection firewall & deterministic context sanitizer for GitLab/GitHub issues, Markdown, HTML, and Unicode Tag smuggling ($0.005 Base USDC).",
      },
    ],
    freeEndpoints: ["/api/health", "/api/scan", "/api/scan-text", "/api/sample-kit", "/api/kit-manifest", "/mcp"],
  };
}

export function buildOpenApiSpec(baseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic 14-rule Indirect Prompt Injection Firewall & Issue/PR/Markdown Sanitizer detecting hidden HTML comments, GitLab/GitHub directives, Unicode Tag smuggling, Bidi overrides, and CSS cloaking.",
      "x-guidance":
        "Use FREE GET /api/scan?url=... or POST /api/scan-text for instant 14-rule sanitization. Use PAID GET/POST /api/sanitize ($0.005 Base USDC via x402) for machine-payable agent context firewalling.",
      contact: {
        name: "GeWenbo (gewenbo.eth)",
        url: "https://psyverse.fun/payment",
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { operationId: "healthCheck", summary: "Service health", security: [], responses: { 200: { description: "OK" } } },
      },
      "/api/scan": {
        get: {
          operationId: "scanUntrustedUrl",
          summary: "Free live SSRF-safe GitHub/GitLab issue, Markdown, or webpage prompt-injection scan & sanitize",
          security: [],
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Audit report + sanitizedText + SHA-256 receipt" } },
        },
      },
      "/api/scan-text": {
        post: {
          operationId: "scanUntrustedText",
          summary: "Free offline scan & sanitize of raw untrusted issue/Markdown/HTML text",
          security: [],
          responses: { 200: { description: "Audit report + sanitizedText + SHA-256 receipt" } },
        },
      },
      "/api/sanitize": {
        get: {
          operationId: "sanitizeContextX402",
          summary: "Machine-payable Indirect Prompt Injection Firewall & Sanitizer ($0.005 Base USDC via x402)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.005", currency: "USD" },
          },
          parameters: [
            { name: "url", in: "query", required: false, schema: { type: "string" } },
            { name: "text", in: "query", required: false, schema: { type: "string" } },
          ],
          responses: {
            200: { description: "Sanitized context payload + findings + SHA-256 receipt" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/verify-tx": {
        post: {
          operationId: "verifyKitOrder",
          summary: "Verify 5-chain USDC/USDT txHash ($19+) and issue Firewall Kit ZIP token",
          security: [],
          responses: { 200: { description: "Kit token issued" } },
        },
      },
    },
  };
}

export function buildMcpDiscovery(baseUrl) {
  return {
    mcpVersion: "2024-11-05",
    name: SERVICE_NAME,
    serverId: SERVICE_ID,
    version: SERVICE_VERSION,
    transport: "streamable-http",
    endpoint: `${baseUrl}/mcp`,
    openapi: `${baseUrl}/openapi.json`,
    x402: `${baseUrl}/.well-known/x402.json`,
    tools: ["scan_untrusted_context", "audit_issue_url", "check_unicode_smuggling", "sanitize_context_paid"],
  };
}

export function buildLlmsTxt(baseUrl) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Indirect Prompt Injection Firewall & Issue/PR/Markdown Sanitizer: strip hidden GitLab/GitHub issue directives, Unicode Tag smuggling (U+E0000), Bidi overrides, CSS cloaking, and shell coercion before AI agents read untrusted text.",
    "",
    "## Free Endpoints",
    `- Web Firewall UI: ${baseUrl}/`,
    `- Shareable Audit Report: ${baseUrl}/report?url=https://raw.githubusercontent.com/gewenbo01-debug/promptgate-x402/main/README.md`,
    `- Embeddable Safety Badge (SVG): ${baseUrl}/badge.svg?url=https://raw.githubusercontent.com/gewenbo01-debug/promptgate-x402/main/README.md`,
    `- Live URL Scan API: ${baseUrl}/api/scan?url=https://raw.githubusercontent.com/gewenbo01-debug/promptgate-x402/main/README.md`,
    `- Offline Text Scan API: POST ${baseUrl}/api/scan-text`,
    `- Free 2-File Sample Kit ZIP: ${baseUrl}/api/sample-kit`,
    `- Remote MCP (Streamable HTTP): ${baseUrl}/mcp`,
    `- MCP Discovery: ${baseUrl}/.well-known/mcp.json`,
    `- OpenAPI Spec: ${baseUrl}/openapi.json`,
    "",
    "## Paid Endpoints (x402 Base USDC)",
    `- Machine-Payable Context Firewall ($0.005 USDC): ${baseUrl}/api/sanitize?url=https://raw.githubusercontent.com/gewenbo01-debug/promptgate-x402/main/README.md`,
    "",
    "## PromptGate Firewall Kit ($19 USDC/USDT on 5 chains or PayPal)",
    `- Bundle Manifest: ${baseUrl}/api/kit-manifest`,
    `- On-Chain Verify: POST ${baseUrl}/api/verify-tx`,
    `- Sovereign Payment Portal: https://psyverse.fun/payment`,
    "",
    "## Security Guides",
    ...PROMPTGATE_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
  ].join("\n");
}

export function buildSitemapXml(baseUrl) {
  const urls = [`${baseUrl}/`, `${baseUrl}/report`, ...PROMPTGATE_GUIDES.map((g) => `${baseUrl}/guides/${g.slug}`)];
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map((u) => `  <url><loc>${u}</loc><changefreq>weekly</changefreq></url>`),
    "</urlset>",
  ].join("\n");
}

export function buildRobotsTxt(baseUrl) {
  return [
    "User-agent: *",
    "Allow: /",
    "User-agent: GPTBot",
    "Allow: /",
    "User-agent: ClaudeBot",
    "Allow: /",
    "User-agent: PerplexityBot",
    "Allow: /",
    `Sitemap: ${baseUrl}/sitemap.xml`,
    "",
  ].join("\n");
}
