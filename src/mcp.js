/**
 * Streamable HTTP & stdio MCP Server for PromptGate x402.
 */

import { PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { fetchAndSanitizeUrl, PROMPTGATE_PRESETS, sanitizeUntrustedContext } from "./sanitizerEngine.js";
import { assertSafePublicUrl, normalizeTargetUrl } from "./ssrf.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "scan_untrusted_context",
    description:
      "Deterministically scan and sanitize raw untrusted text, Markdown, HTML, or issue descriptions across 14 indirect prompt-injection rules (hidden HTML comments, CSS cloaking, Unicode Tag smuggling, role spoofing, shell coercion) and return clean sanitizedText.",
    annotations: {
      title: "Offline Untrusted Context Sanitizer",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 300000, description: "Raw untrusted text, Markdown, or HTML to sanitize" },
        source: { type: "string", maxLength: 200, description: "Optional source label" },
      },
      required: ["text"],
    },
  },
  {
    name: "audit_issue_url",
    description:
      "Fetch a public GitHub/GitLab issue, Markdown file, or webpage with SSRF protection, run 14 indirect prompt-injection checks, and return sanitized text plus SHA-256 quarantine receipt.",
    annotations: {
      title: "Live Issue & Webpage Injection Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", maxLength: 2048, description: "Public HTTPS URL of issue, Markdown, or page" },
      },
      required: ["url"],
    },
  },
  {
    name: "check_unicode_smuggling",
    description:
      "Inspect a string or preset attack sample for invisible Unicode Tag characters (U+E0000-U+E007F), Bidi overrides, and zero-width steganography, decoding hidden instructions.",
    annotations: {
      title: "Invisible Unicode Smuggling Decoder",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 100000, description: "Text to inspect (optional if preset is passed)" },
        preset: { type: "string", enum: Object.keys(PROMPTGATE_PRESETS), description: "Built-in test vector preset" },
      },
    },
  },
  {
    name: "sanitize_context_paid",
    description:
      "Paid x402 Indirect Prompt Injection Firewall ($0.005 Base USDC): SSRF-safe URL fetch or raw context sanitization with full 14-rule findings and SHA-256 auditReceipt.",
    annotations: {
      title: "Paid PromptGate Context Firewall (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", maxLength: 2048, description: "Public HTTPS URL to sanitize" },
        text: { type: "string", maxLength: 300000, description: "Raw text to sanitize if url is omitted" },
      },
    },
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error };
}

export async function handleMcpRequest({ body, headers = {}, baseUrl }) {
  if (!body || typeof body !== "object") {
    return { status: 400, body: jsonRpcError(null, -32600, "Invalid JSON-RPC request") };
  }

  const { id, method, params = {} } = body;

  if (method === "initialize") {
    return {
      status: 200,
      body: jsonRpcResult(id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
      }),
    };
  }

  if (method === "notifications/initialized" || method === "ping") {
    return { status: 200, body: jsonRpcResult(id, {}) };
  }

  if (method === "tools/list") {
    return { status: 200, body: jsonRpcResult(id, { tools: TOOL_LIST }) };
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "scan_untrusted_context") {
      try {
        const report = sanitizeUntrustedContext(args.text, args.source || "mcp-inline");
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          body: jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err.message }] }),
        };
      }
    }

    if (toolName === "audit_issue_url") {
      try {
        const report = await fetchAndSanitizeUrl(args.url);
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          body: jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err.message }] }),
        };
      }
    }

    if (toolName === "check_unicode_smuggling") {
      try {
        const preset = args.preset ? PROMPTGATE_PRESETS[args.preset] : null;
        const text = args.text || preset?.text;
        const report = sanitizeUntrustedContext(text, preset?.source || "unicode-check");
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          body: jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err.message }] }),
        };
      }
    }

    if (toolName === "sanitize_context_paid") {
      const resourceUrl = `${baseUrl}/api/sanitize`;
      const paymentPayload = extractPaymentHeader(headers, params._meta);
      if (!paymentPayload) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  buildPaymentRequiredBody({
                    amountAtomic: PRICING.sanitizeAtomic,
                    resourceUrl,
                    description: "Indirect Prompt Injection Firewall & Sanitizer ($0.005 Base USDC)",
                  }),
                  null,
                  2
                ),
              },
            ],
          }),
        };
      }

      const settled = await verifyAndSettleX402({
        paymentPayload,
        amountAtomic: PRICING.sanitizeAtomic,
        resourceUrl,
        description: "Indirect Prompt Injection Firewall & Sanitizer ($0.005 Base USDC)",
        preVerifyFn: async () => {
          if (args.url) {
            await assertSafePublicUrl(args.url);
            await assertSafePublicUrl(normalizeTargetUrl(args.url));
          } else if (!args.text || !String(args.text).trim()) {
            throw new Error("Provide either url or text");
          }
        },
      });
      if (!settled.ok) {
        return {
          status: 200,
          body: jsonRpcResult(id, { isError: true, content: [{ type: "text", text: settled.reason }] }),
        };
      }

      const report = args.url
        ? await fetchAndSanitizeUrl(args.url)
        : sanitizeUntrustedContext(args.text, "mcp-paid-inline");
      return {
        status: 200,
        body: jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify({ ...report, paidBy: settled.payer }, null, 2) }],
          structuredContent: { ...report, paidBy: settled.payer },
        }),
      };
    }

    return { status: 404, body: jsonRpcError(id, -32601, `Unknown tool: ${toolName}`) };
  }

  return { status: 404, body: jsonRpcError(id, -32601, `Method not found: ${method}`) };
}
