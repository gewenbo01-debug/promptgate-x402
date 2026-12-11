# PromptGate x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-promptgate-x402-b4a3449e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-promptgate-x402-b4a3449e)

Deterministic 14-rule **Indirect Prompt Injection Firewall & Issue/PR/Markdown Sanitizer** for Claude Code, Cursor, Codex, OpenClaw, MCP fetchers, and CI pipelines.

Detects and deterministically strips hidden GitLab/GitHub issue directives (`<!-- ... -->`), invisible Unicode Tag smuggling (`U+E0000–U+E007F`), Bidi overrides, CSS cloaked blocks (`display:none`), role-delimiter spoofing, pipe-to-shell coercion, and secret lures in under 20ms with zero LLM calls.

## Links

- **Live Web Firewall:** [https://promptgate.psyverse.fun](https://promptgate.psyverse.fun)
- **Glama MCP Connector:** [https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/promptgate-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/promptgate-x402)
- **GitHub:** [https://github.com/gewenbo01-debug/promptgate-x402](https://github.com/gewenbo01-debug/promptgate-x402)
- **Sovereign AI Hub ($59 All-34-Kit Bundle):** [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Quick Start (Zero-Dependency CLI & stdio MCP)

```bash
# Test GitLab 19.2 hidden issue directive sanitization offline
npx -y github:gewenbo01-debug/promptgate-x402 --preset gitlab-hidden-issue

# Scan a local Markdown / issue file in CI
npx -y github:gewenbo01-debug/promptgate-x402 --scan-file ./issue.md --fail-on-high

# Run as local stdio MCP server
npx -y github:gewenbo01-debug/promptgate-x402 --stdio
```

## Endpoints

- `GET /` — Free interactive 14-rule Prompt Injection Firewall UI
- `GET /api/scan?url=...` — SSRF-safe live GitHub/GitLab/webpage sanitizer
- `POST /api/scan-text` — Free offline text sanitizer (`{ text, source }`)
- `GET /api/sample-kit` — Free 2-file CI Guard sample ZIP
- `GET /api/sanitize` — Paid x402 Base USDC endpoint (`$0.005 USDC` via `eip155:8453`)
- `POST /mcp` — Streamable HTTP MCP endpoint (4 read-only annotated tools)
- `POST /api/verify-tx` — 5-chain USDC/USDT verification for the `$19` PromptGate Firewall Kit ZIP
