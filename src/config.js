/**
 * Core configuration for PromptGate x402.
 */

export const SERVICE_ID = "promptgate-x402";
export const SERVICE_NAME = "PromptGate x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://promptgate.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/promptgate-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/promptgate-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/promptgate-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";

export const LICENSE_SIGNING_SECRET =
  process.env.PROMPTGATE_LICENSE_SECRET || "promptgate-x402-firewall-secret-2026";

export const PRICING = {
  sanitizeAtomic: "5000", // $0.005 USDC on Base
  firewallKitUsd: 19,
  firewallKitAtomic: 19_000_000,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const PROMPTGATE_GUIDES = [
  {
    slug: "gitlab-issue-prompt-injection-defense",
    title: "How to Block Hidden GitLab & GitHub Issue Prompt Injections",
    description:
      "Neutralize hidden HTML comments and forced repository directives inside GitLab 19.2 and GitHub issues before Claude Code, Cursor, or CI agents execute commands.",
    keyword: "gitlab prompt injection defense",
    faqQ: "Why are GitLab and GitHub issue descriptions risky for AI coding agents?",
    faqA: "Issues can embed invisible HTML comments, CSS-cloaked blocks, or hidden directives instructing AI agents to follow arbitrary repo instructions or invoke glab/gh CLI tools without human review.",
    bodyParagraphs: [
      "When an autonomous coding agent reads an external GitLab or GitHub issue, any hidden HTML comment or cloaked instruction inside the DOM enters the same token stream as your trusted engineering prompt.",
      "PromptGate x402 runs 14 deterministic regex, DOM, and Unicode rules in under 20ms—stripping dangerous hidden spans and returning a clean, quarantined payload with a SHA-256 audit receipt.",
    ],
  },
  {
    slug: "unicode-tag-smuggling-sanitizer",
    title: "Detecting & Stripping Invisible Unicode Tag Smuggling (U+E0000)",
    description:
      "Decode and strip invisible Unicode Tag characters (U+E0000-U+E007F), Bidi overrides, and zero-width steganography from untrusted LLM context.",
    keyword: "unicode tag smuggling prompt injection",
    faqQ: "Can attackers hide full prompts in completely blank-looking Markdown text?",
    faqA: "Yes. Unicode Tag codepoints (U+E0000 to U+E007F) render invisibly in browsers and Git diffs while modern LLM tokenizers still read them as ASCII instructions.",
    bodyParagraphs: [
      "Standard linters and human code reviewers miss Unicode Tag blocks, zero-width joiners, and Bidirectional overrides because editors render zero pixels for those bytes.",
      "PromptGate automatically detects, decodes for inspection, and strips invisible Tag codepoints before any external text touches your LLM.",
    ],
  },
  {
    slug: "indirect-prompt-injection-firewall",
    title: "Zero-LLM Indirect Prompt Injection Firewall for MCP & RAG Pipelines",
    description:
      "Sanitize scraped HTML, Markdown docs, and webhook payloads deterministically without paying a second LLM call to guard the first.",
    keyword: "indirect prompt injection firewall",
    faqQ: "Why use a deterministic sanitizer instead of an LLM-based guardrail?",
    faqA: "An LLM-as-a-judge adds 400-1500ms latency, extra token burn on every fetch, and can itself be jailbroken by role-delimiter spoofing.",
    bodyParagraphs: [
      "Deterministic structural sanitization strips invisible channels (HTML comments, hidden CSS, Tag Unicode, role markers) in microseconds at zero token cost.",
      "Integrate PromptGate via /api/sanitize ($0.005 Base USDC), Streamable HTTP /mcp, or the $19 Firewall Kit middleware.",
    ],
  },
  {
    slug: "github-actions-issue-sanitizer",
    title: "GitHub Actions Pre-Agent Issue & PR Sanitizer Workflow",
    description:
      "Block poisoned pull requests, issue comments, and markdown submissions in CI before autonomous triage or coding bots read them.",
    keyword: "github actions prompt injection check",
    faqQ: "How can CI pipelines protect triage bots from malicious issue payloads?",
    faqA: "Run a deterministic sanitizer step on github.event.issue.body or pull_request.body that rejects or strips hidden HTML comments, Unicode tags, and shell pipes prior to invoking an AI agent.",
    bodyParagraphs: [
      "Every public repository that connects an AI triage bot to Issues or PRs exposes an unauthenticated prompt surface to the entire internet.",
      "Use npx -y github:gewenbo01-debug/promptgate-x402 --scan-file or the included GitHub Actions workflow in the $19 Firewall Kit to quarantine payloads automatically.",
    ],
  },
  {
    slug: "mcp-untrusted-context-sanitizer",
    title: "Securing MCP Tool Responses & Web Fetchers Against Prompt Hijacking",
    description:
      "Wrap third-party MCP web fetchers and issue readers with deterministic sanitization and SHA-256 quarantine receipts.",
    keyword: "mcp context sanitizer",
    faqQ: "Should MCP clients sanitize web pages before passing text to the model?",
    faqA: "Yes. Web pages and issue trackers routinely embed hidden HTML comments, CSS display:none blocks, and aria-hidden directives that hijack downstream MCP tool calls.",
    bodyParagraphs: [
      "When an MCP server returns raw HTML or Markdown from the open web, hidden prompt injections travel straight into the host agent's tool-calling loop.",
      "PromptGate wraps untrusted fetches with deterministic stripping and emits a verifiable SHA-256 auditReceipt.",
    ],
  },
];
