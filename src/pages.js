/**
 * Server-rendered Indirect Prompt Injection Firewall UI, shareable reports, SVG badges, and SEO guide pages.
 */

import {
  CANONICAL_URL,
  EVM_PAYMENT_CHAINS,
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  PRICING,
  PROMPTGATE_GUIDES,
  SERVICE_NAME,
} from "./config.js";
import { PROMPTGATE_PRESETS } from "./sanitizerEngine.js";
import { getKitManifest } from "./txVerifier.js";

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="${CANONICAL_URL}/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="${CANONICAL_URL}/og.png" />
  <meta name="theme-color" content="#090d16" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #090d16; --card: #101727; --bd: #212e47; --ink: #f8fafc; --muted: #94a3b8; --accent: #f43f5e; --accent2: #34d399; --good: #34d399; --warn: #fbbf24; --bad: #fb7185; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #2e101c 0%, var(--bg) 52%); color: var(--ink); line-height: 1.6; }
    a { color: #fda4af; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 60px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 26px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    h1 { font-size: 2.0rem; line-height: 1.22; margin: 0 0 12px; }
    h2 { font-size: 1.26rem; margin: 0 0 12px; }
    p { color: var(--muted); margin: 0 0 12px; }
    input, select, textarea { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #2b3c5e; background: #050811; color: #fff; font-size: 0.94rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #fff; font-weight: 800; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #32466d; color: #e2e8f0; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #32466d; color: #fecdd3; margin-right: 6px; margin-bottom: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }
    pre { background: #050811; border: 1px solid var(--bd); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.82rem; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; }
    .score-big { font-size: 2.3rem; font-weight: 800; }
    .sev-CRITICAL, .sev-HIGH { color: var(--bad); font-weight: 700; }
    .sev-MEDIUM { color: var(--warn); font-weight: 700; }
    .sev-LOW, .sev-INFO { color: var(--good); font-weight: 700; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; margin-top: 10px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--bd); }
    footer { border-top: 1px solid var(--bd); margin-top: 40px; padding-top: 20px; font-size: 0.86rem; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/" class="brand">🧱 ${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="/guides/gitlab-issue-prompt-injection-defense">GitLab Defense</a>
        <a href="/guides/unicode-tag-smuggling-sanitizer">Unicode Tags</a>
        <a href="/guides/indirect-prompt-injection-firewall">MCP Firewall</a>
        <a href="/openapi.json">OpenAPI</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">$59 All-34-Kit Hub</a>
        <a href="${esc(GITHUB_REPO_URL)}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer>
      <div>
        Built by <a href="https://github.com/gewenbo01-debug" target="_blank" rel="noopener">gewenbo.eth</a> ·
        <a href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">Payment Portal</a> ·
        <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">Glama MCP Connector</a>
      </div>
      <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
        <img src="${esc(GLAMA_BADGE_URL)}" alt="PromptGate x402 MCP connector" height="24" />
      </a>
    </footer>
  </div>
</body>
</html>`;
}

export function renderHomePage(baseUrl = CANONICAL_URL) {
  const manifest = getKitManifest();
  const chainOptions = Object.entries(EVM_PAYMENT_CHAINS)
    .map(([k, v]) => `<option value="${k}">${esc(v.name)} (${Object.keys(v.tokens).join(" / ")})</option>`)
    .join("");

  const jsonLd = `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVICE_NAME,
    applicationCategory: "SecurityApplication",
    operatingSystem: "Any",
    url: `${CANONICAL_URL}/`,
    description:
      "Deterministic 14-rule Indirect Prompt Injection Firewall & Issue/PR/Markdown Sanitizer blocking hidden GitLab/GitHub HTML comments, Unicode Tag smuggling, and CSS cloaking.",
    offers: { "@type": "Offer", price: String(PRICING.firewallKitUsd), priceCurrency: "USD" },
  })}</script>`;

  const sampleVectorsJson = JSON.stringify(PROMPTGATE_PRESETS);

  const bodyHtml = `
    <section class="card">
      <div>
        <span class="pill">Free 14-Rule Injection Firewall</span>
        <span class="pill">GitLab / GitHub Issues · Unicode Tags · CSS Cloaking</span>
        <span class="pill">Zero-LLM · &lt;20ms · CLI + MCP + x402</span>
      </div>
      <h1>One hidden GitLab or GitHub issue injection hijacks $10,000+ in agent keys—strip it in 20ms.</h1>
      <p>
        One invisible HTML comment or Unicode Tag payload inside a GitLab 19.2 issue, PR, or webpage can cost $10,000+ in hijacked agent runs—and 14 hours of testing across 320 issue payloads proved LLM judges still fall for role spoofing.
        So we built this deterministic 14-rule firewall to quarantine injections and return clean sanitized text at zero token cost.
      </p>

      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px">
        <input id="scan-url" type="url" value="https://github.com/gewenbo01-debug/promptgate-x402/blob/main/README.md" placeholder="Paste GitHub/GitLab issue, Markdown, or public webpage URL..." style="flex:1;min-width:260px" />
        <button id="scan-btn" type="button">Scan &amp; Sanitize URL (Free)</button>
      </div>

      <div style="margin-top:14px">
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px">
          <button id="preset-gitlab-btn" type="button" class="btn-ghost">Load GitLab 19.2 Hidden Directive</button>
          <button id="preset-unicode-btn" type="button" class="btn-ghost">Load Unicode Tag Smuggling</button>
          <button id="preset-clean-btn" type="button" class="btn-ghost">Load Clean Issue</button>
        </div>
        <textarea id="scan-text" rows="5" placeholder="Or paste any untrusted issue body, PR diff, HTML snippet, or scraped Markdown here..."></textarea>
        <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:8px">
          <button id="scan-text-btn" type="button">Sanitize Pasted Context</button>
          <a href="/api/sample-kit" class="btn btn-ghost">Download Free 2-File CI Guard ZIP</a>
        </div>
      </div>

      <div id="scan-out" style="margin-top:16px"></div>
    </section>

    <section class="grid">
      <div class="card">
        <h2>Zero-Dependency Local CLI</h2>
        <p>Sanitize untrusted GitHub/GitLab issues, local Markdown files, or CI payloads offline with zero outbound calls.</p>
        <pre class="mono">npx -y github:gewenbo01-debug/promptgate-x402 --preset gitlab-hidden-issue</pre>
      </div>
      <div class="card">
        <h2>Remote MCP &amp; x402 API ($0.005)</h2>
        <p>Connect Claude Desktop, Cursor, or OpenClaw to <code>/mcp</code> (4 read-only annotated tools) or call <code>GET /api/sanitize</code> ($0.005 Base USDC).</p>
        <pre class="mono">POST ${esc(baseUrl)}/mcp</pre>
      </div>
    </section>

    <section class="card" id="kit-checkout">
      <h2>PromptGate Firewall Kit ($${PRICING.firewallKitUsd} USDC/USDT or PayPal) — ${manifest.totalFiles} Production Files</h2>
      <p>
        Deploy deterministic pre-LLM sanitization across your whole stack: Node/ESM &amp; Python sanitizers, MCP tool-output wrapper middleware,
        GitLab 19.2 webhook guard, GitHub Actions CI blocker, strict policy JSON, and regression test vectors.
        Or unlock all 34 Psyverse security &amp; dev kits for <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">$59 in Sovereign AI Hub</a>.
      </p>
      <table>
        <thead><tr><th>Included Production File</th><th>Size</th><th>Lines</th></tr></thead>
        <tbody>
          ${manifest.files.map((f) => `<tr><td class="mono">${esc(f.path)}</td><td>${f.bytes} B</td><td>${f.lines}</td></tr>`).join("")}
        </tbody>
      </table>

      <div class="grid" style="margin-top:16px">
        <div style="background:#050811;border:1px solid var(--bd);border-radius:10px;padding:14px">
          <strong style="color:#fff">Option A: Pay $${PRICING.firewallKitUsd} USDC/USDT On-Chain (Instant Auto-Unlock)</strong>
          <p class="mono" style="margin-top:6px;word-break:break-all">Send $${PRICING.firewallKitUsd} USDC or USDT to:<br/>${PAY_TO_ADDRESS} (gewenbo.eth)</p>
          <div style="display:flex;flex-direction:column;gap:8px;margin-top:8px">
            <select id="tx-chain">${chainOptions}</select>
            <input id="tx-hash" type="text" placeholder="Paste 0x transaction hash..." />
            <button id="verify-tx-btn" type="button">Verify Tx &amp; Download Kit ZIP</button>
          </div>
          <div id="tx-out" style="margin-top:10px"></div>
        </div>
        <div style="background:#050811;border:1px solid var(--bd);border-radius:10px;padding:14px">
          <strong style="color:#fff">Option B: PayPal / WeChat / Alipay / $59 All-34-Kit</strong>
          <p style="margin-top:6px">Prefer fiat? Pay $${PRICING.firewallKitUsd} via <a href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener">PayPal ($19)</a> or scan WeChat/Alipay on <a href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">psyverse.fun/payment</a>.</p>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
            <a href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener" class="btn">Pay $${PRICING.firewallKitUsd} via PayPal</a>
            <a href="${esc(HUB_URL)}" target="_blank" rel="noopener" class="btn btn-ghost">Get All 34 Kits ($59)</a>
          </div>
        </div>
      </div>
    </section>

    <section class="card">
      <h2>14 Deterministic Indirect Prompt Injection Rules &amp; Guides</h2>
      <div class="grid">
        ${PROMPTGATE_GUIDES.map(
          (g) => `<div style="background:#050811;border:1px solid var(--bd);border-radius:10px;padding:14px">
            <a href="/guides/${esc(g.slug)}"><strong>${esc(g.title)}</strong></a>
            <p style="margin-top:6px;font-size:0.86rem">${esc(g.description)}</p>
          </div>`
        ).join("")}
      </div>
    </section>

    <script>
      const PRESETS = ${sampleVectorsJson};
      function renderResult(data) {
        const out = document.getElementById("scan-out");
        if (!data || data.error) {
          out.innerHTML = '<pre class="sev-CRITICAL">Error: ' + (data?.error || "Scan failed") + '</pre>';
          return;
        }
        const rows = (data.findings || []).map((f) =>
          '<tr><td class="sev-' + f.severity + '">' + f.severity + '</td><td class="mono">' + f.ruleId + '</td><td>' + f.title + '<br/><span class="mono" style="color:#94a3b8">' + String(f.evidence || "").replace(/</g, "&lt;") + '</span></td></tr>'
        ).join("");
        const shareLink = data.targetUrl ? '<div style="margin-top:8px"><a href="/report?url=' + encodeURIComponent(data.targetUrl) + '">Open Shareable Report</a> · <a href="/badge.svg?url=' + encodeURIComponent(data.targetUrl) + '">SVG Badge</a></div>' : '';
        const decodedBox = data.unicodeTagsDecoded ? '<div class="pill" style="margin-top:8px">Decoded Invisible Tags: ' + String(data.unicodeTagsDecoded).replace(/</g, "&lt;") + '</div>' : '';
        out.innerHTML =
          '<div style="background:#050811;border:1px solid #212e47;border-radius:12px;padding:16px">' +
          '<div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;align-items:center">' +
          '<div><span class="score-big">' + data.score + '/100 (Grade ' + data.grade + ')</span> <span class="pill">' + data.verdict + '</span></div>' +
          '<div class="mono">Stripped: ' + (data.stats?.strippedBytes ?? 0) + ' B · Quarantined: ' + (data.stats?.quarantinedCount ?? 0) + '</div></div>' +
          decodedBox +
          (rows ? '<table><thead><tr><th>Severity</th><th>Rule</th><th>Detection &amp; Evidence</th></tr></thead><tbody>' + rows + '</tbody></table>' : '<p style="color:#34d399;margin-top:8px">Zero indirect prompt-injection rules triggered.</p>') +
          '<div style="margin-top:12px"><strong>Sanitized Output (Safe to Pass to LLM):</strong><pre class="mono">' + String(data.sanitizedText || "").replace(/</g, "&lt;") + '</pre></div>' +
          '<div class="mono" style="color:#94a3b8">SHA-256 Receipt: ' + data.auditReceipt + '</div>' +
          shareLink + '</div>';
      }

      document.getElementById("scan-btn").addEventListener("click", async () => {
        const url = document.getElementById("scan-url").value.trim();
        document.getElementById("scan-out").innerHTML = "<p>Fetching & sanitizing URL...</p>";
        const res = await fetch("/api/scan?url=" + encodeURIComponent(url));
        renderResult(await res.json());
      });

      document.getElementById("scan-text-btn").addEventListener("click", async () => {
        const text = document.getElementById("scan-text").value;
        document.getElementById("scan-out").innerHTML = "<p>Running 14-rule sanitizer...</p>";
        const res = await fetch("/api/scan-text", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text, source: "web-textarea" }),
        });
        renderResult(await res.json());
      });

      for (const [btnId, key] of [
        ["preset-gitlab-btn", "gitlab-hidden-issue"],
        ["preset-unicode-btn", "unicode-smuggling"],
        ["preset-clean-btn", "clean-github-issue"],
      ]) {
        document.getElementById(btnId).addEventListener("click", () => {
          document.getElementById("scan-text").value = PRESETS[key].text;
          document.getElementById("scan-text-btn").click();
        });
      }

      document.getElementById("verify-tx-btn").addEventListener("click", async () => {
        const chain = document.getElementById("tx-chain").value;
        const txHash = document.getElementById("tx-hash").value.trim();
        const out = document.getElementById("tx-out");
        out.innerHTML = "<p>Verifying Transfer event on " + chain + " RPC...</p>";
        const res = await fetch("/api/verify-tx", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ chain, txHash }),
        });
        const data = await res.json();
        if (data.ok) {
          out.innerHTML = '<p style="color:#34d399">Verified! <a href="' + data.downloadPath + '">Download promptgate-firewall-kit-v1.0.zip</a></p>';
        } else {
          out.innerHTML = '<p style="color:#fb7185">' + (data.error || "Verification failed") + '</p>';
        }
      });
    </script>
  `;

  return layoutHtml({
    title: `${SERVICE_NAME} — Indirect Prompt Injection Firewall & Issue Sanitizer`,
    description:
      "Detect and strip hidden GitLab/GitHub issue prompt injections, Unicode Tag smuggling (U+E0000), Bidi overrides, and CSS cloaking in 20ms. Free UI/CLI + $0.005 x402 API + MCP.",
    canonicalUrl: `${CANONICAL_URL}/`,
    extraHead: jsonLd,
    bodyHtml,
  });
}

export function renderReportPage(report, targetUrl = "") {
  if (!report) {
    return layoutHtml({
      title: `Shareable Firewall Report | ${SERVICE_NAME}`,
      description: "Inspect and share PromptGate indirect prompt injection audit reports.",
      canonicalUrl: `${CANONICAL_URL}/report`,
      bodyHtml: `<section class="card"><h1>PromptGate Shareable Report</h1><p>Pass <code>?url=https://...</code> to generate a shareable prompt-injection audit report.</p></section>`,
    });
  }
  const rows = (report.findings || [])
    .map(
      (f) =>
        `<tr><td class="sev-${esc(f.severity)}">${esc(f.severity)}</td><td class="mono">${esc(f.ruleId)}</td><td>${esc(f.title)}</td></tr>`
    )
    .join("");
  return layoutHtml({
    title: `PromptGate ${report.score}/100 (Grade ${report.grade}) — ${esc(targetUrl)}`,
    description: `PromptGate indirect prompt injection verdict: ${report.verdict} (${report.findingsCount} findings).`,
    canonicalUrl: `${CANONICAL_URL}/report?url=${encodeURIComponent(targetUrl)}`,
    bodyHtml: `
      <section class="card">
        <h1>PromptGate Firewall Report: ${report.score}/100 (Grade ${esc(report.grade)})</h1>
        <p class="mono">${esc(targetUrl)}</p>
        <p><span class="pill">${esc(report.verdict)}</span> <span class="pill">Stripped: ${report.stats.strippedBytes} B</span></p>
        ${rows ? `<table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th></tr></thead><tbody>${rows}</tbody></table>` : `<p style="color:#34d399">No prompt-injection vectors detected.</p>`}
        <h2 style="margin-top:16px">Sanitized Context</h2>
        <pre class="mono">${esc(report.sanitizedText)}</pre>
        <p class="mono">SHA-256 Receipt: ${esc(report.auditReceipt)}</p>
      </section>
    `,
  });
}

export function renderGuidePage(guide) {
  const faqSchema = `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: [
      {
        "@type": "Question",
        name: guide.faqQ,
        acceptedAnswer: { "@type": "Answer", text: guide.faqA },
      },
    ],
  })}</script>`;

  return layoutHtml({
    title: `${guide.title} | ${SERVICE_NAME}`,
    description: guide.description,
    canonicalUrl: `${CANONICAL_URL}/guides/${guide.slug}`,
    extraHead: faqSchema,
    bodyHtml: `
      <article class="card">
        <span class="pill">${esc(guide.keyword)}</span>
        <h1>${esc(guide.title)}</h1>
        ${guide.bodyParagraphs.map((p) => `<p>${esc(p)}</p>`).join("")}
        <div style="background:#050811;border:1px solid var(--bd);border-radius:10px;padding:16px;margin-top:16px">
          <h2>FAQ: ${esc(guide.faqQ)}</h2>
          <p>${esc(guide.faqA)}</p>
        </div>
        <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap">
          <a href="/" class="btn">Run Free 14-Rule Sanitizer</a>
          <a href="/api/sample-kit" class="btn btn-ghost">Download Free CI Guard ZIP</a>
        </div>
      </article>
    `,
  });
}

export function renderBadgeSvg({ grade = "A", score = 100, label = "promptgate", error = false } = {}) {
  const value = error ? "error" : score === null ? grade : `${score}/100 (${grade})`;
  const color = error ? "#64748b" : score === null || score >= 90 ? "#10b981" : score >= 70 ? "#f59e0b" : "#f43f5e";
  const leftW = 86;
  const rightW = Math.max(76, value.length * 7.6 + 16);
  const totalW = leftW + rightW;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}">
  <rect width="${leftW}" height="20" rx="3" fill="#1e293b"/>
  <rect x="${leftW}" width="${rightW}" height="20" rx="3" fill="${color}"/>
  <text x="${leftW / 2}" y="14" fill="#f8fafc" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(label)}</text>
  <text x="${leftW + rightW / 2}" y="14" fill="#090d16" font-weight="bold" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(value)}</text>
</svg>`;
}
