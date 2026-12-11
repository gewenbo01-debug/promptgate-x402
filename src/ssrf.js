/**
 * SSRF guard blocking private/loopback/link-local IP literals and DNS resolutions.
 */

import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIPv6(ip) {
  const norm = ip.toLowerCase();
  if (norm === "::1" || norm === "::" || norm.startsWith("fe80:") || norm.startsWith("fc") || norm.startsWith("fd")) {
    return true;
  }
  if (norm.startsWith("::ffff:")) {
    return isPrivateIPv4(norm.slice("::ffff:".length));
  }
  return false;
}

export function isPrivateIp(ip) {
  const kind = net.isIP(ip);
  if (kind === 4) return isPrivateIPv4(ip);
  if (kind === 6) return isPrivateIPv6(ip);
  return true;
}

export function normalizeTargetUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  const parsed = new URL(trimmed);
  if (parsed.hostname.toLowerCase() === "github.com") {
    const parts = parsed.pathname.split("/").filter(Boolean);
    if (parts.length >= 5 && parts[2] === "blob") {
      const [owner, repo, , branch, ...rest] = parts;
      return `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rest.join("/")}`;
    }
  }
  return parsed.toString();
}

export async function assertSafePublicUrl(rawUrl, lookupFn = dns.lookup) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only http:// and https:// URLs are supported");
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!hostname || hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local")) {
    throw new Error("Blocked private/localhost target");
  }
  if (net.isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) throw new Error("Blocked private IP target");
    return parsed;
  }
  const records = await lookupFn(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution returned no records for ${hostname}`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error(`Blocked DNS resolution to private IP (${rec.address})`);
    }
  }
  return parsed;
}
