import type { PauseRule } from "@sieve/shared-protocol";

const MULTIPART_TLDS = new Set([
  "co.uk",
  "co.jp",
  "co.kr",
  "co.nz",
  "co.za",
  "co.in",
  "co.il",
  "co.id",
  "com.au",
  "com.br",
  "com.cn",
  "com.mx",
  "com.sg",
  "com.tw",
  "com.tr",
  "com.ar",
  "com.hk",
  "org.uk",
  "org.au",
  "org.nz",
  "gov.uk",
  "gov.au",
  "gov.ca",
  "ac.uk",
  "ac.jp",
  "net.au",
  "net.uk",
]);

/**
 * Extracts a registrable base domain (eTLD+1) from a hostname.
 */
export function extractBaseDomain(hostname: string): string {
  const clean = hostname.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!clean) return "";
  // IPv4 / IPv6 / localhost
  if (/^[\d.]+$/.test(clean) || clean.includes(":")) return clean;
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  const keep = MULTIPART_TLDS.has(lastTwo) && parts.length >= 3 ? 3 : 2;
  return parts.slice(parts.length - keep).join(".");
}

/**
 * Normalizes a URL for exact-URL pause matching (lowercased origin, hash stripped).
 */
export function normalizeExactUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return rawUrl.split("#")[0] ?? rawUrl;
  }
}

/**
 * Returns the first pause rule matching `pageUrl` (exact_url > host > base_domain).
 */
export function findMatchingPauseRule(
  pageUrl: string,
  rules: readonly PauseRule[],
): PauseRule | null {
  if (!pageUrl || rules.length === 0) return null;
  let host = "";
  let normalized = "";
  try {
    const parsed = new URL(pageUrl);
    host = parsed.hostname.toLowerCase();
    parsed.hash = "";
    normalized = parsed.toString();
  } catch {
    return null;
  }

  for (const r of rules) {
    if (r.scope === "exact_url" && r.value === normalized) return r;
  }
  for (const r of rules) {
    if (r.scope === "host" && r.value === host) return r;
  }
  for (const r of rules) {
    if (
      r.scope === "base_domain" &&
      (host === r.value || host.endsWith(`.${r.value}`))
    ) {
      return r;
    }
  }
  return null;
}

/**
 * Builds Chrome MV3 dynamic `allowAllRequests` rules for persisted pause rules.
 */
export function buildPauseDnrRules(
  rules: readonly PauseRule[],
  startRuleId = 50_000,
): chrome.declarativeNetRequest.Rule[] {
  const out: chrome.declarativeNetRequest.Rule[] = [];
  let nextId = startRuleId;

  for (const rule of rules) {
    if (!rule.value) continue;
    const action: chrome.declarativeNetRequest.RuleAction = {
      type: "allowAllRequests" as chrome.declarativeNetRequest.RuleActionType,
    };
    const mainFrame = ["main_frame" as chrome.declarativeNetRequest.ResourceType];

    if (rule.scope === "base_domain") {
      out.push({
        id: nextId++,
        priority: 100,
        action,
        condition: {
          requestDomains: [rule.value],
          resourceTypes: mainFrame,
        },
      });
    } else if (rule.scope === "host") {
      // Combine requestDomains + anchored urlFilter so only the exact host matches (no child subdomains).
      out.push({
        id: nextId++,
        priority: 100,
        action,
        condition: {
          requestDomains: [rule.value],
          urlFilter: `|http*://${rule.value}^`,
          isUrlFilterCaseSensitive: false,
          resourceTypes: mainFrame,
        },
      });
    } else if (rule.scope === "exact_url") {
      if (!/^[\x20-\x7E]+$/.test(rule.value)) continue;
      out.push({
        id: nextId++,
        priority: 100,
        action,
        condition: {
          urlFilter: `|${rule.value}|`,
          isUrlFilterCaseSensitive: true,
          resourceTypes: mainFrame,
        },
      });
    }
  }

  return out;
}
