import type { FixtureBundle } from "@sieve/shared-protocol";

export interface ObservedRequest {
  url: string;
  resourceType: string;
  blocked: boolean;
}

export interface OracleDiffSummary {
  falseNegatives: ObservedRequest[];
  falsePositives: ObservedRequest[];
  criticalFalsePositives: ObservedRequest[];
}

const CRITICAL_TYPES = new Set(["script", "xhr", "fetch", "xmlhttprequest", "stylesheet", "font"]);

/**
 * Compares Sieve's network blocking outcomes against a reference oracle run (e.g., uBlock Origin).
 */
export function compareAgainstOracle(
  pageUrl: string,
  sieveRequests: readonly ObservedRequest[],
  oracleRequests: readonly ObservedRequest[],
): OracleDiffSummary {
  const pageHost = safeHost(pageUrl);
  const oracleByKey = new Map<string, ObservedRequest>();
  for (const r of oracleRequests) {
    oracleByKey.set(`${r.resourceType}:${r.url}`, r);
  }

  const falseNegatives: ObservedRequest[] = [];
  const falsePositives: ObservedRequest[] = [];
  const criticalFalsePositives: ObservedRequest[] = [];

  for (const s of sieveRequests) {
    const o = oracleByKey.get(`${s.resourceType}:${s.url}`);
    if (!o) continue;
    if (o.blocked && !s.blocked) {
      falseNegatives.push(s);
    } else if (s.blocked && !o.blocked) {
      falsePositives.push(s);
      const isFirstParty = safeHost(s.url) === pageHost;
      if (isFirstParty && CRITICAL_TYPES.has(s.resourceType.toLowerCase())) {
        criticalFalsePositives.push(s);
      }
    }
  }

  return { falseNegatives, falsePositives, criticalFalsePositives };
}

/**
 * Generates a self-contained `.fixture.json` bundle from a crawl discrepancy for `sieve-cli replay`.
 */
export function buildRegressionFixture(
  testCase: string,
  pageUrl: string,
  expectedRequests: readonly ObservedRequest[],
): FixtureBundle {
  return {
    testCase,
    url: pageUrl,
    requests: expectedRequests.slice(0, 50).map((r) => ({
      url: r.url,
      type: r.resourceType.toUpperCase(),
      expectedVerdict: r.blocked ? "BLOCKED" : "UNMODIFIED",
    })),
  };
}

function safeHost(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}
