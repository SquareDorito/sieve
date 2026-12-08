import type { FixtureBundle, NetworkDecisionEvent } from "@sieve/shared-protocol";

/**
 * Packages captured tab network decisions and active sandbox rules into a deterministic
 * `.fixture.json` bundle compatible with `sieve-cli replay`.
 */
export function buildFixtureBundle(
  events: readonly NetworkDecisionEvent[],
  sandboxRules: string,
): FixtureBundle {
  const firstPage = events.find((e) => e.resourceType === "main_frame") ?? events[0];
  const pageUrl = firstPage?.sourceUrl || firstPage?.url || "https://example.com/";
  let host = "page";
  try {
    host = new URL(pageUrl).hostname;
  } catch {
    // Keep default host label
  }

  // Deduplicate by (url, resourceType) keeping the latest verdict
  const seen = new Map<string, NetworkDecisionEvent>();
  for (const ev of events) {
    seen.set(`${ev.resourceType}:${ev.url}`, ev);
  }

  const requests = Array.from(seen.values())
    .slice(0, 100)
    .map((ev) => ({
      url: ev.url,
      type: ev.resourceType.toUpperCase(),
      expectedVerdict: ev.verdict,
      ...(ev.redirectTarget ? { expectedRedirect: ev.redirectTarget } : {}),
    }));

  return {
    testCase: `Captured trace: ${host}`,
    url: pageUrl,
    requests,
    ...(sandboxRules.trim() ? { sandboxRules: sandboxRules.trim() } : {}),
  };
}

/**
 * Triggers a client-side JSON file download from the DevTools panel.
 */
export function downloadFixtureBundle(bundle: FixtureBundle): void {
  const json = JSON.stringify(bundle, null, 2);
  const blob = new Blob([json], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const slug = bundle.testCase
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
  a.href = url;
  a.download = `${slug || "sieve-trace"}.fixture.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
