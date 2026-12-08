import { describe, expect, it } from "vitest";
import { detectAnomalies, type PageTelemetrySnapshot } from "./anomaly-detector.js";
import { buildRegressionFixture, compareAgainstOracle } from "./oracle-comparator.js";

const cleanBase: PageTelemetrySnapshot = {
  url: "https://news.example.com/story",
  visibleTextLength: 2400,
  bodyTextSample: "Breaking news article content...",
  scrollLocked: false,
  videoCount: 1,
  primaryIframeCount: 0,
  consoleErrors: [],
  modals: [],
  iframes: [],
  sponsoredLabelsVisible: 0,
};

describe("crawler-swarm anomaly-detector", () => {
  it("flags anti-adblock walls, runtime breakage, and leaked IAB ads", () => {
    const broken: PageTelemetrySnapshot = {
      ...cleanBase,
      visibleTextLength: 400,
      bodyTextSample: "Please disable your ad blocker to continue reading.",
      scrollLocked: true,
      videoCount: 0,
      consoleErrors: [
        "ReferenceError: googletag is not defined",
        "TypeError: cannot read adSlot",
        "ReferenceError: canRunAds is not defined",
      ],
      modals: [
        {
          coverageRatio: 0.65,
          position: "fixed",
          zIndex: 9999,
          textSample: "Please disable your ad blocker",
        },
      ],
      iframes: [
        {
          src: "https://ads.thirdparty.net/frame",
          width: 300,
          height: 250,
          isThirdParty: true,
          visible: true,
        },
      ],
      sponsoredLabelsVisible: 2,
    };

    const findings = detectAnomalies(cleanBase, broken);
    const kinds = new Set(findings.map((f) => f.kind));
    expect(kinds.has("ANTI_ADBLOCK_WALL")).toBe(true);
    expect(kinds.has("RUNTIME_BREAKAGE")).toBe(true);
    expect(kinds.has("LEAKED_AD_SURFACE")).toBe(true);
  });

  it("reports zero anomalies on clean filtered page", () => {
    expect(detectAnomalies(cleanBase, cleanBase)).toEqual([]);
  });
});

describe("crawler-swarm oracle-comparator", () => {
  it("distinguishes false negatives and critical first-party false positives", () => {
    const diff = compareAgainstOracle(
      "https://site.test/page",
      [
        { url: "https://site.test/app.js", resourceType: "script", blocked: true },
        { url: "https://ads.net/track.js", resourceType: "script", blocked: false },
      ],
      [
        { url: "https://site.test/app.js", resourceType: "script", blocked: false },
        { url: "https://ads.net/track.js", resourceType: "script", blocked: true },
      ],
    );

    expect(diff.falseNegatives).toHaveLength(1);
    expect(diff.falsePositives).toHaveLength(1);
    expect(diff.criticalFalsePositives).toHaveLength(1);

    const fixture = buildRegressionFixture("site.test diff", "https://site.test/page", [
      { url: "https://ads.net/track.js", resourceType: "script", blocked: true },
    ]);
    expect(fixture.requests[0]?.expectedVerdict).toBe("BLOCKED");
  });
});
