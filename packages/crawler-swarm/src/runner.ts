import fs from "node:fs";
import path from "node:path";
import { chromium, type BrowserContext } from "playwright";
import {
  detectAnomalies,
  type AnomalyFinding,
  type PageTelemetrySnapshot,
} from "./anomaly-detector.js";
import {
  buildRegressionFixture,
  compareAgainstOracle,
  type ObservedRequest,
} from "./oracle-comparator.js";

export interface CrawlConfig {
  urls: string[];
  sieveExtensionPath: string;
  oracleExtensionPath?: string;
  fixturesOutDir?: string;
  concurrency?: number;
  settleMs?: number;
}

export interface SiteCrawlResult {
  url: string;
  anomalies: AnomalyFinding[];
  falseNegatives: number;
  falsePositives: number;
  criticalFalsePositives: number;
  exportedFixturePath?: string;
}

async function captureRun(
  url: string,
  extensionPath: string | undefined,
  settleMs: number,
): Promise<{ snapshot: PageTelemetrySnapshot; requests: ObservedRequest[] }> {
  const userDataDir = fs.mkdtempSync(path.join(osTmpDir(), "sieve-crawl-"));
  const args = [
    ...(process.env.HEADED === "1" ? [] : ["--headless=new"]),
    "--no-sandbox",
    "--disable-dev-shm-usage",
    ...(extensionPath
      ? [
          `--disable-extensions-except=${extensionPath}`,
          `--load-extension=${extensionPath}`,
        ]
      : []),
  ];

  let context: BrowserContext | null = null;
  try {
    context = await chromium.launchPersistentContext(userDataDir, {
      headless: false,
      viewport: { width: 1440, height: 900 },
      args,
    });

    const page = await context.newPage();
    const consoleErrors: string[] = [];
    const requests: ObservedRequest[] = [];

    page.on("pageerror", (err) => consoleErrors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("requestfailed", (req) => {
      const errText = req.failure()?.errorText ?? "";
      requests.push({
        url: req.url(),
        resourceType: req.resourceType(),
        blocked: errText.includes("ERR_BLOCKED_BY_CLIENT"),
      });
    });
    page.on("requestfinished", (req) => {
      requests.push({
        url: req.url(),
        resourceType: req.resourceType(),
        blocked: false,
      });
    });

    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20_000 });
    // Incremental lazy-load scroll trigger
    for (let step = 1; step <= 3; step++) {
      await page.evaluate((y) => window.scrollTo(0, y), step * 600);
      await page.waitForTimeout(350);
    }
    await page.waitForTimeout(settleMs);

    const domData = await page.evaluate(() => {
      const vw = window.innerWidth || 1440;
      const vh = window.innerHeight || 900;
      const vwArea = vw * vh;
      const pageHost = location.hostname.toLowerCase();

      const htmlOverflow = getComputedStyle(document.documentElement).overflow;
      const bodyOverflow = getComputedStyle(document.body).overflow;
      const scrollLocked = htmlOverflow === "hidden" || bodyOverflow === "hidden";

      const modals: Array<{
        coverageRatio: number;
        position: string;
        zIndex: number;
        textSample: string;
      }> = [];
      for (const el of Array.from(document.querySelectorAll("div,section,aside"))) {
        const cs = getComputedStyle(el);
        if (cs.position !== "fixed" && cs.position !== "sticky") continue;
        if (cs.display === "none" || cs.visibility === "hidden") continue;
        const rect = el.getBoundingClientRect();
        const coverageRatio = (rect.width * rect.height) / vwArea;
        if (coverageRatio > 0.25) {
          modals.push({
            coverageRatio,
            position: cs.position,
            zIndex: Number.parseInt(cs.zIndex, 10) || 0,
            textSample: (el.textContent ?? "").slice(0, 160),
          });
        }
      }

      const iframes = Array.from(document.querySelectorAll("iframe")).map((f) => {
        const rect = f.getBoundingClientRect();
        const cs = getComputedStyle(f);
        let frameHost = "";
        try {
          frameHost = new URL(f.src, location.href).hostname.toLowerCase();
        } catch {
          frameHost = "";
        }
        return {
          src: f.src,
          width: Math.round(rect.width),
          height: Math.round(rect.height),
          isThirdParty: frameHost !== "" && frameHost !== pageHost,
          visible: cs.display !== "none" && rect.width > 10 && rect.height > 10,
        };
      });

      let sponsoredLabelsVisible = 0;
      for (const el of Array.from(document.querySelectorAll("span,div,p,label"))) {
        const txt = (el.textContent ?? "").trim();
        if (txt === "Sponsored" || txt === "Advertisement") {
          const rect = el.getBoundingClientRect();
          if (rect.width > 0 && rect.height > 0) sponsoredLabelsVisible += 1;
        }
      }

      const bodyText = document.body?.innerText ?? "";
      return {
        visibleTextLength: bodyText.trim().length,
        bodyTextSample: bodyText.slice(0, 2000),
        scrollLocked,
        videoCount: document.querySelectorAll("video").length,
        primaryIframeCount: iframes.filter((i) => i.visible).length,
        modals,
        iframes,
        sponsoredLabelsVisible,
      };
    });

    return {
      snapshot: {
        url,
        consoleErrors,
        ...domData,
      },
      requests,
    };
  } finally {
    await context?.close().catch(() => {});
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

function osTmpDir(): string {
  return process.env.TMPDIR || "/tmp";
}

export async function runCrawlSwarm(config: CrawlConfig): Promise<SiteCrawlResult[]> {
  const settleMs = config.settleMs ?? 1200;
  const results: SiteCrawlResult[] = [];

  for (const url of config.urls) {
    const baseline = await captureRun(url, undefined, settleMs);
    const sieve = await captureRun(url, config.sieveExtensionPath, settleMs);
    const oracle = config.oracleExtensionPath
      ? await captureRun(url, config.oracleExtensionPath, settleMs)
      : null;

    const anomalies = detectAnomalies(baseline.snapshot, sieve.snapshot);
    const diff = oracle
      ? compareAgainstOracle(url, sieve.requests, oracle.requests)
      : { falseNegatives: [], falsePositives: [], criticalFalsePositives: [] };

    let exportedFixturePath: string | undefined;
    if (
      config.fixturesOutDir &&
      (anomalies.length > 0 || diff.criticalFalsePositives.length > 0)
    ) {
      fs.mkdirSync(config.fixturesOutDir, { recursive: true });
      const slug = url.replace(/[^a-z0-9]+/gi, "-").slice(0, 48);
      const outPath = path.join(config.fixturesOutDir, `crawl-${slug}.fixture.json`);
      const bundle = buildRegressionFixture(
        `Crawler anomaly: ${url}`,
        url,
        oracle ? oracle.requests : sieve.requests,
      );
      fs.writeFileSync(outPath, JSON.stringify(bundle, null, 2));
      exportedFixturePath = outPath;
    }

    results.push({
      url,
      anomalies,
      falseNegatives: diff.falseNegatives.length,
      falsePositives: diff.falsePositives.length,
      criticalFalsePositives: diff.criticalFalsePositives.length,
      exportedFixturePath,
    });
  }

  return results;
}
