import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(
  path.resolve(__dirname, "../../packages/crawler-swarm/package.json"),
);
const { chromium } = require("playwright");
const extensionPath = path.resolve(__dirname, "../../packages/extension/dist/chrome");

if (!fs.existsSync(path.join(extensionPath, "manifest.json"))) {
  console.error("Extension build missing at", extensionPath);
  process.exit(1);
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(`<!doctype html>
<html>
  <head><title>Sieve E2E Fixture</title></head>
  <body>
    <main id="content">Article body text</main>
    <div id="ad-box" class="ad-banner" style="width:728px;height:90px;">Sponsored Banner</div>
    <script src="https://googleads.g.doubleclick.net/pagead/ads.js"></script>
  </body>
</html>`);
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const userDataDir = fs.mkdtempSync("/tmp/sieve-e2e-");

let context;
try {
  context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      ...(process.env.HEADED === "1" ? [] : ["--headless=new"]),
      "--no-sandbox",
      `--disable-extensions-except=${extensionPath}`,
      `--load-extension=${extensionPath}`,
    ],
  });

  const page = await context.newPage();
  let doubleclickBlocked = false;
  page.on("requestfailed", (req) => {
    if (
      req.url().includes("doubleclick.net") &&
      (req.failure()?.errorText ?? "").includes("ERR_BLOCKED_BY_CLIENT")
    ) {
      doubleclickBlocked = true;
    }
  });

  await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });
  await page.waitForFunction(
    () => {
      const el = document.getElementById("ad-box");
      return el && el.getBoundingClientRect().height === 0;
    },
    { timeout: 6000 },
  );

  const adHeight = await page.evaluate(() => {
    const el = document.getElementById("ad-box");
    return el ? el.getBoundingClientRect().height : -1;
  });

  if (!doubleclickBlocked) {
    throw new Error("Expected doubleclick.net script to be blocked by Sieve DNR");
  }
  if (adHeight !== 0) {
    throw new Error(`Expected .ad-banner height to collapse to 0, got ${adHeight}`);
  }
  console.log("PASS: Chrome MV3 extension E2E verified (network block + cosmetic collapse)");
} finally {
  await context?.close().catch(() => {});
  server.close();
  fs.rmSync(userDataDir, { recursive: true, force: true });
}
