export interface ModalCandidate {
  coverageRatio: number;
  position: string;
  zIndex: number;
  textSample: string;
}

export interface IframeCandidate {
  src: string;
  width: number;
  height: number;
  isThirdParty: boolean;
  visible: boolean;
}

export interface PageTelemetrySnapshot {
  url: string;
  visibleTextLength: number;
  bodyTextSample: string;
  scrollLocked: boolean;
  videoCount: number;
  primaryIframeCount: number;
  consoleErrors: string[];
  modals: ModalCandidate[];
  iframes: IframeCandidate[];
  sponsoredLabelsVisible: number;
}

export type AnomalyKind =
  | "ANTI_ADBLOCK_WALL"
  | "RUNTIME_BREAKAGE"
  | "LEAKED_AD_SURFACE";

export interface AnomalyFinding {
  kind: AnomalyKind;
  severity: "critical" | "warning";
  reason: string;
}

const WALL_PHRASES = [
  "disable your ad blocker",
  "turn off your ad blocker",
  "whitelist us",
  "adblock detected",
  "ad blocker detected",
  "please disable adblock",
];

const IAB_AD_SIZES: ReadonlyArray<readonly [number, number]> = [
  [300, 250],
  [728, 90],
  [160, 600],
  [300, 600],
  [970, 250],
  [320, 50],
];

/**
 * Evaluates oracle-free breakage, anti-adblock wall, and leaked-ad heuristics
 * comparing a filtered page capture against an unblocked Baseline capture.
 */
export function detectAnomalies(
  baseline: PageTelemetrySnapshot,
  filtered: PageTelemetrySnapshot,
): AnomalyFinding[] {
  const findings: AnomalyFinding[] = [];

  // 1. Anti-Adblock Wall Detector
  const largeModal = filtered.modals.find(
    (m) =>
      (m.position === "fixed" || m.position === "sticky") &&
      m.coverageRatio > 0.3,
  );
  const lowerBody = filtered.bodyTextSample.toLowerCase();
  const matchedPhrase = WALL_PHRASES.find((p) => lowerBody.includes(p));
  const newScrollLock = filtered.scrollLocked && !baseline.scrollLocked;

  if (matchedPhrase || (largeModal && newScrollLock)) {
    findings.push({
      kind: "ANTI_ADBLOCK_WALL",
      severity: "critical",
      reason: matchedPhrase
        ? `Detected anti-adblock wall phrasing ("${matchedPhrase}")`
        : `Large fixed/sticky modal (${Math.round((largeModal?.coverageRatio ?? 0) * 100)}% viewport) with scroll lock`,
    });
  }

  // 2. Runtime / Functionality Breakage Detector
  const baseRefErrors = countRuntimeErrors(baseline.consoleErrors);
  const filtRefErrors = countRuntimeErrors(filtered.consoleErrors);
  if (filtRefErrors >= baseRefErrors + 3) {
    findings.push({
      kind: "RUNTIME_BREAKAGE",
      severity: "critical",
      reason: `Spike in uncaught ReferenceError/TypeError messages (${baseRefErrors} -> ${filtRefErrors})`,
    });
  }

  if (baseline.videoCount > 0 && filtered.videoCount === 0) {
    findings.push({
      kind: "RUNTIME_BREAKAGE",
      severity: "critical",
      reason: `Primary <video> elements disappeared (${baseline.videoCount} -> 0)`,
    });
  }

  if (
    baseline.visibleTextLength > 200 &&
    filtered.visibleTextLength < baseline.visibleTextLength * 0.3
  ) {
    const dropPct = Math.round(
      (1 - filtered.visibleTextLength / baseline.visibleTextLength) * 100,
    );
    findings.push({
      kind: "RUNTIME_BREAKAGE",
      severity: "critical",
      reason: `Visible text collapsed by ${dropPct}% compared to baseline`,
    });
  }

  // 3. Leaked Ad Surface Detector
  for (const frame of filtered.iframes) {
    if (!frame.visible || !frame.isThirdParty) continue;
    const isIab = IAB_AD_SIZES.some(
      ([w, h]) => Math.abs(frame.width - w) <= 6 && Math.abs(frame.height - h) <= 6,
    );
    if (isIab) {
      findings.push({
        kind: "LEAKED_AD_SURFACE",
        severity: "warning",
        reason: `Visible third-party IAB ad iframe (${frame.width}x${frame.height}): ${frame.src}`,
      });
    }
  }

  if (filtered.sponsoredLabelsVisible > 0) {
    findings.push({
      kind: "LEAKED_AD_SURFACE",
      severity: "warning",
      reason: `${filtered.sponsoredLabelsVisible} unhidden "Sponsored"/"Advertisement" node(s) detected`,
    });
  }

  return findings;
}

function countRuntimeErrors(errors: readonly string[]): number {
  return errors.filter(
    (e) => e.includes("ReferenceError") || e.includes("TypeError"),
  ).length;
}
