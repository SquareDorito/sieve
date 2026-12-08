import type {
  ContentScriptRequest,
  CosmeticInitResponse,
  GenericCosmeticResponse,
  ProceduralMatchPayload,
} from "@sieve/shared-protocol";
import {
  applyProceduralRules,
  collectNewTokens,
  injectHidingCss,
  setRevealHidden,
} from "./cosmetic-dom.js";

const hostname = location.hostname.toLowerCase();
const pageUrl = location.href;

if (hostname) {
  const seenClasses = new Set<string>();
  const seenIds = new Set<string>();
  const appliedEarlySelectors = new Set<string>();
  const appliedGenericSelectors = new Set<string>();

  // Forward DevTools MAIN-world probe messages to background telemetry
  window.addEventListener("message", (ev: MessageEvent) => {
    if (ev.source !== window) return;
    const data = ev.data as {
      __sieveProbe?: boolean;
      probeType?: "bait_element" | "property_trap" | "shadow_dom";
      detail?: string;
      selectorOrProperty?: string;
      recommendedRule?: string | null;
    } | null;
    if (!data?.__sieveProbe || !data.probeType) return;
    chrome.runtime
      .sendMessage({
        type: "REPORT_PROBE_EVENT",
        probeType: data.probeType,
        detail: data.detail ?? "",
        selectorOrProperty: data.selectorOrProperty ?? "",
        recommendedRule: data.recommendedRule ?? null,
      } satisfies ContentScriptRequest)
      .catch(() => {});
  });

  // Listen for Reveal Hidden Elements toggle from DevTools
  chrome.runtime.onMessage.addListener((msg: { type?: string; enabled?: boolean }) => {
    if (msg?.type === "SET_REVEAL_HIDDEN") {
      const allSelectors = [
        ...Array.from(appliedEarlySelectors),
        ...Array.from(appliedGenericSelectors),
      ];
      setRevealHidden(Boolean(msg.enabled), allSelectors);
    }
  });

  let pendingClasses: string[] = [];
  let pendingIds: string[] = [];
  let proceduralRules: ProceduralMatchPayload[] = [];
  let flushTimer: number | null = null;
  let paused = false;

  const scheduleFlush = () => {
    if (paused || flushTimer !== null) return;
    flushTimer = window.setTimeout(() => {
      flushTimer = null;
      const classes = pendingClasses;
      const ids = pendingIds;
      pendingClasses = [];
      pendingIds = [];

      if (classes.length > 0 || ids.length > 0) {
        chrome.runtime
          .sendMessage({
            type: "LOOKUP_GENERIC_COSMETIC",
            hostname,
            url: pageUrl,
            classes,
            ids,
          } satisfies ContentScriptRequest)
          .then((resp: GenericCosmeticResponse | undefined) => {
            if (!resp?.selectors?.length) return;
            const fresh = resp.selectors.filter((s) => !appliedGenericSelectors.has(s));
            for (const s of fresh) appliedGenericSelectors.add(s);
            injectHidingCss("generic", fresh);
          })
          .catch(() => {});
      }

      if (proceduralRules.length > 0) {
        applyProceduralRules(proceduralRules);
      }
    }, 50);
  };

  const startObserver = () => {
    const target = document.documentElement;
    if (!target || paused) return;

    collectNewTokens(target, seenClasses, seenIds, pendingClasses, pendingIds);
    scheduleFlush();

    const observer = new MutationObserver((mutations) => {
      if (paused) return;
      let sawElements = false;
      for (const m of mutations) {
        for (let i = 0; i < m.addedNodes.length; i++) {
          const node = m.addedNodes[i];
          if (node instanceof Element) {
            sawElements = true;
            collectNewTokens(node, seenClasses, seenIds, pendingClasses, pendingIds);
          }
        }
      }
      if (sawElements) {
        scheduleFlush();
      }
    });

    observer.observe(target, { childList: true, subtree: true });
  };

  // Request domain-specific + unindexed cosmetic rules immediately at document_start.
  chrome.runtime
    .sendMessage({
      type: "GET_COSMETIC_INIT",
      hostname,
      url: pageUrl,
    } satisfies ContentScriptRequest)
    .then((resp: CosmeticInitResponse | undefined) => {
      if (!resp || resp.paused) {
        paused = true;
        return;
      }
      if (resp.cssSelectors.length > 0) {
        for (const s of resp.cssSelectors) appliedEarlySelectors.add(s);
        injectHidingCss("early", resp.cssSelectors);
      }
      proceduralRules = resp.procedural;
      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", startObserver, { once: true });
      } else {
        startObserver();
      }
    })
    .catch(() => {});
}
