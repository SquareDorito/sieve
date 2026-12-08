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
} from "./cosmetic-dom.js";

const hostname = location.hostname.toLowerCase();
const pageUrl = location.href;

if (hostname) {
  const seenClasses = new Set<string>();
  const seenIds = new Set<string>();
  const appliedGenericSelectors = new Set<string>();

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
