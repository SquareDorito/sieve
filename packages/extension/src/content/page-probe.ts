/**
 * Lightweight MAIN-world diagnostic probe injected ONLY while the Sieve DevTools panel
 * is open, and cleanly detached when DevTools closes.
 */

export {};

declare global {
  interface Window {
    __sieveDetachProbe?: () => void;
  }
}

(() => {
  if (window.__sieveDetachProbe) return;

  const host = location.hostname.toLowerCase();
  const seenEvents = new Set<string>();

  const emit = (
    probeType: "bait_element" | "property_trap" | "shadow_dom",
    selectorOrProperty: string,
    detail: string,
    recommendedRule: string | null,
  ) => {
    const key = `${probeType}:${selectorOrProperty}`;
    if (seenEvents.has(key)) return;
    seenEvents.add(key);
    window.postMessage(
      {
        __sieveProbe: true,
        probeType,
        selectorOrProperty,
        detail,
        recommendedRule,
      },
      "*",
    );
  };

  const cleanups: Array<() => void> = [];

  // 1. Intercept Element.prototype.attachShadow to flag closed Shadow DOM roots
  const origAttachShadow = Element.prototype.attachShadow;
  if (typeof origAttachShadow === "function") {
    Element.prototype.attachShadow = function patchedAttachShadow(init: ShadowRootInit) {
      if (init?.mode === "closed") {
        const tag = this.tagName.toLowerCase();
        const idPart = this.id ? `#${this.id}` : "";
        emit(
          "shadow_dom",
          `${tag}${idPart}`,
          "Closed Shadow DOM root created on page",
          null,
        );
      }
      return origAttachShadow.call(this, init);
    };
    cleanups.push(() => {
      Element.prototype.attachShadow = origAttachShadow;
    });
  }

  // 2. Scan for anti-adblock bait elements (zero-height or hidden bait traps)
  const BAIT_SELECTORS = [
    "ins.adsbygoogle",
    ".adsbox",
    ".ad-banner",
    ".ad-unit",
    ".sponsor-banner",
    "#ad-bait",
  ];
  const scanBaits = () => {
    for (const sel of BAIT_SELECTORS) {
      const el = document.querySelector(sel);
      if (!el) continue;
      const rect = el.getBoundingClientRect();
      if (rect.height === 0 || rect.width === 0) {
        emit(
          "bait_element",
          sel,
          `Zero-size bait element detected (${Math.round(rect.width)}×${Math.round(rect.height)})`,
          host ? `${host}#@#${sel}` : null,
        );
      }
    }
  };
  scanBaits();
  const baitTimer = window.setInterval(scanBaits, 1500);
  cleanups.push(() => window.clearInterval(baitTimer));

  // 3. Observe reads on common anti-adblock global flags without altering page behavior
  const WATCHED_GLOBALS: Array<{ name: string; suggestedVal: string }> = [
    { name: "canRunAds", suggestedVal: "true" },
    { name: "google_ad_status", suggestedVal: "1" },
    { name: "adsBlocked", suggestedVal: "false" },
    { name: "adblockDetected", suggestedVal: "false" },
  ];

  for (const g of WATCHED_GLOBALS) {
    const desc = Object.getOwnPropertyDescriptor(window, g.name);
    if (desc && !desc.configurable) continue;
    let backing = (window as unknown as Record<string, unknown>)[g.name];
    try {
      Object.defineProperty(window, g.name, {
        configurable: true,
        enumerable: desc?.enumerable ?? false,
        get() {
          emit(
            "property_trap",
            `window.${g.name}`,
            `Page read anti-adblock global window.${g.name} (current: ${String(backing)})`,
            host ? `${host}##+js(set, ${g.name}, ${g.suggestedVal})` : null,
          );
          return backing;
        },
        set(v: unknown) {
          backing = v;
        },
      });
      cleanups.push(() => {
        try {
          if (desc) {
            Object.defineProperty(window, g.name, desc);
          } else {
            delete (window as unknown as Record<string, unknown>)[g.name];
            if (backing !== undefined) {
              (window as unknown as Record<string, unknown>)[g.name] = backing;
            }
          }
        } catch {
          // Ignore restore errors
        }
      });
    } catch {
      // Ignore non-configurable properties
    }
  }

  window.__sieveDetachProbe = () => {
    for (const fn of cleanups) {
      try {
        fn();
      } catch {
        // Ignore cleanup errors
      }
    }
    delete window.__sieveDetachProbe;
  };
})();
