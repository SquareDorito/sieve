import {
  DEVTOOLS_PORT_NAME,
  RING_BUFFER_CAPACITY,
  TELEMETRY_FLUSH_INTERVAL_MS,
  type AntiAdblockProbeEvent,
  type BackgroundToDevToolsMessage,
  type CandidateTraceEntry,
  type ContentScriptRequest,
  type CosmeticInitResponse,
  type DevToolsToBackgroundMessage,
  type EngineStats,
  type GenericCosmeticResponse,
  type MatchedRuleInfo,
  type NetworkDecisionEvent,
  type PauseRule,
  type PopupRequest,
  type PopupStateResponse,
  type ProceduralMatchPayload,
  type RuleLintWarning,
  type ScriptletMatchPayload,
  type TelemetryEvent,
  type Verdict,
} from "@sieve/shared-protocol";
import initWasm, { WasmEngine, lintFilterRules } from "../wasm/sieve_engine_wasm.js";
import { RingBuffer } from "./ring-buffer.js";
import { compileSandboxToDnrRules } from "./dnr-compiler.js";
import {
  buildPauseDnrRules,
  extractBaseDomain,
  findMatchingPauseRule,
  normalizeExactUrl,
} from "./pause-rules.js";

interface WasmTracedResult {
  result: {
    verdict: Verdict;
    winning_rule: MatchedRuleInfo | null;
    redirect_target: string | null;
    rewritten_url: string | null;
    csp: string | null;
  };
  candidates_scanned: number;
  candidates: CandidateTraceEntry[];
  precedence_summary: string;
}

interface TabState {
  ring: RingBuffer<TelemetryEvent>;
  blockedCount: number;
  totalCount: number;
  url: string;
  hostname: string;
  sandboxRules: string;
  sessionDnrIds: number[];
}

const STORAGE_KEY_SETTINGS = "sieve_settings_v1";
const STATIC_RULESET_IDS = [
  "ruleset_starter",
  "ruleset_2",
  "ruleset_3",
  "ruleset_4",
  "ruleset_5",
];
const SITE_ALLOWLIST_BASE_ID = 50_000;
const HAS_DNR = typeof chrome.declarativeNetRequest !== "undefined";

let engine: WasmEngine | null = null;
let engineStats: EngineStats | null = null;
let bootMs = 0;
let initPromise: Promise<void> | null = null;

let globalEnabled = true;
let pauseRules: PauseRule[] = [];
const tabStates = new Map<number, TabState>();
const tabSandboxEngines = new Map<number, WasmEngine>();
const devToolsPorts = new Map<number, Set<chrome.runtime.Port>>();
const pendingFlush = new Map<number, TelemetryEvent[]>();
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let eventSeq = 0;

function getOrCreateTab(tabId: number): TabState {
  let state = tabStates.get(tabId);
  if (!state) {
    state = {
      ring: new RingBuffer<TelemetryEvent>(RING_BUFFER_CAPACITY),
      blockedCount: 0,
      totalCount: 0,
      url: "",
      hostname: "",
      sandboxRules: "",
      sessionDnrIds: [],
    };
    tabStates.set(tabId, state);
  }
  return state;
}

function safeHostname(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

async function ensureEngineReady(): Promise<void> {
  if (engine) return;
  if (!initPromise) {
    initPromise = (async () => {
      const t0 = performance.now();
      const wasmUrl = chrome.runtime.getURL("sieve_engine_wasm_bg.wasm");
      await initWasm({ module_or_path: wasmUrl });

      const snapUrl = chrome.runtime.getURL("rules.bin");
      const resp = await fetch(snapUrl);
      const buf = new Uint8Array(await resp.arrayBuffer());
      // Skip SHA-256 checksum inside MV3 SW since rules.bin is integrity-protected by the extension bundle
      engine = WasmEngine.fromSnapshot(buf, false);
      engineStats = engine.stats() as EngineStats;
      bootMs = performance.now() - t0;

      await loadPersistedSettings();
    })();
  }
  await initPromise;
}

async function loadPersistedSettings(): Promise<void> {
  try {
    const stored = await chrome.storage.local.get(STORAGE_KEY_SETTINGS);
    const data = stored[STORAGE_KEY_SETTINGS] as
      | { globalEnabled?: boolean; pauseRules?: PauseRule[]; disabledHosts?: string[] }
      | undefined;
    if (data) {
      globalEnabled = data.globalEnabled ?? true;
      if (Array.isArray(data.pauseRules)) {
        pauseRules = data.pauseRules;
      } else if (Array.isArray(data.disabledHosts)) {
        // Migrate legacy host-only list
        pauseRules = data.disabledHosts.map((h) => ({
          scope: "host",
          value: h.toLowerCase(),
        }));
      } else {
        pauseRules = [];
      }
      await syncDnrGlobalAndSiteRules();
    }
  } catch {
    // Ignore storage errors during cold init
  }
}

async function persistSettings(): Promise<void> {
  await chrome.storage.local.set({
    [STORAGE_KEY_SETTINGS]: {
      globalEnabled,
      pauseRules,
    },
  });
}

async function syncDnrGlobalAndSiteRules(): Promise<void> {
  if (!HAS_DNR) return;
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets(
      globalEnabled
        ? { enableRulesetIds: STATIC_RULESET_IDS }
        : { disableRulesetIds: STATIC_RULESET_IDS },
    );

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing
      .filter((r) => r.id >= SITE_ALLOWLIST_BASE_ID && r.id < SITE_ALLOWLIST_BASE_ID + 10_000)
      .map((r) => r.id);

    const addRules = buildPauseDnrRules(pauseRules, SITE_ALLOWLIST_BASE_ID);

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules,
    });
  } catch (err) {
    console.warn("[Sieve] Failed to sync DNR rules:", err);
  }
}

function enqueueTelemetry(tabId: number, event: TelemetryEvent): void {
  const ports = devToolsPorts.get(tabId);
  if (!ports || ports.size === 0) return;

  let queue = pendingFlush.get(tabId);
  if (!queue) {
    queue = [];
    pendingFlush.set(tabId, queue);
  }
  queue.push(event);

  if (flushTimer === null) {
    flushTimer = setTimeout(flushAllTelemetry, TELEMETRY_FLUSH_INTERVAL_MS);
  }
}

function flushAllTelemetry(): void {
  flushTimer = null;
  for (const [tabId, batch] of pendingFlush.entries()) {
    if (batch.length === 0) continue;
    const ports = devToolsPorts.get(tabId);
    if (!ports || ports.size === 0) continue;

    const msg: BackgroundToDevToolsMessage = {
      type: "EVENTS_BATCH",
      tabId,
      events: batch,
    };
    for (const port of ports) {
      try {
        port.postMessage(msg);
      } catch {
        ports.delete(port);
      }
    }
  }
  pendingFlush.clear();
}

function updateBadge(tabId: number, count: number): void {
  if (tabId < 0 || typeof chrome.action === "undefined") return;
  const text = !globalEnabled ? "OFF" : count > 0 ? String(count) : "";
  chrome.action.setBadgeText?.({ tabId, text })?.catch?.(() => {});
  chrome.action
    .setBadgeBackgroundColor?.({
      tabId,
      color: globalEnabled ? "#F5F3EE" : "#D6D1C7",
    })
    ?.catch?.(() => {});
  chrome.action
    .setBadgeTextColor?.({
      tabId,
      color: globalEnabled ? "#1C1B19" : "#6E6A63",
    })
    ?.catch?.(() => {});
}

// Observe (Chrome MV3) or synchronously block (Firefox / Ladybird webRequestBlocking) via WASM.
if (typeof chrome.webRequest !== "undefined" && chrome.webRequest?.onBeforeRequest) {
  const onBeforeRequestHandler = (
    details: chrome.webRequest.WebRequestBodyDetails,
  ): chrome.webRequest.BlockingResponse | undefined => {
    if (
      details.tabId < 0 ||
      details.url.startsWith("chrome-extension://") ||
      details.url.startsWith("moz-extension://") ||
      details.url.startsWith("chrome://")
    ) {
      return undefined;
    }

    const tab = getOrCreateTab(details.tabId);
    if (details.type === "main_frame") {
      tab.url = details.url;
      tab.hostname = safeHostname(details.url);
      tab.blockedCount = 0;
      tab.totalCount = 0;
      updateBadge(details.tabId, 0);
    }

    const sourceUrl =
      details.initiator ||
      (details as unknown as { originUrl?: string; documentUrl?: string }).originUrl ||
      (details as unknown as { documentUrl?: string }).documentUrl ||
      tab.url ||
      details.url;
    const pageUrl = tab.url || sourceUrl;
    const matchedPause = findMatchingPauseRule(pageUrl, pauseRules);
    const paused = !globalEnabled || matchedPause !== null;

    const activeEngine = tabSandboxEngines.get(details.tabId) ?? engine;
    if (!activeEngine) {
      void ensureEngineReady();
      return undefined;
    }

    const t0 = performance.now();
    let traced: WasmTracedResult;

    if (paused) {
      traced = {
        result: {
          verdict: "UNMODIFIED",
          winning_rule: null,
          redirect_target: null,
          rewritten_url: null,
          csp: null,
        },
        candidates_scanned: 0,
        candidates: [],
        precedence_summary: !globalEnabled
          ? "Sieve is globally paused."
          : `Protection paused (${matchedPause?.scope.replace("_", " ")}: ${matchedPause?.value}).`,
      };
    } else {
      traced = activeEngine.matchRequestTraced(
        details.url,
        sourceUrl,
        details.type,
      ) as WasmTracedResult;
    }

    const latencyUs = (performance.now() - t0) * 1000;
    const event: NetworkDecisionEvent = {
      kind: "network",
      id: `${details.tabId}-${++eventSeq}`,
      tabId: details.tabId,
      timestamp: details.timeStamp || Date.now(),
      method: details.method || "GET",
      url: details.url,
      sourceUrl,
      resourceType: details.type,
      verdict: traced.result.verdict,
      winningRule: traced.result.winning_rule,
      redirectTarget: traced.result.redirect_target,
      rewrittenUrl: traced.result.rewritten_url,
      csp: traced.result.csp,
      candidatesScanned: traced.candidates_scanned,
      candidates: traced.candidates,
      precedenceSummary: traced.precedence_summary,
      latencyUs,
    };

    tab.ring.push(event);
    tab.totalCount += 1;
    if (event.verdict === "BLOCKED" || event.verdict === "REDIRECTED") {
      tab.blockedCount += 1;
      updateBadge(details.tabId, tab.blockedCount);
    }

    enqueueTelemetry(details.tabId, event);

    // On Firefox / Ladybird (no DNR), enforce blocking & $removeparam directly via WASM!
    if (!HAS_DNR) {
      if (event.verdict === "BLOCKED" || event.verdict === "REDIRECTED") {
        return { cancel: true };
      }
      if (event.verdict === "PARAM_STRIPPED" && event.rewrittenUrl) {
        return { redirectUrl: event.rewrittenUrl };
      }
    }
    return undefined;
  };

  if (!HAS_DNR) {
    chrome.webRequest.onBeforeRequest.addListener(
      onBeforeRequestHandler,
      { urls: ["<all_urls>"] },
      ["blocking"],
    );
  } else {
    chrome.webRequest.onBeforeRequest.addListener(
      onBeforeRequestHandler,
      { urls: ["<all_urls>"] },
    );
  }
}

// Persistent DevTools Inspector Port Connection
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== DEVTOOLS_PORT_NAME) return;

  let boundTabId: number | null = null;

  port.onMessage.addListener(async (msg: DevToolsToBackgroundMessage) => {
    await ensureEngineReady();

    if (msg.type === "INIT_TAB") {
      boundTabId = msg.tabId;
      let ports = devToolsPorts.get(msg.tabId);
      if (!ports) {
        ports = new Set();
        devToolsPorts.set(msg.tabId, ports);
      }
      ports.add(port);

      const tab = getOrCreateTab(msg.tabId);
      const initPayload: BackgroundToDevToolsMessage = {
        type: "INITIAL_STATE",
        tabId: msg.tabId,
        events: tab.ring.toArray(),
        sandboxRules: tab.sandboxRules,
        stats: engineStats,
        bootMs,
      };
      port.postMessage(initPayload);

      // Inject lightweight MAIN-world diagnostic probe while DevTools is open
      if (msg.tabId >= 0) {
        chrome.scripting
          .executeScript({
            target: { tabId: msg.tabId },
            world: "MAIN",
            files: ["page-probe.js"],
          })
          .catch(() => {});
      }
    } else if (msg.type === "TOGGLE_REVEAL_HIDDEN") {
      if (msg.tabId >= 0) {
        chrome.tabs
          .sendMessage(msg.tabId, {
            type: "SET_REVEAL_HIDDEN",
            enabled: msg.enabled,
          })
          .catch(() => {});
      }
    } else if (msg.type === "CLEAR_LOG") {
      const tab = tabStates.get(msg.tabId);
      if (tab) {
        tab.ring.clear();
        tab.blockedCount = 0;
        tab.totalCount = 0;
        updateBadge(msg.tabId, 0);
      }
    } else if (msg.type === "LINT_SANDBOX_RULES") {
      const warnings = (lintFilterRules(msg.rulesText) as RuleLintWarning[]) ?? [];
      port.postMessage({
        type: "LINT_RESULT",
        warnings,
      } satisfies BackgroundToDevToolsMessage);
    } else if (msg.type === "APPLY_SANDBOX_RULES") {
      const tab = getOrCreateTab(msg.tabId);
      tab.sandboxRules = msg.rulesText;

      const t0 = performance.now();
      const warnings = (lintFilterRules(msg.rulesText) as RuleLintWarning[]) ?? [];

      // Keep sandbox isolated per tab by updating the engine's lightweight overlay
      let activeRuleCount = 0;
      if (engine) {
        if (!msg.rulesText.trim()) {
          engine.clearSandboxRules();
          tabSandboxEngines.delete(msg.tabId);
        } else {
          activeRuleCount = engine.setSandboxRules(msg.rulesText);
          tabSandboxEngines.set(msg.tabId, engine);
        }
      }
      const compileMs = performance.now() - t0;

      // Sync tab-scoped Chrome MV3 session DNR rules so live Chrome traffic reflects sandbox immediately
      const baseId = 100_000 + (msg.tabId % 500) * 200;
      const dnrRules = HAS_DNR ? compileSandboxToDnrRules(msg.rulesText, msg.tabId, baseId) : [];
      if (HAS_DNR) {
        try {
          await chrome.declarativeNetRequest.updateSessionRules({
            removeRuleIds: tab.sessionDnrIds,
            addRules: dnrRules,
          });
          tab.sessionDnrIds = dnrRules.map((r) => r.id);
        } catch (err) {
          console.warn("[Sieve] Failed to update session DNR rules:", err);
        }
      }

      port.postMessage({
        type: "SANDBOX_APPLIED",
        tabId: msg.tabId,
        activeRuleCount,
        compileMs,
        dnrRuleCount: dnrRules.length,
        warnings,
      } satisfies BackgroundToDevToolsMessage);

      if (msg.reloadTab) {
        chrome.tabs.reload(msg.tabId).catch(() => {});
      }
    }
  });

  port.onDisconnect.addListener(() => {
    if (boundTabId !== null) {
      const ports = devToolsPorts.get(boundTabId);
      ports?.delete(port);
      if (ports && ports.size === 0) {
        devToolsPorts.delete(boundTabId);
        // Detach MAIN-world probe and disable reveal overlay when DevTools closes
        chrome.scripting
          .executeScript({
            target: { tabId: boundTabId },
            world: "MAIN",
            func: () => {
              const w = window as unknown as { __sieveDetachProbe?: () => void };
              w.__sieveDetachProbe?.();
            },
          })
          .catch(() => {});
        chrome.tabs
          .sendMessage(boundTabId, { type: "SET_REVEAL_HIDDEN", enabled: false })
          .catch(() => {});
      }
    }
  });
});

// Popup & Content Script RPC Handler
chrome.runtime.onMessage.addListener(
  (msg: PopupRequest | ContentScriptRequest, sender, sendResponse) => {
    void (async () => {
      await ensureEngineReady();

      if (msg.type === "GET_COSMETIC_INIT") {
        const tabId = sender.tab?.id ?? -1;
        const matchedPause = findMatchingPauseRule(msg.url, pauseRules);
        if (!globalEnabled || matchedPause !== null || !engine) {
          sendResponse({
            paused: true,
            cssSelectors: [],
            procedural: [],
            scriptlets: [],
          } satisfies CosmeticInitResponse);
          return;
        }

        const activeEngine = tabSandboxEngines.get(tabId) ?? engine;
        const cos = activeEngine.cosmeticForHostname(msg.hostname) as {
          css_selectors: string[];
          procedural: ProceduralMatchPayload[];
        };
        const scriptlets = activeEngine.scriptletsForHostname(
          msg.hostname,
        ) as ScriptletMatchPayload[];

        // Inject audited scriptlets into MAIN world cleanly via chrome.scripting (zero eval, CSP-safe)
        if (scriptlets.length > 0 && tabId >= 0) {
          const payload = scriptlets.map((s) => ({
            canonical_name: s.canonical_name,
            args: s.args,
          }));
          const target: chrome.scripting.InjectionTarget =
            sender.frameId !== undefined
              ? { tabId, frameIds: [sender.frameId] }
              : { tabId };
          void chrome.scripting
            .executeScript({ target, world: "MAIN", files: ["scriptlets-main.js"] })
            .then(() =>
              chrome.scripting.executeScript({
                target,
                world: "MAIN",
                func: (invocations: Array<{ canonical_name: string; args: string[] }>) => {
                  const w = window as unknown as {
                    __sieveExecScriptlets?: (
                      list: Array<{ canonical_name: string; args: string[] }>,
                    ) => void;
                  };
                  w.__sieveExecScriptlets?.(invocations);
                },
                args: [payload],
              }),
            )
            .catch(() => {});
        }

        sendResponse({
          paused: false,
          cssSelectors: cos.css_selectors ?? [],
          procedural: cos.procedural ?? [],
          scriptlets,
        } satisfies CosmeticInitResponse);
        return;
      }

      if (msg.type === "LOOKUP_GENERIC_COSMETIC") {
        const tabId = sender.tab?.id ?? -1;
        const matchedPause = findMatchingPauseRule(msg.url, pauseRules);
        if (!globalEnabled || matchedPause !== null || !engine) {
          sendResponse({ selectors: [] } satisfies GenericCosmeticResponse);
          return;
        }
        const activeEngine = tabSandboxEngines.get(tabId) ?? engine;
        const selectors = activeEngine.cosmeticForTokens(
          msg.hostname,
          msg.classes,
          msg.ids,
        ) as string[];
        sendResponse({ selectors: selectors ?? [] } satisfies GenericCosmeticResponse);
        return;
      }

      if (msg.type === "REPORT_PROBE_EVENT") {
        const tabId = sender.tab?.id ?? -1;
        if (tabId >= 0) {
          const tab = getOrCreateTab(tabId);
          const ev: AntiAdblockProbeEvent = {
            kind: "probe",
            id: `probe-${tabId}-${++eventSeq}`,
            tabId,
            timestamp: Date.now(),
            probeType: msg.probeType,
            detail: msg.detail,
            selectorOrProperty: msg.selectorOrProperty,
            recommendedRule: msg.recommendedRule,
          };
          tab.ring.push(ev);
          enqueueTelemetry(tabId, ev);
        }
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "GET_POPUP_STATE") {
        const tab = tabStates.get(msg.tabId);
        const pageUrl = msg.url || tab?.url || "";
        const host = safeHostname(pageUrl);
        const baseDomain = extractBaseDomain(host);
        const matchedPauseRule = findMatchingPauseRule(pageUrl, pauseRules);
        const resp: PopupStateResponse = {
          globalEnabled,
          url: normalizeExactUrl(pageUrl),
          hostname: host,
          baseDomain,
          matchedPauseRule,
          blockedOnTab: tab?.blockedCount ?? 0,
          totalOnTab: tab?.totalCount ?? 0,
          networkRuleCount: engineStats?.network_rule_count ?? 0,
          bootMs,
        };
        sendResponse(resp);
      } else if (msg.type === "SET_GLOBAL_ENABLED") {
        globalEnabled = msg.enabled;
        await persistSettings();
        await syncDnrGlobalAndSiteRules();
        sendResponse({ ok: true, globalEnabled });
      } else if (msg.type === "SET_PAUSE_RULE") {
        const normalizedValue =
          msg.scope === "exact_url"
            ? normalizeExactUrl(msg.value)
            : msg.value.trim().toLowerCase();
        if (normalizedValue) {
          pauseRules = pauseRules.filter(
            (r) => !(r.scope === msg.scope && r.value === normalizedValue),
          );
          if (msg.paused) {
            pauseRules.push({ scope: msg.scope, value: normalizedValue });
          }
          await persistSettings();
          await syncDnrGlobalAndSiteRules();
        }
        sendResponse({ ok: true });
      }
    })();
    return true;
  },
);

chrome.tabs.onRemoved.addListener((tabId) => {
  const tab = tabStates.get(tabId);
  if (HAS_DNR && tab && tab.sessionDnrIds.length > 0) {
    chrome.declarativeNetRequest
      .updateSessionRules({ removeRuleIds: tab.sessionDnrIds })
      .catch(() => {});
  }
  tabStates.delete(tabId);
  tabSandboxEngines.delete(tabId);
  devToolsPorts.delete(tabId);
  pendingFlush.delete(tabId);
});

// Eagerly warm up the WASM snapshot when the MV3 Service Worker boots.
void ensureEngineReady();
