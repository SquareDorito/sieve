import { useEffect, useState } from "react";
import type {
  PauseScope,
  PopupRequest,
  PopupStateResponse,
} from "@sieve/shared-protocol";
import "./popup.css";

export function Popup() {
  const [state, setState] = useState<PopupStateResponse | null>(null);
  const [tabId, setTabId] = useState<number>(-1);
  const [selectedScope, setSelectedScope] = useState<PauseScope>("host");

  const refresh = async (activeTabId: number, activeUrl: string) => {
    const resp = (await chrome.runtime.sendMessage({
      type: "GET_POPUP_STATE",
      tabId: activeTabId,
      url: activeUrl,
    } satisfies PopupRequest)) as PopupStateResponse;
    setState(resp);
    if (resp.matchedPauseRule) {
      setSelectedScope(resp.matchedPauseRule.scope);
    } else if (resp.baseDomain && resp.baseDomain === resp.hostname) {
      setSelectedScope("base_domain");
    } else {
      setSelectedScope("host");
    }
  };

  useEffect(() => {
    void (async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeTabId = tab?.id ?? -1;
      const activeUrl = tab?.url ?? "";
      setTabId(activeTabId);
      await refresh(activeTabId, activeUrl);
    })();
  }, []);

  const toggleGlobal = async () => {
    if (!state) return;
    const next = !state.globalEnabled;
    await chrome.runtime.sendMessage({
      type: "SET_GLOBAL_ENABLED",
      enabled: next,
    } satisfies PopupRequest);
    setState({ ...state, globalEnabled: next });
    if (tabId >= 0) chrome.tabs.reload(tabId).catch(() => {});
  };

  const valueForScope = (s: PopupStateResponse, scope: PauseScope): string => {
    if (scope === "base_domain") return s.baseDomain;
    if (scope === "host") return s.hostname;
    return s.url;
  };

  const toggleSite = async () => {
    if (!state || !state.hostname) return;
    const isPaused = state.matchedPauseRule !== null;

    if (isPaused && state.matchedPauseRule) {
      // Resume by removing the matching saved pause rule
      await chrome.runtime.sendMessage({
        type: "SET_PAUSE_RULE",
        scope: state.matchedPauseRule.scope,
        value: state.matchedPauseRule.value,
        paused: false,
      } satisfies PopupRequest);
    } else {
      // Pause at the selected scope
      const targetVal = valueForScope(state, selectedScope);
      await chrome.runtime.sendMessage({
        type: "SET_PAUSE_RULE",
        scope: selectedScope,
        value: targetVal,
        paused: true,
      } satisfies PopupRequest);
    }

    await refresh(tabId, state.url);
    if (tabId >= 0) chrome.tabs.reload(tabId).catch(() => {});
  };

  const handleScopeChange = async (nextScope: PauseScope) => {
    setSelectedScope(nextScope);
    if (!state || !state.matchedPauseRule || state.matchedPauseRule.scope === nextScope) {
      return;
    }
    // If already paused, seamlessly switch the persisted pause scope
    await chrome.runtime.sendMessage({
      type: "SET_PAUSE_RULE",
      scope: state.matchedPauseRule.scope,
      value: state.matchedPauseRule.value,
      paused: false,
    } satisfies PopupRequest);
    await chrome.runtime.sendMessage({
      type: "SET_PAUSE_RULE",
      scope: nextScope,
      value: valueForScope(state, nextScope),
      paused: true,
    } satisfies PopupRequest);
    await refresh(tabId, state.url);
    if (tabId >= 0) chrome.tabs.reload(tabId).catch(() => {});
  };

  if (!state) {
    return (
      <div className="popup">
        <div className="popup-header">
          <span className="popup-brand">Sieve</span>
        </div>
      </div>
    );
  }

  const isPaused = state.matchedPauseRule !== null;
  const siteActive = state.globalEnabled && !isPaused;
  const hasSubdomain = state.baseDomain !== "" && state.baseDomain !== state.hostname;

  const scopes: Array<{ id: PauseScope; label: string }> = hasSubdomain
    ? [
        { id: "base_domain", label: "Domain" },
        { id: "host", label: "Subdomain" },
        { id: "exact_url", label: "URL" },
      ]
    : [
        { id: "base_domain", label: "Domain" },
        { id: "exact_url", label: "URL" },
      ];

  const activeTarget = valueForScope(state, selectedScope);
  const displayTarget =
    selectedScope === "exact_url" ? compactUrl(activeTarget) : activeTarget;

  return (
    <div className="popup">
      <div className="popup-header">
        <span className="popup-brand">Sieve</span>
        <button
          type="button"
          role="switch"
          aria-label="Global filtering"
          aria-checked={state.globalEnabled}
          className="toggle"
          onClick={toggleGlobal}
        >
          <span className="toggle-thumb" />
        </button>
      </div>

      {state.hostname && (
        <div className="popup-card">
          <div className="popup-row">
            <span className="popup-host" title={activeTarget}>
              {displayTarget}
            </span>
            <button
              type="button"
              role="switch"
              aria-label={`Filter on ${displayTarget}`}
              aria-checked={siteActive}
              disabled={!state.globalEnabled}
              className="toggle"
              onClick={toggleSite}
            >
              <span className="toggle-thumb" />
            </button>
          </div>

          <div className="scope-pills" role="group" aria-label="Pause scope">
            {scopes.map((s) => (
              <button
                key={s.id}
                type="button"
                className="scope-pill"
                data-active={selectedScope === s.id}
                onClick={() => handleScopeChange(s.id)}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="popup-stats">
        <div className="popup-stat">
          <div className="popup-stat-value tabular">{state.blockedOnTab}</div>
          <div className="popup-stat-label">Blocked on tab</div>
        </div>
        <div className="popup-stat">
          <div className="popup-stat-value tabular">{state.networkRuleCount}</div>
          <div className="popup-stat-label">Active rules</div>
        </div>
      </div>

      <div className="popup-footer">
        <span className="tabular">WASM boot {state.bootMs.toFixed(1)} ms</span>
        <span>DevTools → Sieve</span>
      </div>
    </div>
  );
}

function compactUrl(raw: string): string {
  try {
    const u = new URL(raw);
    return `${u.host}${u.pathname}${u.search}`;
  } catch {
    return raw;
  }
}
