import { useEffect, useState } from "react";
import type { PopupRequest, PopupStateResponse } from "@sieve/shared-protocol";
import "./popup.css";

export function Popup() {
  const [state, setState] = useState<PopupStateResponse | null>(null);
  const [tabId, setTabId] = useState<number>(-1);

  useEffect(() => {
    void (async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeTabId = tab?.id ?? -1;
      let hostname = "";
      try {
        if (tab?.url) hostname = new URL(tab.url).hostname;
      } catch {
        hostname = "";
      }
      setTabId(activeTabId);

      const resp = (await chrome.runtime.sendMessage({
        type: "GET_POPUP_STATE",
        tabId: activeTabId,
        hostname,
      } satisfies PopupRequest)) as PopupStateResponse;
      setState(resp);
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

  const toggleSite = async () => {
    if (!state || !state.hostname) return;
    const nextDisabled = !state.siteDisabled;
    await chrome.runtime.sendMessage({
      type: "SET_SITE_DISABLED",
      hostname: state.hostname,
      disabled: nextDisabled,
    } satisfies PopupRequest);
    setState({ ...state, siteDisabled: nextDisabled });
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

  const siteActive = state.globalEnabled && !state.siteDisabled;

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
            <span className="popup-host" title={state.hostname}>
              {state.hostname}
            </span>
            <button
              type="button"
              role="switch"
              aria-label={`Filter on ${state.hostname}`}
              aria-checked={siteActive}
              disabled={!state.globalEnabled}
              className="toggle"
              onClick={toggleSite}
            >
              <span className="toggle-thumb" />
            </button>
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
