import { useEffect, useMemo, useRef, useState } from "react";
import {
  DEVTOOLS_PORT_NAME,
  RING_BUFFER_CAPACITY,
  type BackgroundToDevToolsMessage,
  type DevToolsToBackgroundMessage,
  type EngineStats,
  type NetworkDecisionEvent,
  type RuleLintWarning,
} from "@sieve/shared-protocol";
import { TraceWaterfall } from "./panels/TraceWaterfall.js";
import { CandidateFunnel } from "./panels/CandidateFunnel.js";
import { RuleSandbox } from "./panels/RuleSandbox.js";
import "./styles.css";

type ActiveTab = "requests" | "sandbox";
type VerdictFilter = "ALL" | "BLOCKED" | "ALLOWED" | "MODIFIED";

export function InspectorApp() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("requests");
  const [events, setEvents] = useState<NetworkDecisionEvent[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("ALL");
  const [stats, setStats] = useState<EngineStats | null>(null);
  const [bootMs, setBootMs] = useState<number | null>(null);
  const [sandboxInitial, setSandboxInitial] = useState("");
  const [sandboxLoaded, setSandboxLoaded] = useState(false);
  const [lintWarnings, setLintWarnings] = useState<RuleLintWarning[]>([]);
  const [sandboxStatus, setSandboxStatus] = useState<string | null>(null);

  const portRef = useRef<chrome.runtime.Port | null>(null);
  const tabIdRef = useRef<number>(-1);

  useEffect(() => {
    const inspectedTabId =
      typeof chrome !== "undefined" && chrome.devtools?.inspectedWindow
        ? chrome.devtools.inspectedWindow.tabId
        : -1;
    tabIdRef.current = inspectedTabId;

    if (typeof chrome === "undefined" || !chrome.runtime?.connect || inspectedTabId < 0) {
      setSandboxLoaded(true);
      return;
    }

    const port = chrome.runtime.connect({ name: DEVTOOLS_PORT_NAME });
    portRef.current = port;

    port.onMessage.addListener((msg: BackgroundToDevToolsMessage) => {
      if (msg.type === "INITIAL_STATE") {
        const netEvents = msg.events.filter(
          (e): e is NetworkDecisionEvent => e.kind === "network",
        );
        setEvents(netEvents);
        setStats(msg.stats);
        setBootMs(msg.bootMs);
        setSandboxInitial(msg.sandboxRules);
        setSandboxLoaded(true);
      } else if (msg.type === "EVENTS_BATCH") {
        const incoming = msg.events.filter(
          (e): e is NetworkDecisionEvent => e.kind === "network",
        );
        if (incoming.length === 0) return;
        setEvents((prev) => {
          const merged = prev.concat(incoming);
          return merged.length > RING_BUFFER_CAPACITY
            ? merged.slice(merged.length - RING_BUFFER_CAPACITY)
            : merged;
        });
      } else if (msg.type === "SANDBOX_APPLIED") {
        setLintWarnings(msg.warnings);
        setSandboxStatus(
          `Applied ${msg.activeRuleCount} rule${msg.activeRuleCount === 1 ? "" : "s"} in ${msg.compileMs.toFixed(2)} ms (${msg.dnrRuleCount} DNR)`,
        );
      } else if (msg.type === "LINT_RESULT") {
        setLintWarnings(msg.warnings);
      }
    });

    const initMsg: DevToolsToBackgroundMessage = {
      type: "INIT_TAB",
      tabId: inspectedTabId,
    };
    port.postMessage(initMsg);

    return () => {
      port.disconnect();
      portRef.current = null;
    };
  }, []);

  const post = (msg: DevToolsToBackgroundMessage) => {
    portRef.current?.postMessage(msg);
  };

  const blockedCount = useMemo(
    () =>
      events.filter((e) => e.verdict === "BLOCKED" || e.verdict === "REDIRECTED")
        .length,
    [events],
  );

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (verdictFilter === "BLOCKED" && ev.verdict !== "BLOCKED") return false;
      if (verdictFilter === "ALLOWED" && ev.verdict !== "ALLOWED_BY_EXCEPTION")
        return false;
      if (
        verdictFilter === "MODIFIED" &&
        ev.verdict !== "REDIRECTED" &&
        ev.verdict !== "PARAM_STRIPPED"
      )
        return false;
      if (!q) return true;
      return (
        ev.url.toLowerCase().includes(q) ||
        ev.resourceType.toLowerCase().includes(q) ||
        (ev.winningRule?.raw.toLowerCase().includes(q) ?? false)
      );
    });
  }, [events, query, verdictFilter]);

  const selectedEvent = useMemo(
    () => events.find((e) => e.id === selectedId) ?? null,
    [events, selectedId],
  );

  const handleClear = () => {
    setEvents([]);
    setSelectedId(null);
    if (tabIdRef.current >= 0) {
      post({ type: "CLEAR_LOG", tabId: tabIdRef.current });
    }
  };

  const handleLint = (rulesText: string) => {
    post({ type: "LINT_SANDBOX_RULES", rulesText });
  };

  const handleApplySandbox = (rulesText: string, reloadTab: boolean) => {
    if (tabIdRef.current < 0) return;
    post({
      type: "APPLY_SANDBOX_RULES",
      tabId: tabIdRef.current,
      rulesText,
      reloadTab,
    });
  };

  return (
    <div className="sieve-shell">
      <header className="sieve-topbar">
        <div className="sieve-brand">
          <span className="sieve-title">Sieve</span>
          <span className="sieve-meta tabular">
            {blockedCount} blocked · {events.length} requests
            {stats ? ` · ${stats.network_rule_count} rules` : ""}
            {bootMs !== null ? ` · ${bootMs.toFixed(1)} ms boot` : ""}
          </span>
        </div>

        <nav className="sieve-tabs" aria-label="Inspector views">
          <button
            type="button"
            className="sieve-tab"
            data-active={activeTab === "requests"}
            onClick={() => setActiveTab("requests")}
          >
            Requests
          </button>
          <button
            type="button"
            className="sieve-tab"
            data-active={activeTab === "sandbox"}
            onClick={() => setActiveTab("sandbox")}
          >
            Sandbox
          </button>
        </nav>
      </header>

      {activeTab === "requests" ? (
        <>
          <div className="sieve-controls">
            <input
              type="search"
              className="sieve-input"
              placeholder="Filter URL, type, or rule…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <div className="sieve-filter-group">
              {(["ALL", "BLOCKED", "ALLOWED", "MODIFIED"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  className="sieve-btn"
                  data-active={verdictFilter === f}
                  onClick={() => setVerdictFilter(f)}
                >
                  {f === "ALL"
                    ? "All"
                    : f === "BLOCKED"
                      ? "Blocked"
                      : f === "ALLOWED"
                        ? "Allowed"
                        : "Modified"}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="sieve-btn"
              style={{ marginLeft: "auto" }}
              onClick={handleClear}
            >
              Clear
            </button>
          </div>

          <main className="sieve-main">
            <TraceWaterfall
              events={filteredEvents}
              selectedId={selectedId}
              onSelect={(id) => setSelectedId((cur) => (cur === id ? null : id))}
            />
            {selectedEvent && (
              <CandidateFunnel
                event={selectedEvent}
                onClose={() => setSelectedId(null)}
              />
            )}
          </main>
        </>
      ) : (
        <main className="sieve-main">
          {sandboxLoaded && (
            <RuleSandbox
              initialValue={sandboxInitial}
              warnings={lintWarnings}
              statusText={sandboxStatus}
              onLint={handleLint}
              onApply={handleApplySandbox}
            />
          )}
        </main>
      )}
    </div>
  );
}
