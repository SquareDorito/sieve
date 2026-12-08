import type { NetworkDecisionEvent } from "@sieve/shared-protocol";

interface CandidateFunnelProps {
  event: NetworkDecisionEvent;
  onClose: () => void;
}

export function CandidateFunnel({ event, onClose }: CandidateFunnelProps) {
  return (
    <section className="sieve-drawer" aria-label="Decision trace">
      <div className="sieve-drawer-header">
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
          <span className="sieve-badge" data-verdict={event.verdict}>
            {formatVerdict(event.verdict)}
          </span>
          <span
            className="sieve-mono"
            style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
            title={event.url}
          >
            {event.url}
          </span>
        </div>
        <button type="button" className="sieve-btn" onClick={onClose}>
          Close
        </button>
      </div>

      <div className="sieve-drawer-body">
        <div className="sieve-kv-grid">
          <span className="sieve-kv-label">Initiator</span>
          <span className="sieve-mono">{event.sourceUrl || "—"}</span>

          <span className="sieve-kv-label">Winning rule</span>
          <span className="sieve-mono">
            {event.winningRule ? (
              <>
                {event.winningRule.raw}{" "}
                <span className="sieve-meta">
                  (
                  {event.winningRule.is_sandbox
                    ? "Sandbox"
                    : `list #${event.winningRule.source_list}, line ${event.winningRule.source_line}`}
                  )
                </span>
              </>
            ) : (
              "—"
            )}
          </span>

          {event.redirectTarget && (
            <>
              <span className="sieve-kv-label">Redirect</span>
              <span className="sieve-mono">{event.redirectTarget}</span>
            </>
          )}

          {event.rewrittenUrl && (
            <>
              <span className="sieve-kv-label">Rewritten URL</span>
              <span className="sieve-mono">{event.rewrittenUrl}</span>
            </>
          )}

          <span className="sieve-kv-label">Precedence</span>
          <span>{event.precedenceSummary}</span>
        </div>

        <div>
          <div className="sieve-meta" style={{ marginBottom: 6 }}>
            Candidate funnel · {event.candidatesScanned} rule
            {event.candidatesScanned === 1 ? "" : "s"} scanned · {event.latencyUs.toFixed(1)} µs
          </div>

          {event.candidates.length === 0 ? (
            <div className="sieve-meta">No candidate rules matched the domain trie or token index.</div>
          ) : (
            <div className="sieve-funnel-list">
              {event.candidates.map((cand, idx) => (
                <div className="sieve-funnel-item" key={`${cand.rule_id}-${idx}`}>
                  <span className="sieve-funnel-status" data-outcome={cand.outcome}>
                    {cand.outcome}
                  </span>
                  <span className="sieve-mono">
                    {cand.raw}
                    {cand.is_sandbox && <span className="sieve-meta"> [sandbox]</span>}
                  </span>
                  <span className="sieve-funnel-reason">{cand.reason}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export function formatVerdict(v: NetworkDecisionEvent["verdict"]): string {
  switch (v) {
    case "BLOCKED":
      return "BLOCKED";
    case "ALLOWED_BY_EXCEPTION":
      return "ALLOWED";
    case "REDIRECTED":
      return "REDIRECT";
    case "PARAM_STRIPPED":
      return "STRIPPED";
    case "UNMODIFIED":
      return "PASS";
  }
}
