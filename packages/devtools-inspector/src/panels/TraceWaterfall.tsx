import type { NetworkDecisionEvent } from "@sieve/shared-protocol";
import { formatVerdict } from "./CandidateFunnel.js";

interface TraceWaterfallProps {
  events: NetworkDecisionEvent[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}

export function TraceWaterfall({ events, selectedId, onSelect }: TraceWaterfallProps) {
  if (events.length === 0) {
    return (
      <div className="sieve-empty">
        No requests captured yet. Reload the page to inspect live filtering traces.
      </div>
    );
  }

  return (
    <div className="sieve-table-wrap">
      <table className="sieve-table">
        <thead>
          <tr>
            <th style={{ width: 88 }}>Verdict</th>
            <th style={{ width: 92 }}>Type</th>
            <th>URL</th>
            <th style={{ width: "28%" }}>Matched Rule</th>
            <th style={{ width: 78, textAlign: "right" }}>Latency</th>
          </tr>
        </thead>
        <tbody>
          {events.map((ev) => (
            <tr
              key={ev.id}
              data-selected={ev.id === selectedId}
              onClick={() => onSelect(ev.id)}
            >
              <td>
                <span className="sieve-badge" data-verdict={ev.verdict}>
                  {formatVerdict(ev.verdict)}
                </span>
              </td>
              <td className="sieve-meta">{ev.resourceType.toLowerCase()}</td>
              <td className="sieve-mono" title={ev.url}>
                {compactUrl(ev.url)}
              </td>
              <td className="sieve-mono" title={ev.winningRule?.raw ?? ""}>
                {ev.winningRule ? ev.winningRule.raw : "—"}
              </td>
              <td className="sieve-mono tabular" style={{ textAlign: "right" }}>
                {ev.latencyUs.toFixed(0)} µs
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function compactUrl(raw: string): string {
  try {
    const parsed = new URL(raw);
    return `${parsed.host}${parsed.pathname}${parsed.search}`;
  } catch {
    return raw;
  }
}
