import type { AntiAdblockProbeEvent } from "@sieve/shared-protocol";

interface AntiAdblockPanelProps {
  probes: readonly AntiAdblockProbeEvent[];
  revealHidden: boolean;
  onToggleReveal: () => void;
  onApplyRecommendedRule: (rule: string) => void;
}

export function AntiAdblockPanel({
  probes,
  revealHidden,
  onToggleReveal,
  onApplyRecommendedRule,
}: AntiAdblockPanelProps) {
  return (
    <div className="sieve-sandbox">
      <div className="sieve-sandbox-bar">
        <div className="sieve-meta">
          DOM & anti-adblock X-Ray · {probes.length} probe{probes.length === 1 ? "" : "s"} detected
        </div>
        <button
          type="button"
          className="sieve-btn"
          data-active={revealHidden}
          onClick={onToggleReveal}
        >
          {revealHidden ? "Hide revealed elements" : "Reveal hidden elements"}
        </button>
      </div>

      {probes.length === 0 ? (
        <div className="sieve-empty">
          No anti-adblock bait probes, property traps, or closed Shadow DOM roots detected on this
          tab yet.
        </div>
      ) : (
        <div className="sieve-funnel-list">
          {probes.map((p) => (
            <div className="sieve-funnel-item" key={p.id}>
              <span className="sieve-badge" data-verdict="REDIRECTED">
                {p.probeType.replace("_", " ").toUpperCase()}
              </span>
              <span className="sieve-mono">{p.selectorOrProperty}</span>
              <span className="sieve-meta">{p.detail}</span>
              {p.recommendedRule && (
                <button
                  type="button"
                  className="sieve-btn"
                  style={{ marginLeft: "auto" }}
                  onClick={() => onApplyRecommendedRule(p.recommendedRule!)}
                  title={`Add ${p.recommendedRule} to Sandbox`}
                >
                  Apply fix
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
