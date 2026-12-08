import { useMemo } from "react";
import type { NetworkDecisionEvent } from "@sieve/shared-protocol";

interface OriginGraphProps {
  events: readonly NetworkDecisionEvent[];
}

interface OriginSummary {
  domain: string;
  total: number;
  blocked: number;
  isFirstParty: boolean;
}

function getEtldPlusOne(rawUrl: string): string {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    return parts.slice(-2).join(".");
  } catch {
    return "unknown";
  }
}

export function OriginGraph({ events }: OriginGraphProps) {
  const { primaryDomain, origins } = useMemo(() => {
    const first = events.find((e) => e.resourceType === "main_frame") ?? events[0];
    const primary = first ? getEtldPlusOne(first.sourceUrl || first.url) : "";
    const map = new Map<string, OriginSummary>();

    for (const ev of events) {
      const domain = getEtldPlusOne(ev.url);
      let entry = map.get(domain);
      if (!entry) {
        entry = {
          domain,
          total: 0,
          blocked: 0,
          isFirstParty: domain === primary,
        };
        map.set(domain, entry);
      }
      entry.total += 1;
      if (ev.verdict === "BLOCKED" || ev.verdict === "REDIRECTED") {
        entry.blocked += 1;
      }
    }

    const sorted = Array.from(map.values()).sort(
      (a, b) => b.blocked - a.blocked || b.total - a.total,
    );
    return { primaryDomain: primary, origins: sorted };
  }, [events]);

  if (origins.length === 0) {
    return (
      <div className="sieve-empty">
        No origins captured yet. Reload the page to map third-party request origins.
      </div>
    );
  }

  const thirdParties = origins.filter((o) => !o.isFirstParty).slice(0, 18);
  const svgHeight = Math.max(180, thirdParties.length * 32 + 40);
  const leftY = svgHeight / 2;

  return (
    <div style={{ flex: 1, overflow: "auto", padding: "12px 14px" }}>
      <div className="sieve-meta" style={{ marginBottom: 10 }}>
        Origin map · {primaryDomain || "page"} → {thirdParties.length} third-party domain
        {thirdParties.length === 1 ? "" : "s"}
      </div>

      <svg
        width="100%"
        height={svgHeight}
        viewBox={`0 0 640 ${svgHeight}`}
        style={{ display: "block", maxWidth: 760 }}
        aria-label="Third-party origin graph"
      >
        {/* Primary page node */}
        <rect
          x={12}
          y={leftY - 16}
          width={170}
          height={32}
          rx={6}
          fill="var(--surface)"
          stroke="var(--border-strong)"
        />
        <text
          x={24}
          y={leftY + 4}
          fill="var(--ink)"
          fontSize="11.5"
          fontFamily="var(--font-mono)"
        >
          {truncate(primaryDomain || "document", 21)}
        </text>

        {thirdParties.map((node, i) => {
          const y = 24 + i * 32;
          const hasBlocks = node.blocked > 0;
          const strokeColor = hasBlocks ? "var(--negative)" : "var(--border-strong)";
          return (
            <g key={node.domain}>
              <path
                d={`M 182 ${leftY} C 260 ${leftY}, 280 ${y}, 340 ${y}`}
                fill="none"
                stroke={strokeColor}
                strokeWidth={hasBlocks ? 1.5 : 1}
                strokeOpacity={hasBlocks ? 0.75 : 0.45}
              />
              <rect
                x={340}
                y={y - 12}
                width={284}
                height={24}
                rx={5}
                fill="var(--surface)"
                stroke={strokeColor}
                strokeOpacity={0.6}
              />
              <text
                x={350}
                y={y + 4}
                fill="var(--ink)"
                fontSize="11.5"
                fontFamily="var(--font-mono)"
              >
                {truncate(node.domain, 24)}
              </text>
              <text
                x={614}
                y={y + 4}
                textAnchor="end"
                fill={hasBlocks ? "var(--negative)" : "var(--ink-muted)"}
                fontSize="11"
                fontFamily="var(--font-mono)"
              >
                {node.blocked > 0 ? `${node.blocked}/${node.total} blk` : `${node.total} ok`}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}
