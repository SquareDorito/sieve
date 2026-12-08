import type {
  ProceduralMatchPayload,
  ProceduralOpPayload,
} from "@sieve/shared-protocol";

const STYLE_ATTR = "data-sieve-cosmetic";

/**
 * Injects or appends CSS hiding rules into a dedicated `<style>` node so hidden ad slots
 * take up zero layout space (`display: none !important`).
 */
export function injectHidingCss(channel: "early" | "generic", selectors: string[]): void {
  if (selectors.length === 0) return;
  const unique = Array.from(new Set(selectors.filter((s) => s.trim().length > 0)));
  if (unique.length === 0) return;

  const cssText = `${unique.join(",\n")} {\n  display: none !important;\n}\n`;

  let styleEl = document.querySelector<HTMLStyleElement>(
    `style[${STYLE_ATTR}="${channel}"]`,
  );
  if (!styleEl) {
    styleEl = document.createElement("style");
    styleEl.setAttribute(STYLE_ATTR, channel);
    styleEl.textContent = cssText;
    (document.head ?? document.documentElement)?.appendChild(styleEl);
  } else {
    styleEl.appendChild(document.createTextNode(cssText));
  }
}

/**
 * Evaluates procedural cosmetic rules (`:has`, `:has-text`, `:xpath`, `:upward`, `:remove`, `:style`).
 */
export function applyProceduralRules(rules: readonly ProceduralMatchPayload[]): number {
  if (rules.length === 0) return 0;
  let affected = 0;

  for (const rule of rules) {
    let nodes: Element[] = [];
    if (rule.base_selector) {
      try {
        nodes = Array.from(document.querySelectorAll(rule.base_selector));
      } catch {
        continue;
      }
    } else if (rule.ops[0]?.op === "xpath" && rule.ops[0].query) {
      nodes = evaluateXPath(document, rule.ops[0].query);
    }

    if (nodes.length === 0) continue;

    let actionRemove = false;
    let actionStyle: string | null = null;

    for (const op of rule.ops) {
      if (op.op === "remove") {
        actionRemove = true;
      } else if (op.op === "style" && op.declaration) {
        actionStyle = op.declaration;
      } else {
        nodes = applyFilterOp(nodes, op);
        if (nodes.length === 0) break;
      }
    }

    for (const el of nodes) {
      if (actionRemove) {
        el.remove();
        affected += 1;
      } else if (actionStyle) {
        el.setAttribute("style", `${el.getAttribute("style") ?? ""};${actionStyle}`);
        el.setAttribute("data-sieve-hidden", "style");
        affected += 1;
      } else if (el.getAttribute("data-sieve-hidden") !== "1") {
        (el as HTMLElement).style.setProperty("display", "none", "important");
        el.setAttribute("data-sieve-hidden", "1");
        affected += 1;
      }
    }
  }

  return affected;
}

function applyFilterOp(nodes: Element[], op: ProceduralOpPayload): Element[] {
  switch (op.op) {
    case "has": {
      if (!op.selector) return [];
      return nodes.filter((el) => {
        try {
          return el.querySelector(op.selector!) !== null;
        } catch {
          return false;
        }
      });
    }
    case "has-text": {
      if (!op.pattern) return [];
      let re: RegExp | null = null;
      if (op.is_regex) {
        try {
          re = new RegExp(op.pattern, op.case_insensitive ? "i" : "");
        } catch {
          return [];
        }
      }
      return nodes.filter((el) => {
        const text = el.textContent ?? "";
        return re ? re.test(text) : text.includes(op.pattern!);
      });
    }
    case "xpath": {
      if (!op.query) return [];
      const out: Element[] = [];
      for (const el of nodes) {
        out.push(...evaluateXPath(el, op.query));
      }
      return out;
    }
    case "upward-steps": {
      const steps = op.steps ?? 1;
      const out: Element[] = [];
      for (const el of nodes) {
        let cur: Element | null = el;
        for (let i = 0; i < steps && cur; i++) {
          cur = cur.parentElement;
        }
        if (cur) out.push(cur);
      }
      return out;
    }
    case "upward-selector": {
      if (!op.selector) return [];
      const out: Element[] = [];
      for (const el of nodes) {
        try {
          const ancestor = el.parentElement?.closest(op.selector) ?? null;
          if (ancestor) out.push(ancestor);
        } catch {
          // Ignore invalid selector
        }
      }
      return out;
    }
    default:
      return nodes;
  }
}

function evaluateXPath(contextNode: Node, query: string): Element[] {
  const out: Element[] = [];
  try {
    const snap = document.evaluate(
      query,
      contextNode,
      null,
      XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,
      null,
    );
    for (let i = 0; i < snap.snapshotLength; i++) {
      const item = snap.snapshotItem(i);
      if (item instanceof Element) out.push(item);
    }
  } catch {
    // Ignore invalid XPath
  }
  return out;
}

/**
 * Extracts newly observed class names and IDs from a DOM subtree without re-querying seen tokens.
 */
export function collectNewTokens(
  root: Element,
  seenClasses: Set<string>,
  seenIds: Set<string>,
  outClasses: string[],
  outIds: string[],
): void {
  const visit = (el: Element) => {
    if (el.id && !seenIds.has(el.id)) {
      seenIds.add(el.id);
      outIds.push(el.id);
    }
    if (el.classList.length > 0) {
      for (const cls of el.classList) {
        if (cls && !seenClasses.has(cls)) {
          seenClasses.add(cls);
          outClasses.push(cls);
        }
      }
    }
  };

  visit(root);
  const descendants = root.querySelectorAll("[class],[id]");
  for (let i = 0; i < descendants.length; i++) {
    visit(descendants[i]!);
  }
}

const REVEAL_STYLE_ATTR = "data-sieve-reveal";
let tooltipEl: HTMLDivElement | null = null;
let hoverCleanup: (() => void) | null = null;

/**
 * Toggles the DevTools "Reveal Hidden Elements" debug overlay:
 * overrides cosmetic hiding with a 2px dashed #FF3B30 outline and hover metadata tooltip.
 */
export function setRevealHidden(enabled: boolean, selectors: readonly string[]): void {
  const hidingStyles = document.querySelectorAll<HTMLStyleElement>(`style[${STYLE_ATTR}]`);
  for (let i = 0; i < hidingStyles.length; i++) {
    hidingStyles[i]!.disabled = enabled;
  }

  // Toggle inline-hidden procedural nodes too
  const procNodes = document.querySelectorAll<HTMLElement>('[data-sieve-hidden="1"]');
  for (let i = 0; i < procNodes.length; i++) {
    const el = procNodes[i]!;
    if (enabled) {
      el.style.removeProperty("display");
      el.style.setProperty("outline", "2px dashed #FF3B30", "important");
      el.style.setProperty("outline-offset", "-2px", "important");
    } else {
      el.style.removeProperty("outline");
      el.style.removeProperty("outline-offset");
      el.style.setProperty("display", "none", "important");
    }
  }

  document.querySelector(`style[${REVEAL_STYLE_ATTR}]`)?.remove();
  hoverCleanup?.();
  hoverCleanup = null;
  tooltipEl?.remove();
  tooltipEl = null;

  if (!enabled) return;

  const unique = Array.from(new Set(selectors.filter((s) => s.trim().length > 0)));
  if (unique.length > 0) {
    const styleEl = document.createElement("style");
    styleEl.setAttribute(REVEAL_STYLE_ATTR, "1");
    styleEl.textContent = `${unique.join(",\n")} {\n  outline: 2px dashed #FF3B30 !important;\n  outline-offset: -2px !important;\n}\n`;
    (document.head ?? document.documentElement)?.appendChild(styleEl);
  }

  tooltipEl = document.createElement("div");
  tooltipEl.style.cssText =
    "position:fixed;z-index:2147483647;pointer-events:none;display:none;" +
    "padding:4px 8px;border-radius:4px;background:#1C1B19;color:#FAF9F6;" +
    "font:11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;box-shadow:0 2px 8px rgba(0,0,0,0.25);";
  document.documentElement.appendChild(tooltipEl);

  const onMove = (ev: MouseEvent) => {
    if (!tooltipEl) return;
    const target = ev.target instanceof Element ? ev.target : null;
    if (!target) {
      tooltipEl.style.display = "none";
      return;
    }
    let matchedSel: string | null = null;
    if (target.getAttribute("data-sieve-hidden")) {
      matchedSel = "(procedural rule)";
    } else {
      for (const sel of unique) {
        try {
          if (target.matches(sel)) {
            matchedSel = sel;
            break;
          }
        } catch {
          // Ignore invalid selector
        }
      }
    }
    if (!matchedSel) {
      tooltipEl.style.display = "none";
      return;
    }
    const rect = target.getBoundingClientRect();
    tooltipEl.textContent = `${matchedSel} (${Math.round(rect.width)}×${Math.round(rect.height)})`;
    tooltipEl.style.left = `${Math.min(ev.clientX + 12, window.innerWidth - 260)}px`;
    tooltipEl.style.top = `${Math.min(ev.clientY + 12, window.innerHeight - 36)}px`;
    tooltipEl.style.display = "block";
  };

  document.addEventListener("mousemove", onMove, true);
  hoverCleanup = () => document.removeEventListener("mousemove", onMove, true);
}
