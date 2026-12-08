export type ScriptletContext = {
  target: Record<string, unknown>;
  onTrap?: (scriptletName: string, detail: string) => void;
};

export type ScriptletFn = (ctx: ScriptletContext, args: readonly string[]) => void;

const IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

export function parseSafePropertyPath(path: string): string[] | null {
  if (!path) return null;
  const parts = path.split(".");
  if (parts.length === 0 || !parts.every((p) => IDENT_RE.test(p))) {
    return null;
  }
  // Strip leading `window.` / `globalThis.` if present
  if (parts[0] === "window" || parts[0] === "globalThis") {
    parts.shift();
  }
  return parts.length > 0 ? parts : null;
}

export function compileSafePattern(raw: string): RegExp | null {
  if (!raw) return null;
  try {
    if (raw.startsWith("/") && raw.length >= 2) {
      if (raw.endsWith("/i")) {
        return new RegExp(raw.slice(1, -2), "i");
      }
      if (raw.endsWith("/")) {
        return new RegExp(raw.slice(1, -1));
      }
    }
    const escaped = raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(escaped);
  } catch {
    return null;
  }
}
