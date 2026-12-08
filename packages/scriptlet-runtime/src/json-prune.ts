import type { ScriptletFn } from "./utils.js";

function prunePath(root: unknown, parts: string[]): boolean {
  if (!root || typeof root !== "object" || parts.length === 0) return false;
  let removed = false;
  const [head, ...tail] = parts;
  if (!head) return false;

  if (Array.isArray(root)) {
    for (const item of root) {
      if (prunePath(item, parts)) removed = true;
    }
    return removed;
  }

  const rec = root as Record<string, unknown>;
  if (tail.length === 0) {
    if (head in rec) {
      delete rec[head];
      return true;
    }
    return false;
  }

  if (head === "*") {
    for (const key of Object.keys(rec)) {
      if (prunePath(rec[key], tail)) removed = true;
    }
    return removed;
  }

  if (head in rec) {
    return prunePath(rec[head], tail);
  }
  return false;
}

export const jsonPrune: ScriptletFn = (ctx, args) => {
  const rawPaths = (args[0] ?? "").trim();
  if (!rawPaths) return;
  const paths = rawPaths
    .split(/\s+/)
    .map((p) => p.split(".").filter(Boolean))
    .filter((p) => p.length > 0);
  if (paths.length === 0) return;

  const jsonObj = ctx.target.JSON as typeof JSON | undefined;
  if (!jsonObj || typeof jsonObj.parse !== "function") return;

  const origParse = jsonObj.parse;
  jsonObj.parse = function prunedParse(
    text: string,
    reviver?: (this: unknown, key: string, value: unknown) => unknown,
  ) {
    const parsed = origParse.call(this, text, reviver);
    let prunedAny = false;
    for (const path of paths) {
      if (prunePath(parsed, path)) prunedAny = true;
    }
    if (prunedAny) {
      ctx.onTrap?.("json-prune", rawPaths);
    }
    return parsed;
  };
};
