import { parseSafePropertyPath, type ScriptletFn } from "./utils.js";

const ABORT_TOKEN = `SieveAbort_${Math.random().toString(36).slice(2, 10)}`;

export const abortOnPropertyRead: ScriptletFn = (ctx, args) => {
  const path = parseSafePropertyPath(args[0] ?? "");
  if (!path) return;

  const trap = () => {
    ctx.onTrap?.("abort-on-property-read", path.join("."));
    throw new ReferenceError(ABORT_TOKEN);
  };

  installPropertyTrap(ctx.target, path, { get: trap, set: () => {} });
};

export const abortOnPropertyWrite: ScriptletFn = (ctx, args) => {
  const path = parseSafePropertyPath(args[0] ?? "");
  if (!path) return;

  const trap = () => {
    ctx.onTrap?.("abort-on-property-write", path.join("."));
    throw new ReferenceError(ABORT_TOKEN);
  };

  installPropertyTrap(ctx.target, path, {
    get: () => undefined,
    set: trap,
  });
};

export const abortCurrentInlineScript: ScriptletFn = (ctx, args) => {
  const path = parseSafePropertyPath(args[0] ?? "");
  if (!path) return;
  const needle = args[1] ?? "";

  const trap = () => {
    const currentScript =
      typeof document !== "undefined" ? document.currentScript : null;
    const text = currentScript?.textContent ?? "";
    if (!needle || text.includes(needle)) {
      ctx.onTrap?.("abort-current-inline-script", path.join("."));
      throw new ReferenceError(ABORT_TOKEN);
    }
    return undefined;
  };

  installPropertyTrap(ctx.target, path, { get: trap, set: () => {} });
};

function installPropertyTrap(
  root: Record<string, unknown>,
  path: string[],
  descriptor: { get: () => unknown; set: (v: unknown) => void },
): void {
  let obj: Record<string, unknown> = root;
  for (let i = 0; i < path.length - 1; i++) {
    const key = path[i]!;
    const existing = obj[key];
    if (existing && typeof existing === "object") {
      obj = existing as Record<string, unknown>;
    } else {
      const next: Record<string, unknown> = {};
      obj[key] = next;
      obj = next;
    }
  }
  const leaf = path[path.length - 1]!;
  try {
    Object.defineProperty(obj, leaf, {
      configurable: true,
      enumerable: false,
      get: descriptor.get,
      set: descriptor.set,
    });
  } catch {
    // Property already non-configurable
  }
}
