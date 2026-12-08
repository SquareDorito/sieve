import { parseSafePropertyPath, type ScriptletFn } from "./utils.js";

function resolveConstant(token: string): unknown {
  switch (token) {
    case "true":
      return true;
    case "false":
      return false;
    case "null":
      return null;
    case "undefined":
      return undefined;
    case "NaN":
      return Number.NaN;
    case "emptyStr":
    case "''":
    case '""':
      return "";
    case "emptyObj":
      return {};
    case "emptyArr":
      return [];
    case "noopFunc":
      return () => {};
    case "trueFunc":
      return () => true;
    case "falseFunc":
      return () => false;
    default: {
      const n = Number(token);
      if (Number.isInteger(n) && n >= -32768 && n <= 32767) {
        return n;
      }
      return undefined;
    }
  }
}

export const setConstant: ScriptletFn = (ctx, args) => {
  const path = parseSafePropertyPath(args[0] ?? "");
  if (!path || args.length < 2) return;
  const value = resolveConstant(args[1]!);

  let obj: Record<string, unknown> = ctx.target;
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
      enumerable: true,
      get() {
        ctx.onTrap?.("set-constant", `${path.join(".")}=${args[1]}`);
        return value;
      },
      set() {
        // Ignore page attempts to overwrite the stubbed constant
      },
    });
  } catch {
    // Non-configurable property
  }
};
