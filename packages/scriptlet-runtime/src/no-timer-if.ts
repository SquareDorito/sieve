import { compileSafePattern, type ScriptletFn } from "./utils.js";

function installTimerGuard(
  ctx: Parameters<ScriptletFn>[0],
  fnName: "setTimeout" | "setInterval",
  scriptletName: string,
  args: readonly string[],
): void {
  const needle = compileSafePattern(args[0] ?? "");
  const delayFilter = args[1] !== undefined && args[1] !== "" ? Number(args[1]) : null;
  if (!needle) return;

  const original = ctx.target[fnName];
  if (typeof original !== "function") return;

  ctx.target[fnName] = function guardedTimer(
    callback: unknown,
    delay?: number,
    ...rest: unknown[]
  ) {
    const cbStr =
      typeof callback === "function"
        ? Function.prototype.toString.call(callback)
        : String(callback ?? "");
    const delayMatches =
      delayFilter === null || Number.isNaN(delayFilter) || Number(delay ?? 0) === delayFilter;

    if (delayMatches && needle.test(cbStr)) {
      ctx.onTrap?.(scriptletName, `${fnName}(${delay ?? 0})`);
      return 0;
    }
    return (original as (...a: unknown[]) => unknown).call(
      ctx.target,
      callback,
      delay,
      ...rest,
    );
  };
}

export const noSetTimeoutIf: ScriptletFn = (ctx, args) =>
  installTimerGuard(ctx, "setTimeout", "no-setTimeout-if", args);

export const noSetIntervalIf: ScriptletFn = (ctx, args) =>
  installTimerGuard(ctx, "setInterval", "no-setInterval-if", args);
