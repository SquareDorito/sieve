import { compileSafePattern, type ScriptletFn } from "./utils.js";

export const preventFetch: ScriptletFn = (ctx, args) => {
  const pattern = compileSafePattern(args[0] ?? "");
  if (!pattern) return;

  const origFetch = ctx.target.fetch;
  if (typeof origFetch !== "function") return;

  ctx.target.fetch = function guardedFetch(input: unknown, init?: RequestInit) {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : typeof input === "object" && input !== null && "url" in input
            ? String((input as { url: unknown }).url)
            : "";

    if (pattern.test(url)) {
      ctx.onTrap?.("prevent-fetch", url);
      return Promise.resolve(
        new Response("", { status: 200, statusText: "OK" }),
      );
    }
    return (origFetch as (...a: unknown[]) => unknown).call(ctx.target, input, init);
  };
};

export const preventXhr: ScriptletFn = (ctx, args) => {
  const pattern = compileSafePattern(args[0] ?? "");
  if (!pattern) return;

  const XhrCtor = ctx.target.XMLHttpRequest as typeof XMLHttpRequest | undefined;
  if (!XhrCtor?.prototype) return;

  const origOpen = XhrCtor.prototype.open;
  const origSend = XhrCtor.prototype.send;
  const blockedUrls = new WeakMap<XMLHttpRequest, string>();

  XhrCtor.prototype.open = function guardedOpen(
    method: string,
    url: string | URL,
    ...rest: unknown[]
  ) {
    const urlStr = typeof url === "string" ? url : url.href;
    if (pattern.test(urlStr)) {
      blockedUrls.set(this, urlStr);
    } else {
      blockedUrls.delete(this);
    }
    return (origOpen as (...a: unknown[]) => unknown).call(this, method, url, ...rest);
  };

  XhrCtor.prototype.send = function guardedSend(...rest: unknown[]) {
    const blockedUrl = blockedUrls.get(this);
    if (blockedUrl !== undefined) {
      ctx.onTrap?.("prevent-xhr", blockedUrl);
      try {
        Object.defineProperty(this, "readyState", { value: 4, configurable: true });
        Object.defineProperty(this, "status", { value: 200, configurable: true });
        Object.defineProperty(this, "responseText", { value: "", configurable: true });
        this.dispatchEvent(new Event("load"));
      } catch {
        // Ignore if properties cannot be stubbed
      }
      return;
    }
    return (origSend as (...a: unknown[]) => unknown).apply(this, rest);
  };
};
