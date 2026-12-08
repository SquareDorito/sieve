import { describe, expect, it } from "vitest";
import { runScriptlets } from "./registry.js";

describe("scriptlet-runtime", () => {
  it("stubs constants safely via set-constant", () => {
    const target: Record<string, unknown> = {};
    const traps: string[] = [];
    runScriptlets([{ canonical_name: "set-constant", args: ["canRunAds", "true"] }], {
      target,
      onTrap: (name, detail) => traps.push(`${name}:${detail}`),
    });
    expect(target.canRunAds).toBe(true);
    target.canRunAds = false;
    expect(target.canRunAds).toBe(true);
    expect(traps.length).toBeGreaterThan(0);
  });

  it("throws on property read via abort-on-property-read", () => {
    const target: Record<string, unknown> = {};
    runScriptlets(
      [{ canonical_name: "abort-on-property-read", args: ["adblock.detected"] }],
      { target },
    );
    expect(() => (target.adblock as Record<string, unknown>).detected).toThrow();
  });

  it("prunes nested tracking keys via json-prune", () => {
    const mockJson = { parse: JSON.parse };
    const target: Record<string, unknown> = { JSON: mockJson };
    runScriptlets(
      [{ canonical_name: "json-prune", args: ["adPlacements playerAds"] }],
      { target },
    );
    const parsed = mockJson.parse(
      JSON.stringify({ video: "ok", adPlacements: [1, 2], playerAds: { a: 1 } }),
    );
    expect(parsed).toEqual({ video: "ok" });
  });

  it("neutralizes matching fetch calls via prevent-fetch", async () => {
    const calls: string[] = [];
    const target: Record<string, unknown> = {
      fetch: (url: string) => {
        calls.push(url);
        return Promise.resolve(new Response("real"));
      },
    };
    runScriptlets([{ canonical_name: "prevent-fetch", args: ["/ad-telemetry"] }], {
      target,
    });
    const fetchFn = target.fetch as (u: string) => Promise<Response>;
    const blocked = await fetchFn("https://site.test/ad-telemetry?x=1");
    expect(await blocked.text()).toBe("");
    expect(calls).toEqual([]);

    const allowed = await fetchFn("https://site.test/api/content");
    expect(await allowed.text()).toBe("real");
    expect(calls).toEqual(["https://site.test/api/content"]);
  });
});
