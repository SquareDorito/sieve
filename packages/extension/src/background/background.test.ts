import { describe, expect, it } from "vitest";
import { RingBuffer } from "./ring-buffer.js";
import { compileSandboxToDnrRules } from "./dnr-compiler.js";
import {
  buildPauseDnrRules,
  extractBaseDomain,
  findMatchingPauseRule,
} from "./pause-rules.js";

describe("RingBuffer", () => {
  it("caps capacity and preserves chronological order on wrap-around", () => {
    const rb = new RingBuffer<number>(3);
    rb.push(1);
    rb.push(2);
    rb.push(3);
    rb.push(4);
    rb.push(5);
    expect(rb.size).toBe(3);
    expect(rb.toArray()).toEqual([3, 4, 5]);
    rb.clear();
    expect(rb.size).toBe(0);
    expect(rb.toArray()).toEqual([]);
  });
});

describe("dnr-compiler", () => {
  it("compiles sandbox rules with correct precedence priorities and tab scoping", () => {
    const rules = compileSandboxToDnrRules(
      [
        "! comment line",
        "||ads.example.test^$script,third-party",
        "@@||ads.example.test/safe.js$script",
        "||critical.test^$script,important",
        "$removeparam=fbclid",
        "example.com##.ad-banner",
      ].join("\n"),
      42,
      100_000,
    );

    expect(rules).toHaveLength(4);
    expect(rules[0]).toMatchObject({
      id: 100_000,
      priority: 10,
      action: { type: "block" },
      condition: {
        urlFilter: "||ads.example.test^",
        tabIds: [42],
        resourceTypes: ["script"],
        domainType: "thirdParty",
      },
    });
    expect(rules[1]).toMatchObject({
      priority: 20,
      action: { type: "allow" },
    });
    expect(rules[2]).toMatchObject({
      priority: 30,
      action: { type: "block" },
    });
    expect(rules[3]).toMatchObject({
      action: {
        type: "redirect",
        redirect: { transform: { queryTransform: { removeParams: ["fbclid"] } } },
      },
      condition: {
        tabIds: [42],
        resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest"],
      },
    });
    expect(rules[3]?.condition.urlFilter).toBeUndefined();
  });

  it("matches and compiles base_domain, host, and exact_url pause rules accurately", () => {
    expect(extractBaseDomain("sub.news.co.uk")).toBe("news.co.uk");
    expect(extractBaseDomain("app.example.com")).toBe("example.com");

    const rules = [
      { scope: "base_domain" as const, value: "example.com" },
      { scope: "host" as const, value: "docs.site.org" },
      { scope: "exact_url" as const, value: "https://shop.test/checkout?step=2" },
    ];

    expect(findMatchingPauseRule("https://sub.example.com/page", rules)?.scope).toBe(
      "base_domain",
    );
    expect(findMatchingPauseRule("https://docs.site.org/guide", rules)?.scope).toBe("host");
    expect(findMatchingPauseRule("https://blog.site.org/post", rules)).toBeNull();
    expect(
      findMatchingPauseRule("https://shop.test/checkout?step=2#pay", rules)?.scope,
    ).toBe("exact_url");
    expect(findMatchingPauseRule("https://shop.test/checkout?step=3", rules)).toBeNull();

    const dnr = buildPauseDnrRules(rules);
    expect(dnr).toHaveLength(3);
    expect(dnr[0]?.condition).toMatchObject({ requestDomains: ["example.com"] });
    expect(dnr[1]?.condition).toMatchObject({
      requestDomains: ["docs.site.org"],
      urlFilter: "|http*://docs.site.org^",
    });
    expect(dnr[2]?.condition).toMatchObject({
      urlFilter: "|https://shop.test/checkout?step=2|",
    });
  });
});
