import { describe, expect, it } from "vitest";
import { RingBuffer } from "./ring-buffer.js";
import {
  buildSiteAllowlistDnrRules,
  compileSandboxToDnrRules,
} from "./dnr-compiler.js";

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

  it("builds high-priority allowAllRequests rules for disabled sites", () => {
    const rules = buildSiteAllowlistDnrRules(["example.com"]);
    expect(rules).toHaveLength(1);
    expect(rules[0]).toMatchObject({
      priority: 100,
      action: { type: "allowAllRequests" },
      condition: { requestDomains: ["example.com"], resourceTypes: ["main_frame"] },
    });
  });
});
