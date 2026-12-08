/**
 * Translates DevTools Sandbox filter rules and per-site pauses into Chrome MV3
 * declarativeNetRequest rules so live browser requests immediately reflect overrides.
 */

const RESOURCE_TYPE_MAP: Record<string, chrome.declarativeNetRequest.ResourceType> = {
  script: "script" as chrome.declarativeNetRequest.ResourceType,
  image: "image" as chrome.declarativeNetRequest.ResourceType,
  img: "image" as chrome.declarativeNetRequest.ResourceType,
  stylesheet: "stylesheet" as chrome.declarativeNetRequest.ResourceType,
  css: "stylesheet" as chrome.declarativeNetRequest.ResourceType,
  object: "object" as chrome.declarativeNetRequest.ResourceType,
  xmlhttprequest: "xmlhttprequest" as chrome.declarativeNetRequest.ResourceType,
  xhr: "xmlhttprequest" as chrome.declarativeNetRequest.ResourceType,
  fetch: "xmlhttprequest" as chrome.declarativeNetRequest.ResourceType,
  subdocument: "sub_frame" as chrome.declarativeNetRequest.ResourceType,
  frame: "sub_frame" as chrome.declarativeNetRequest.ResourceType,
  ping: "ping" as chrome.declarativeNetRequest.ResourceType,
  websocket: "websocket" as chrome.declarativeNetRequest.ResourceType,
  media: "media" as chrome.declarativeNetRequest.ResourceType,
  font: "font" as chrome.declarativeNetRequest.ResourceType,
  document: "main_frame" as chrome.declarativeNetRequest.ResourceType,
  other: "other" as chrome.declarativeNetRequest.ResourceType,
};

/**
 * Compiles raw sandbox rules into tab-scoped MV3 session DNR rules.
 * Priorities (10 = block, 20 = allow, 30 = $important block) beat static ruleset priorities (1..3).
 */
export function compileSandboxToDnrRules(
  rulesText: string,
  tabId: number,
  startRuleId: number,
): chrome.declarativeNetRequest.Rule[] {
  const rules: chrome.declarativeNetRequest.Rule[] = [];
  let nextId = startRuleId;

  for (const rawLine of rulesText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("!") || line.startsWith("[")) continue;
    // Skip cosmetic & scriptlet rules (handled outside DNR)
    if (line.includes("##") || line.includes("#@#")) continue;

    let working = line;
    let isException = false;
    if (working.startsWith("@@")) {
      isException = true;
      working = working.slice(2);
    }

    const dollarIdx = working.lastIndexOf("$");
    let pattern = working;
    let optionsPart = "";
    if (dollarIdx >= 0 && !working.startsWith("/")) {
      pattern = working.slice(0, dollarIdx);
      optionsPart = working.slice(dollarIdx + 1);
    }

    // Regex rules are evaluated by WASM; skip regex literals for MV3 session DNR
    if (pattern.startsWith("/") && pattern.endsWith("/")) continue;

    let isImportant = false;
    let domainType: chrome.declarativeNetRequest.DomainType | undefined;
    let matchCase = false;
    let removeParam: string | null = null;
    const resourceTypes: chrome.declarativeNetRequest.ResourceType[] = [];

    if (optionsPart) {
      for (const opt of optionsPart.split(",")) {
        const trimmed = opt.trim();
        if (!trimmed) continue;
        const [rawKey, rawVal] = trimmed.split("=", 2);
        const key = (rawKey ?? "").toLowerCase();

        if (key === "important") {
          isImportant = true;
        } else if (key === "third-party" || key === "3p") {
          domainType = "thirdParty" as chrome.declarativeNetRequest.DomainType;
        } else if (key === "~third-party" || key === "first-party" || key === "1p") {
          domainType = "firstParty" as chrome.declarativeNetRequest.DomainType;
        } else if (key === "match-case") {
          matchCase = true;
        } else if (key === "removeparam" && rawVal && !rawVal.startsWith("/")) {
          removeParam = rawVal;
        } else if (key in RESOURCE_TYPE_MAP) {
          resourceTypes.push(RESOURCE_TYPE_MAP[key]!);
        }
      }
    }

    const hasFilter = pattern !== "" && pattern !== "*";
    if (hasFilter && !/^[\x20-\x7E]+$/.test(pattern)) continue;

    const priority = isImportant ? 30 : isException ? 20 : 10;

    let action: chrome.declarativeNetRequest.RuleAction;
    if (isException) {
      action = { type: "allow" as chrome.declarativeNetRequest.RuleActionType };
    } else if (removeParam) {
      action = {
        type: "redirect" as chrome.declarativeNetRequest.RuleActionType,
        redirect: {
          transform: {
            queryTransform: {
              removeParams: [removeParam],
            },
          },
        },
      };
    } else {
      action = { type: "block" as chrome.declarativeNetRequest.RuleActionType };
    }

    const condition: chrome.declarativeNetRequest.RuleCondition = {
      tabIds: [tabId],
    };
    if (hasFilter) {
      condition.urlFilter = pattern;
      condition.isUrlFilterCaseSensitive = matchCase;
    }
    if (resourceTypes.length > 0) {
      condition.resourceTypes = resourceTypes;
    } else if (removeParam) {
      condition.resourceTypes = [
        "main_frame" as chrome.declarativeNetRequest.ResourceType,
        "sub_frame" as chrome.declarativeNetRequest.ResourceType,
        "xmlhttprequest" as chrome.declarativeNetRequest.ResourceType,
      ];
    }
    if (domainType) {
      condition.domainType = domainType;
    }

    rules.push({
      id: nextId++,
      priority,
      action,
      condition,
    });
  }

  return rules;
}

/**
 * Builds dynamic DNR `allowAllRequests` rules for paused/allowlisted sites.
 */
export function buildSiteAllowlistDnrRules(
  disabledHosts: string[],
  startRuleId = 50_000,
): chrome.declarativeNetRequest.Rule[] {
  return disabledHosts.map((host, idx) => ({
    id: startRuleId + idx,
    priority: 100,
    action: { type: "allowAllRequests" as chrome.declarativeNetRequest.RuleActionType },
    condition: {
      requestDomains: [host],
      resourceTypes: ["main_frame" as chrome.declarativeNetRequest.ResourceType],
    },
  }));
}
