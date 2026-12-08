import type {
  EngineStats,
  RuleLintWarning,
  TelemetryEvent,
} from "./events.js";

export const DEVTOOLS_PORT_NAME = "devtools-inspector";
export const RING_BUFFER_CAPACITY = 2000;
export const TELEMETRY_FLUSH_INTERVAL_MS = 50;

export type DevToolsToBackgroundMessage =
  | { type: "INIT_TAB"; tabId: number }
  | { type: "CLEAR_LOG"; tabId: number }
  | { type: "TOGGLE_REVEAL_HIDDEN"; tabId: number; enabled: boolean }
  | {
      type: "APPLY_SANDBOX_RULES";
      tabId: number;
      rulesText: string;
      reloadTab?: boolean;
    }
  | { type: "LINT_SANDBOX_RULES"; rulesText: string };

export type BackgroundToDevToolsMessage =
  | {
      type: "INITIAL_STATE";
      tabId: number;
      events: TelemetryEvent[];
      sandboxRules: string;
      stats: EngineStats | null;
      bootMs: number;
    }
  | {
      type: "EVENTS_BATCH";
      tabId: number;
      events: TelemetryEvent[];
    }
  | {
      type: "SANDBOX_APPLIED";
      tabId: number;
      activeRuleCount: number;
      compileMs: number;
      dnrRuleCount: number;
      warnings: RuleLintWarning[];
    }
  | {
      type: "LINT_RESULT";
      warnings: RuleLintWarning[];
    };

export type PauseScope = "base_domain" | "host" | "exact_url";

export interface PauseRule {
  scope: PauseScope;
  value: string;
}

export interface ProceduralOpPayload {
  op: "has" | "has-text" | "xpath" | "upward-steps" | "upward-selector" | "remove" | "style";
  selector?: string;
  pattern?: string;
  is_regex?: boolean;
  case_insensitive?: boolean;
  query?: string;
  steps?: number;
  declaration?: string;
}

export interface ProceduralMatchPayload {
  rule_id: number;
  raw: string;
  base_selector: string;
  ops: ProceduralOpPayload[];
}

export interface ScriptletMatchPayload {
  rule_id: number;
  raw: string;
  canonical_name: string;
  args: string[];
}

export type ContentScriptRequest =
  | { type: "GET_COSMETIC_INIT"; hostname: string; url: string }
  | {
      type: "LOOKUP_GENERIC_COSMETIC";
      hostname: string;
      url: string;
      classes: string[];
      ids: string[];
    }
  | {
      type: "REPORT_PROBE_EVENT";
      probeType: "bait_element" | "property_trap" | "shadow_dom";
      detail: string;
      selectorOrProperty: string;
      recommendedRule: string | null;
    };

export interface CosmeticInitResponse {
  paused: boolean;
  cssSelectors: string[];
  procedural: ProceduralMatchPayload[];
  scriptlets: ScriptletMatchPayload[];
}

export interface GenericCosmeticResponse {
  selectors: string[];
}

export type PopupRequest =
  | { type: "GET_POPUP_STATE"; tabId: number; url: string }
  | { type: "SET_GLOBAL_ENABLED"; enabled: boolean }
  | { type: "SET_PAUSE_RULE"; scope: PauseScope; value: string; paused: boolean };

export interface PopupStateResponse {
  globalEnabled: boolean;
  url: string;
  hostname: string;
  baseDomain: string;
  matchedPauseRule: PauseRule | null;
  blockedOnTab: number;
  totalOnTab: number;
  networkRuleCount: number;
  bootMs: number;
}
