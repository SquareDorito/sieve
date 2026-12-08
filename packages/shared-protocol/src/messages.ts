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
