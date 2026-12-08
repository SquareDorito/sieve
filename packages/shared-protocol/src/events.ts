export type Verdict =
  | "BLOCKED"
  | "ALLOWED_BY_EXCEPTION"
  | "REDIRECTED"
  | "PARAM_STRIPPED"
  | "UNMODIFIED";

export type CandidateStage = "STAGE1_BITMASK" | "STAGE2_PATTERN" | "PRECEDENCE";
export type CandidateOutcome = "MATCHED" | "REJECTED";

export interface MatchedRuleInfo {
  rule_id: number;
  raw: string;
  source_list: number;
  source_line: number;
  is_sandbox: boolean;
}

export interface CandidateTraceEntry {
  rule_id: number;
  raw: string;
  source_list: number;
  source_line: number;
  is_sandbox: boolean;
  stage: CandidateStage;
  outcome: CandidateOutcome;
  reason: string;
}

export interface NetworkDecisionEvent {
  kind: "network";
  id: string;
  tabId: number;
  timestamp: number;
  method: string;
  url: string;
  sourceUrl: string;
  resourceType: string;
  verdict: Verdict;
  winningRule: MatchedRuleInfo | null;
  redirectTarget: string | null;
  rewrittenUrl: string | null;
  csp: string | null;
  candidatesScanned: number;
  candidates: CandidateTraceEntry[];
  precedenceSummary: string;
  latencyUs: number;
}

export interface CosmeticMatchEvent {
  kind: "cosmetic";
  id: string;
  tabId: number;
  timestamp: number;
  selector: string;
  nodePath: string;
  executionType: "css" | "procedural";
}

export interface ScriptletInjectionEvent {
  kind: "scriptlet";
  id: string;
  tabId: number;
  timestamp: number;
  scriptletName: string;
  args: string[];
  trapCount: number;
}

export interface RedirectEvent {
  kind: "redirect";
  id: string;
  tabId: number;
  timestamp: number;
  sourceUrl: string;
  surrogateId: string;
}

export interface AntiAdblockProbeEvent {
  kind: "probe";
  id: string;
  tabId: number;
  timestamp: number;
  probeType: "bait_element" | "property_trap" | "shadow_dom";
  detail: string;
  selectorOrProperty: string;
  recommendedRule: string | null;
}

export type TelemetryEvent =
  | NetworkDecisionEvent
  | CosmeticMatchEvent
  | ScriptletInjectionEvent
  | RedirectEvent
  | AntiAdblockProbeEvent;

export interface EngineStats {
  network_rule_count: number;
  cosmetic_rule_count: number;
  scriptlet_rule_count: number;
  trie_node_count: number;
  token_bucket_count: number;
  fallback_rule_count: number;
  string_table_bytes: number;
  sandbox_rule_count: number;
}

export interface RuleLintWarning {
  source_list: number;
  line: number;
  raw: string;
  reason: string;
}

export interface FixtureBundle {
  testCase: string;
  url: string;
  requests: Array<{
    url: string;
    type: string;
    expectedVerdict: Verdict;
    expectedRedirect?: string;
  }>;
  expectedHiddenSelectors?: string[];
  sandboxRules?: string;
}
