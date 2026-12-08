import {
  abortCurrentInlineScript,
  abortOnPropertyRead,
  abortOnPropertyWrite,
} from "./abort-on-property-read.js";
import { jsonPrune } from "./json-prune.js";
import { noSetIntervalIf, noSetTimeoutIf } from "./no-timer-if.js";
import { preventFetch, preventXhr } from "./prevent-fetch.js";
import { setConstant } from "./set-constant.js";
import type { ScriptletContext, ScriptletFn } from "./utils.js";

export interface ScriptletInvocation {
  canonical_name: string;
  args: string[];
}

export const AUDITED_SCRIPTLETS: Readonly<Record<string, ScriptletFn>> = {
  "abort-on-property-read": abortOnPropertyRead,
  "abort-on-property-write": abortOnPropertyWrite,
  "abort-current-inline-script": abortCurrentInlineScript,
  "set-constant": setConstant,
  "no-setTimeout-if": noSetTimeoutIf,
  "no-setInterval-if": noSetIntervalIf,
  "json-prune": jsonPrune,
  "prevent-fetch": preventFetch,
  "prevent-xhr": preventXhr,
};

/**
 * Executes a batch of audited scriptlet invocations against `ctx.target` without `eval`.
 */
export function runScriptlets(
  invocations: readonly ScriptletInvocation[],
  ctx: ScriptletContext = { target: globalThis as unknown as Record<string, unknown> },
): number {
  let executed = 0;
  for (const inv of invocations) {
    const fn = AUDITED_SCRIPTLETS[inv.canonical_name];
    if (!fn) continue;
    try {
      fn(ctx, inv.args);
      executed += 1;
    } catch {
      // Never allow one scriptlet failure to break page execution
    }
  }
  return executed;
}
