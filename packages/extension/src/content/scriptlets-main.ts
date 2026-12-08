import { runScriptlets, type ScriptletInvocation } from "@sieve/scriptlet-runtime";

declare global {
  interface Window {
    __sieveExecScriptlets?: (invocations: readonly ScriptletInvocation[]) => number;
  }
}

if (!window.__sieveExecScriptlets) {
  Object.defineProperty(window, "__sieveExecScriptlets", {
    configurable: false,
    enumerable: false,
    writable: false,
    value: (invocations: readonly ScriptletInvocation[]) => runScriptlets(invocations),
  });
}
