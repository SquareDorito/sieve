use sieve_engine_core::{Engine, RequestContext, ResourceType, parse_filter_list};
use wasm_bindgen::prelude::*;

/// WebAssembly wrapper around `sieve_engine_core::Engine` for Chrome MV3 Service Worker
/// and Firefox WebExtension background execution.
#[wasm_bindgen]
pub struct WasmEngine {
    inner: Engine,
}

#[wasm_bindgen]
impl WasmEngine {
    /// Compiles raw EasyList / uBO filter rules directly in WASM memory.
    #[wasm_bindgen(js_name = fromRules)]
    pub fn from_rules(rules_text: &str) -> Self {
        Self {
            inner: Engine::from_filter_list(rules_text, 0),
        }
    }

    /// Loads a pre-compiled `ADBL` v1 binary snapshot (`.bin`) into linear memory.
    #[wasm_bindgen(js_name = fromSnapshot)]
    pub fn from_snapshot(bytes: &[u8], verify_checksum: bool) -> Result<WasmEngine, JsValue> {
        let inner = Engine::from_snapshot_bytes(bytes, verify_checksum)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self { inner })
    }

    /// Serializes the active base engine to a deterministic `.bin` snapshot.
    #[wasm_bindgen(js_name = toSnapshot)]
    pub fn to_snapshot(&self) -> Result<Vec<u8>, JsValue> {
        self.inner
            .to_snapshot_bytes()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Fast-path network match returning `{ verdict, winning_rule, redirect_target, rewritten_url, csp }`.
    #[wasm_bindgen(js_name = matchRequest)]
    pub fn match_request(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> Result<JsValue, JsValue> {
        let rt = ResourceType::from_name(resource_type).unwrap_or(ResourceType::Other);
        let res = self.inner.match_request(&RequestContext {
            url,
            source_url,
            resource_type: rt,
        });
        serde_wasm_bindgen::to_value(&res).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Full traced network match returning the Candidate Funnel for DevTools inspection.
    #[wasm_bindgen(js_name = matchRequestTraced)]
    pub fn match_request_traced(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> Result<JsValue, JsValue> {
        let rt = ResourceType::from_name(resource_type).unwrap_or(ResourceType::Other);
        let res = self.inner.match_request_traced(&RequestContext {
            url,
            source_url,
            resource_type: rt,
        });
        serde_wasm_bindgen::to_value(&res).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Queries domain-specific CSS selectors, procedural rules, and exceptions for `hostname`.
    #[wasm_bindgen(js_name = cosmeticForHostname)]
    pub fn cosmetic_for_hostname(&self, hostname: &str) -> Result<JsValue, JsValue> {
        let res = self.inner.cosmetic_for_hostname(hostname);
        serde_wasm_bindgen::to_value(&res).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand generic cosmetic lookup from observed DOM classes and IDs.
    #[wasm_bindgen(js_name = cosmeticForTokens)]
    pub fn cosmetic_for_tokens(
        &self,
        hostname: &str,
        classes: Vec<String>,
        ids: Vec<String>,
    ) -> Result<JsValue, JsValue> {
        let cls_refs: Vec<&str> = classes.iter().map(String::as_str).collect();
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let res = self
            .inner
            .cosmetic_for_tokens(hostname, &cls_refs, &id_refs);
        serde_wasm_bindgen::to_value(&res).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Queries audited scriptlets applicable to `hostname`.
    #[wasm_bindgen(js_name = scriptletsForHostname)]
    pub fn scriptlets_for_hostname(&self, hostname: &str) -> Result<JsValue, JsValue> {
        let res = self.inner.scriptlets_for_hostname(hostname);
        serde_wasm_bindgen::to_value(&res).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Hot-reloads custom DevTools Rule Sandbox rules into the overlay (< 5 ms).
    #[wasm_bindgen(js_name = setSandboxRules)]
    pub fn set_sandbox_rules(&mut self, rules_text: &str) -> usize {
        self.inner.set_sandbox_rules(rules_text)
    }

    /// Clears active DevTools Rule Sandbox rules.
    #[wasm_bindgen(js_name = clearSandboxRules)]
    pub fn clear_sandbox_rules(&mut self) {
        self.inner.clear_sandbox_rules();
    }

    /// Returns compiled rule/index diagnostics.
    #[wasm_bindgen]
    pub fn stats(&self) -> Result<JsValue, JsValue> {
        serde_wasm_bindgen::to_value(&self.inner.stats())
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }
}

/// Lints raw filter rules without mutating an active engine (used by DevTools Rule Sandbox).
#[wasm_bindgen(js_name = lintFilterRules)]
pub fn lint_filter_rules(rules_text: &str) -> Result<JsValue, JsValue> {
    let report = parse_filter_list(rules_text, u16::MAX);
    serde_wasm_bindgen::to_value(&report.warnings).map_err(|e| JsValue::from_str(&e.to_string()))
}
