# Sieve

Low-latency content-filtering engine in Rust/WASM paired with a minimal Chrome MV3 extension and DevTools Inspector workbench.

## Architecture

- **`crates/engine-core`** — EasyList/uBO/AdGuard rule parser, bitflag IR, arena-allocated reversed-domain radix trie, rare-token inverted index, two-stage matcher with candidate tracing, and zero-copy `.bin` binary snapshots (`ADBL` v1).
- **`crates/engine-wasm`** — `wasm-bindgen` bridge compiling `engine-core` to `wasm32-unknown-unknown`.
- **`crates/filter-cli`** — Offline snapshot compiler, rule linter, single-URL trace matcher, deterministic fixture replay runner, and Chrome MV3 DNR ruleset exporter.
- **`packages/shared-protocol`** — Shared telemetry event and `chrome.runtime.Port` message schemas.
- **`packages/extension`** — Chrome Manifest V3 extension (hybrid `declarativeNetRequest` + shadow WASM evaluation + 2,000-event per-tab ring buffer + minimal popup).
- **`packages/devtools-inspector`** — Minimal React + CodeMirror 6 DevTools workbench (live trace waterfall, candidate funnel, hot-reload rule sandbox).

## Quick Start

```bash
# 1. Build and test Rust crates
cargo test --workspace

# 2. Build WASM core and starter snapshot + DNR ruleset
pnpm install
pnpm wasm:build
pnpm snapshot:build

# 3. Build TypeScript packages & Chrome MV3 extension
pnpm build
```

Load `packages/extension/dist/chrome` via `chrome://extensions` (Developer Mode -> Load unpacked), then open Chrome DevTools -> **Sieve** panel.
