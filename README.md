# Sieve

Low-latency content-filtering engine in Rust/WASM paired with a minimal Chrome MV3 & iOS Safari Web Extension, DevTools Inspector workbench, Brave `adblock-rust` differential fuzzer, and Playwright 3-way crawler swarm.

## Architecture

- **`crates/engine-core`** — EasyList/uBO/AdGuard rule parser, 64-bit bitflag IR, arena-allocated reversed-domain radix trie, rare-token inverted index, two-stage matcher with Candidate Funnel tracing, and zero-copy `.bin` binary snapshots (`ADBL` v1).
- **`crates/engine-wasm`** — `wasm-bindgen` bridge compiling `engine-core` to `wasm32-unknown-unknown`.
- **`crates/filter-cli`** — Offline snapshot compiler, rule linter, single-URL trace matcher, deterministic `.fixture.json` replay runner, upstream list fetcher, Chrome MV3 4-shard DNR exporter, and Apple Safari Content Blocker JSON exporter.
- **`crates/corpus-fuzzer`** — Native Rust HAR & corpus differential fuzzer comparing Sieve against Brave's `adblock-rust` oracle.
- **`packages/shared-protocol`** — Shared telemetry event, pause scope, and `chrome.runtime.Port` message schemas.
- **`packages/scriptlet-runtime`** — Audited, CSP-safe MAIN-world scriptlets (`aopr`, `aopw`, `acis`, `set-constant`, `no-setTimeout-if`, `json-prune`, `prevent-fetch`/`xhr`).
- **`packages/extension`** — Chrome MV3 & iOS Safari Web Extension (4-shard DNR + WASM engine, `document_start` cosmetic hiding, procedural DOM engine, persistent **Domain / Subdomain / URL** pause scopes, minimal popup).
- **`packages/devtools-inspector`** — Minimal React + CodeMirror 6 DevTools workbench (live Requests waterfall, Candidate Funnel, eTLD+1 Origin Graph, Anti-Adblock X-Ray, Reveal Hidden Elements overlay, Rule Sandbox, `.fixture.json` exporter).
- **`packages/crawler-swarm`** — Playwright 3-way live crawler with anti-adblock wall, runtime breakage, and leaked ad surface detectors.

## Quick Start (Chrome MV3)

```bash
# 1. Build and test Rust crates
cargo test --workspace

# 2. Build WASM core, fetch upstream lists (EasyList + EasyPrivacy + uBlock), and compile snapshots + DNR shards
pnpm install
pnpm wasm:build
pnpm lists:fetch
pnpm snapshot:build:full

# 3. Build TypeScript packages & Chrome MV3 extension
pnpm build
```

Load `packages/extension/dist/chrome` via `chrome://extensions` (Developer Mode → **Load unpacked**), then open Chrome DevTools → **Sieve**.

## iOS Safari Build

```bash
# Generate the iOS Safari Web Extension Xcode project (pass your own BUNDLE_ID if needed)
BUNDLE_ID=com.yourname.sieve pnpm safari:ios
```

Open `ios/Sieve/Sieve.xcodeproj` in Xcode, select your Apple ID signing team on both **`Sieve`** and **`Sieve Extension`**, and run on your iPhone. Enable under **Settings → Apps → Safari → Extensions → Sieve → Allow**.

## Verification & Benchmarks

```bash
# Rust tests & benchmarks
cargo test --workspace
cargo bench -p sieve-engine-core --bench matcher_bench

# Deterministic fixture replay & Brave adblock-rust differential fuzzer
cargo run --release -p sieve-filter-cli -- replay --snapshot packages/extension/public/rules.bin --fixture tests/fixtures/video-hub-wall.fixture.json
cargo run --release -p sieve-corpus-fuzzer -- --rules lists/starter-rules.txt --synthetic 20000

# TypeScript checks & Chrome MV3 Playwright E2E
pnpm typecheck && pnpm test
node tests/integration/extension.e2e.mjs
```
