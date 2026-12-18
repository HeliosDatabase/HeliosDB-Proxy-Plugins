# HeliosDB-Proxy-Plugins Roadmap

## Tier 1 — SDK & Reference WASM Plugins (Shipped)

- **`helios-plugin-sdk` + `helios-plugin-macros` (`sdk/`, `sdk-macros/`):** `#[plugin_hook]` attribute macro replacing raw `extern "C"` packed-`i64` ABI boilerplate, `plugin_exports!()` macro, and `ABI_VERSION` major.minor negotiation (`helios_abi_version()`).
- **Reference Plugins (SDK-wired, `wasm32-unknown-unknown`, Ed25519-signed & `HeliosDB-Proxy`-verified):**
  1. `cost-governor` — per-tenant query cost budgets (`pre_query` + `post_query`) over host KV.
  2. `column-mask` — role-aware SQL column masking via `PreQueryResult::Rewrite`.
  3. `ai-classifier` — heuristic/attribute LLM traffic classifier writing `req:<id>:*` KV tags.

## Tier 2 — Remaining Bundle Milestones

| Milestone | Plugin | Current State | Next Target |
|---|---|---|---|
| **M1** | `token-budget` | ABI + KV logic implemented (`pre_query`, `post_query`) | Migrate to `helios-plugin-sdk` `#[plugin_hook]`, add E2E `HeliosDB-Proxy` runtime integration test & signed `.tar.gz` artefact |
| **M2** | `llm-guardrail` | ABI + SQL safety rules implemented (`pre_query`) | Migrate to `helios-plugin-sdk` `#[plugin_hook]`, add extended-protocol SQL coverage & signed `.tar.gz` E2E CI test |
| **M3** | `pgvector-router` | ABI routing heuristic implemented (`route`) | Migrate to `helios-plugin-sdk` `#[plugin_hook]`, validate `RouteResult::Node` against live `HeliosDB-Proxy` replica topology |
| **M4** | `audit-chain` | SHA-256 hash-chain observer implemented (`post_query`) | Migrate to `helios-plugin-sdk` `#[plugin_hook]`, add persistent external sink / ring-buffer compaction milestone |
| **M5** | `residency-router` | Region-claim `RouteResult::Node`/`Block` implemented (`route`) | Migrate to `helios-plugin-sdk` `#[plugin_hook]`, validate end-to-end with JWT `helios.region` claims in `HeliosDB-Proxy` |
