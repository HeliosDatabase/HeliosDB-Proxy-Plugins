# HeliosDB-Proxy-Plugins Roadmap

## Tier 1 — SDK & Reference WASM Plugins (Shipped)

- **`helios-plugin-sdk` + `helios-plugin-macros` (`sdk/`, `sdk-macros/`):** `#[plugin_hook]` attribute macro replacing raw `extern "C"` packed-`i64` ABI boilerplate, `plugin_exports!()` macro, and `ABI_VERSION` major.minor negotiation (`helios_abi_version()`).
- **Reference Plugins (SDK-wired, `wasm32-unknown-unknown`, Ed25519-signed & `HeliosDB-Proxy`-verified):**
  1. `cost-governor` — per-tenant query cost budgets (`pre_query` + `post_query`) over host KV.
  2. `column-mask` — role-aware SQL column masking via `PreQueryResult::Rewrite`.
  3. `ai-classifier` — heuristic/attribute LLM traffic classifier writing `req:<id>:*` KV tags.

## Tier 2 — Hardened Bundle Plugins (Shipped)

All five remaining first-party plugins are migrated to `helios-plugin-sdk` (`#[plugin_hook]` + `plugin_exports!()`), compiled to `wasm32-unknown-unknown` (`--release`), Ed25519 signed/packed/verified with `helios-plugin`, and verified end-to-end against `HeliosDB-Proxy` (`PluginLoader` + `TrustRoot` + `WasmPluginRuntime`).

| Milestone | Plugin | Status | Key Capabilities |
|---|---|---|---|
| **M1** | `token-budget` | Shipped & E2E-verified | Per-tenant and per-`(agent_id, model_id)` token estimation, rolling 1-minute/daily budget windows (`helios.unix_secs`), projected-overrun `Block` with structured rate-limit header/error metadata, and per-request `req:<id>:est` KV cleanup on `post_query` |
| **M2** | `llm-guardrail` | Shipped & E2E-verified | Comment/string-aware SQL inspection, stacked-query and tautology-WHERE rejection, prompt-injection and secret/API-key blocking, default PII redaction via `PreQueryResult::Rewrite` (SSN, Luhn cards, email; configurable `pii_mode` & `auto_limit_default`), and `Allow` on safe/untagged traffic |
| **M3** | `pgvector-router` | Shipped & E2E-verified | Read-only pgvector similarity detection (`<->`, `<#>`, `<=>`, `<+>`, `<~>`, `<%>`, distance helper functions) ignoring comments/literals and writes, operator-specific and healthy replica-pool routing via deterministic FNV-1a selection |
| **M4** | `audit-chain` | Shipped & E2E-verified | Real SHA-256 hash chaining on both `wasm32` (`env.sha256_hex`) and host targets (`sha2`), anchor-aware `verify_chain_from` (detecting tampering, sequence gaps, and anchor mismatches), and bounded KV ring-buffer compaction (`max_records`, `head_seq`, `anchor_hash`) |
| **M5** | `residency-router` | Shipped & E2E-verified | Case-insensitive region & tenant-pin data-residency routing, healthy regional pool selection, explicit cross-region allowlist, and `RouteResult::Block` on user/tenant conflicts, disallowed targets, missing required claims, or missing replicas |

## Future Runtime Follow-Ups (Host Imports in `HeliosDB-Proxy`)

- **Durable external audit sink (`audit-chain`):** Flushing hash-chained records to S3/GCS/HTTP or an RFC-3161 TSA awaits a host sink import in `HeliosDB-Proxy` (current KV retention uses bounded ring-buffer compaction).
- **Cross-plugin request metadata channel (`ai-classifier` -> `token-budget` / `llm-guardrail`):** `HeliosDB-Proxy` currently isolates KV strictly per plugin namespace, so `ai-classifier` tags cannot be read or expired directly by sibling plugins; `token-budget` cleans up its own `req:<id>:est` keys in `post_query`.
- **Wall-clock / structured HTTP header imports:** `token-budget` and `audit-chain` consume optional `helios.unix_secs` / `helios.timestamp` request attributes and emit structured rate-limit metadata in `PreQueryResult::Block.reason` until dedicated host imports exist.
