# `heliosdb-proxy-plugins` — first-party WASM plugin registry

Plugins for [HeliosProxy](https://github.com/HeliosDatabase/HeliosDB-Proxy)
shipped as signed WebAssembly (`wasm32-unknown-unknown`) modules and packed
`.tar.gz` artefacts (`helios-plugin` CLI). Licensed under Apache-2.0.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `abi/` (`helios-plugin-abi`) | Low-level bump allocator, packed `i64` marshalling, host KV/crypto imports, and wire types |
| `sdk/` (`helios-plugin-sdk`) | High-level plugin SDK with `plugin_exports!()`, `ABI_VERSION` negotiation, and `#[plugin_hook]` |
| `sdk-macros/` (`helios-plugin-macros`) | Proc-macro crate implementing `#[plugin_hook]` |
| `cli/` (`helios-plugin`) | Host CLI to `pubkey`, `sign`, `pack`, `inspect`, and `verify` Ed25519-signed `.tar.gz` plugin artefacts |

## Bundles (All 8 Plugins on `helios-plugin-sdk`)

| Bundle | Plugins | Purpose |
|---|---|---|
| **Cost** | `cost-governor` | Per-tenant query-cost budgets, runaway-query auto-kill, KV usage tracking |
| **Compliance** | `column-mask`, `audit-chain`, `residency-router` | Per-role column masking (`Rewrite`), SHA-256 hash-chained audit log with ring-buffer compaction, region/tenant residency routing with cross-region `Block` |
| **AI/RAG** | `ai-classifier`, `token-budget`, `llm-guardrail`, `pgvector-router` | Tag LLM-generated DB traffic, enforce rolling per-tenant & per-agent/model token budgets with per-request KV cleanup, block prompt-injection/secrets/destructive SQL & redact PII (`Rewrite`), route read-only vector similarity queries to healthy replica pools |

## Building, Testing & Signing

```sh
# Install the WASM target.
rustup target add wasm32-unknown-unknown

# Run host unit tests (SDK, macro, CLI, and all 8 plugins).
cargo test --workspace

# Build every plugin in the workspace to wasm32-unknown-unknown.
cargo build --release --target wasm32-unknown-unknown

# Derive a .pub key, sign, pack, and verify an OCI-style plugin artefact:
cargo run -p helios-plugin -- pubkey --key dev.key --out trust/dev.pub
cargo run -p helios-plugin -- sign --wasm target/wasm32-unknown-unknown/release/helios_plugin_cost_governor.wasm --key dev.key --out cost-governor.sig
cargo run -p helios-plugin -- pack --wasm target/wasm32-unknown-unknown/release/helios_plugin_cost_governor.wasm --name helios-plugin-cost-governor --version 0.1.0 --hooks pre_query,post_query --sig cost-governor.sig --out cost-governor.tar.gz
cargo run -p helios-plugin -- verify cost-governor.tar.gz --trust-root trust
```

## Authoring with `helios-plugin-sdk`

```rust
use helios_plugin_sdk::{plugin_exports, plugin_hook, PreQueryResult, QueryContext};

plugin_exports!();

#[plugin_hook]
pub fn pre_query(ctx: QueryContext) -> PreQueryResult {
    PreQueryResult::Continue
}
```

HeliosProxy hosts compiled `.wasm` and `.tar.gz` modules in `wasmtime`
(`Proxy/src/plugins/runtime.rs::call_hook`) with Ed25519 trust-root
verification, memory bounds, and fuel/epoch limits. See [ROADMAP.md](ROADMAP.md)
for the shipped Tier 1 & Tier 2 plugin milestones and remaining host-import
follow-ups (`audit-chain` durable external sinks and cross-plugin request
metadata).
