# `heliosdb-proxy-plugins` — first-party WASM plugin registry

Plugins for [HeliosProxy](https://github.com/HeliosDatabase/HeliosDB-Proxy)
shipped as signed WebAssembly (`wasm32-unknown-unknown`) modules and packed
`.tar.gz` artefacts (`helios-plugin` CLI).

## Workspace Crates

| Crate | Purpose |
|---|---|
| `abi/` (`helios-plugin-abi`) | Low-level bump allocator, packed `i64` marshalling, host KV/crypto imports, and wire types |
| `sdk/` (`helios-plugin-sdk`) | High-level plugin SDK with `plugin_exports!()`, `ABI_VERSION` negotiation, and `#[plugin_hook]` |
| `sdk-macros/` (`helios-plugin-macros`) | Proc-macro crate implementing `#[plugin_hook]` |
| `cli/` (`helios-plugin`) | Host CLI to `sign`, `pack`, `inspect`, and `verify` Ed25519-signed `.tar.gz` plugin artefacts |

## Bundles

| Bundle | Plugins | Purpose |
|---|---|---|
| **Cost** | `cost-governor` | Per-tenant query-cost budgets, runaway-query auto-kill, KV usage tracking (`helios-plugin-sdk`) |
| **Compliance** | `column-mask`, `audit-chain`, `residency-router` | Per-role column masking (`helios-plugin-sdk`), SHA-256 hash-chained audit log, region routing |
| **AI/RAG** | `ai-classifier`, `token-budget`, `llm-guardrail`, `pgvector-router` | Tag LLM-generated DB traffic (`helios-plugin-sdk`), enforce per-agent budgets, reject dangerous patterns, route vector queries |

## Building & Signing

```sh
# Install the WASM target.
rustup target add wasm32-unknown-unknown

# Run host unit tests (SDK, macro, CLI, and all plugins).
cargo test --workspace

# Build every plugin in the workspace to wasm32-unknown-unknown.
cargo build --release --target wasm32-unknown-unknown

# Sign & pack an OCI-style plugin artefact:
cargo run -p helios-plugin -- sign --wasm target/wasm32-unknown-unknown/release/helios_plugin_cost_governor.wasm --key dev.key --out cost-governor.sig
cargo run -p helios-plugin -- pack --wasm target/wasm32-unknown-unknown/release/helios_plugin_cost_governor.wasm --name helios-plugin-cost-governor --version 0.1.0 --hooks pre_query,post_query --sig cost-governor.sig --out cost-governor.tar.gz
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
for the Tier 2 SDK migration milestones across the remaining five plugins.
