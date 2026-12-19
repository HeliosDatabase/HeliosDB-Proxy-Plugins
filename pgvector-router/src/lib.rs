//! pgvector routing plugin.
//!
//! Detects read-only pgvector similarity queries (distance operators `<->`,
//! `<#>`, `<=>`, `<+>`, `<~>`, `<%>` or pgvector distance helper functions in
//! `ORDER BY`, after stripping SQL comments and string literals) and routes
//! them deterministically to a healthy node in a vector-capable replica pool.
//!
//! Node / pool resolution precedence:
//! 1. KV `config.operator_pools` matching the detected vector operator.
//! 2. Request attribute `helios.vector_nodes` (comma-separated pool list).
//! 3. KV `vector_pool` JSON array (or `config.pool`).
//! 4. Request attribute `helios.vector_node` (single node).
//!
//! Unhealthy nodes listed in KV `config.unhealthy_nodes` or attribute
//! `helios.vector_unhealthy` are excluded before deterministic FNV-1a selection.
//! Write statements (`INSERT`, `UPDATE`, `DELETE`, DDL) always stay on
//! `RouteResult::Default`.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use helios_plugin_sdk::{kv_read, plugin_exports, plugin_hook, QueryContext, RouteResult};

plugin_exports!();

const VECTOR_OPERATORS: &[(&str, VectorOp)] = &[
    ("<->", VectorOp::L2),
    ("<#>", VectorOp::InnerProduct),
    ("<=>", VectorOp::Cosine),
    ("<+>", VectorOp::L1),
    ("<~>", VectorOp::Hamming),
    ("<%>", VectorOp::Jaccard),
];

const VECTOR_FUNCTIONS: &[&str] = &[
    "l2_distance(",
    "cosine_distance(",
    "inner_product(",
    "l1_distance(",
    "hamming_distance(",
    "jaccard_distance(",
];

const WRITE_VERBS: &[&str] = &[
    "insert", "update", "delete", "create", "alter", "drop", "truncate", "copy", "grant", "revoke",
    "merge",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VectorOp {
    L2,
    InnerProduct,
    Cosine,
    L1,
    Hamming,
    Jaccard,
    Function,
}

impl VectorOp {
    pub fn key(self) -> &'static str {
        match self {
            VectorOp::L2 => "l2",
            VectorOp::InnerProduct => "inner_product",
            VectorOp::Cosine => "cosine",
            VectorOp::L1 => "l1",
            VectorOp::Hamming => "hamming",
            VectorOp::Jaccard => "jaccard",
            VectorOp::Function => "function",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VectorRoute {
    /// Use the proxy's default routing.
    Default,
    /// Send to the named vector node (or topology tag).
    Node(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VectorRouterConfig {
    #[serde(default)]
    pub pool: Vec<String>,
    #[serde(default)]
    pub operator_pools: Vec<(String, Vec<String>)>,
    #[serde(default)]
    pub unhealthy_nodes: Vec<String>,
}

/// Detect whether `sql` is a read-only pgvector top-K query and return the operator kind.
pub fn detect_vector_op(sql: &str) -> Option<VectorOp> {
    let stripped = strip_comments_and_mask_strings(sql);
    let lower = stripped.to_lowercase();
    let trimmed = lower.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    let first_word = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if WRITE_VERBS.contains(&first_word) {
        return None;
    }

    let order_clause = extract_order_by_clause(&lower)?;
    for (op, kind) in VECTOR_OPERATORS {
        if order_clause.contains(op) {
            return Some(*kind);
        }
    }
    if VECTOR_FUNCTIONS.iter().any(|f| order_clause.contains(f)) {
        return Some(VectorOp::Function);
    }
    None
}

/// Pure single-node classifier — preserved for backwards compatibility.
pub fn classify(sql: &str, vector_node: Option<&str>) -> VectorRoute {
    if detect_vector_op(sql).is_none() {
        return VectorRoute::Default;
    }
    match vector_node {
        Some(n) if !n.trim().is_empty() => VectorRoute::Node(n.trim().to_string()),
        _ => VectorRoute::Default,
    }
}

/// Route a query context against optional replica-pool configuration.
pub fn route_with_config(ctx: &QueryContext, cfg: &VectorRouterConfig) -> VectorRoute {
    let Some(op) = detect_vector_op(&ctx.query) else {
        return VectorRoute::Default;
    };

    let candidates = candidate_pool(ctx, cfg, op);
    let unhealthy = unhealthy_set(ctx, cfg);
    let healthy: Vec<String> = candidates
        .into_iter()
        .filter(|n| !n.is_empty() && !unhealthy.iter().any(|u| u == n))
        .collect();

    if healthy.is_empty() {
        return VectorRoute::Default;
    }

    let seed = if !ctx.hook_context.request_id.is_empty() {
        ctx.hook_context.request_id.as_bytes()
    } else {
        ctx.query.as_bytes()
    };
    let idx = (fnv1a64(seed) as usize) % healthy.len();
    VectorRoute::Node(healthy[idx].clone())
}

fn candidate_pool(ctx: &QueryContext, cfg: &VectorRouterConfig, op: VectorOp) -> Vec<String> {
    if let Some((_, op_pool)) = cfg
        .operator_pools
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case(op.key()) && !v.is_empty())
    {
        return normalize_nodes(op_pool);
    }
    if let Some(raw) = ctx.hook_context.attributes.get("helios.vector_nodes") {
        let parsed: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if !cfg.pool.is_empty() {
        return normalize_nodes(&cfg.pool);
    }
    if let Some(single) = ctx.hook_context.attributes.get("helios.vector_node") {
        let trimmed = single.trim();
        if !trimmed.is_empty() {
            return alloc::vec![trimmed.to_string()];
        }
    }
    Vec::new()
}

fn unhealthy_set(ctx: &QueryContext, cfg: &VectorRouterConfig) -> Vec<String> {
    let mut out = normalize_nodes(&cfg.unhealthy_nodes);
    if let Some(raw) = ctx.hook_context.attributes.get("helios.vector_unhealthy") {
        for n in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !out.iter().any(|existing| existing == n) {
                out.push(n.to_string());
            }
        }
    }
    out
}

fn normalize_nodes(nodes: &[String]) -> Vec<String> {
    nodes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn extract_order_by_clause(lower: &str) -> Option<&str> {
    let bytes = lower.as_bytes();
    let mut i = 0;
    let mut last_order_by: Option<usize> = None;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"order"
            && (i == 0 || !is_word_byte(bytes[i - 1]))
            && bytes.get(i + 5).map(|b| !is_word_byte(*b)).unwrap_or(false)
        {
            let mut j = i + 5;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes[j..].starts_with(b"by")
                && bytes.get(j + 2).map(|b| !is_word_byte(*b)).unwrap_or(true)
            {
                last_order_by = Some(j + 2);
            }
        }
        i += 1;
    }
    let start = last_order_by?;
    let rest = &lower[start..];
    let end = find_clause_end(rest);
    Some(&rest[..end])
}

fn find_clause_end(clause: &str) -> usize {
    let bytes = clause.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b';' {
            return i;
        }
        let pre_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        if pre_ok {
            for kw in [
                b"limit".as_slice(),
                b"offset".as_slice(),
                b"fetch".as_slice(),
            ] {
                if bytes[i..].starts_with(kw)
                    && bytes
                        .get(i + kw.len())
                        .map(|b| !is_word_byte(*b))
                        .unwrap_or(true)
                {
                    return i;
                }
            }
        }
        i += 1;
    }
    clause.len()
}

fn strip_comments_and_mask_strings(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            out.push(' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(' ');
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            out.push_str("''");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn load_config() -> VectorRouterConfig {
    let mut cfg: VectorRouterConfig = kv_read(b"config")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if cfg.pool.is_empty() {
        if let Some(pool) =
            kv_read(b"vector_pool").and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
        {
            cfg.pool = pool;
        }
    }
    cfg
}

#[plugin_hook]
pub fn route(ctx: QueryContext) -> RouteResult {
    let cfg = load_config();
    match route_with_config(&ctx, &cfg) {
        VectorRoute::Default => RouteResult::Default,
        VectorRoute::Node(target) => RouteResult::Node { target },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cosine_similarity_routes_to_vector() {
        let sql = "SELECT id FROM docs ORDER BY embedding <=> $1 LIMIT 5";
        assert_eq!(detect_vector_op(sql), Some(VectorOp::Cosine));
        assert_eq!(
            classify(sql, Some("vector-replica-1")),
            VectorRoute::Node("vector-replica-1".into())
        );
    }

    #[test]
    fn l2_inner_product_and_pgvector_07_operators_route() {
        assert_eq!(
            detect_vector_op("SELECT * FROM articles ORDER BY embedding <-> '[1,2,3]' LIMIT 10"),
            Some(VectorOp::L2)
        );
        assert_eq!(
            detect_vector_op("SELECT * FROM articles ORDER BY embedding <#> $1 LIMIT 10"),
            Some(VectorOp::InnerProduct)
        );
        assert_eq!(
            detect_vector_op("SELECT * FROM articles ORDER BY embedding <+> $1 LIMIT 10"),
            Some(VectorOp::L1)
        );
        assert_eq!(
            detect_vector_op("SELECT * FROM articles ORDER BY bits <~> $1 LIMIT 10"),
            Some(VectorOp::Hamming)
        );
        assert_eq!(
            detect_vector_op("SELECT * FROM articles ORDER BY bits <%> $1 LIMIT 10"),
            Some(VectorOp::Jaccard)
        );
        assert_eq!(
            detect_vector_op("SELECT * FROM docs ORDER BY cosine_distance(e, $1) LIMIT 5"),
            Some(VectorOp::Function)
        );
    }

    #[test]
    fn no_order_by_returns_default() {
        let sql = "SELECT id FROM t WHERE embedding <=> $1 < 0.5";
        assert_eq!(classify(sql, Some("vec")), VectorRoute::Default);
    }

    #[test]
    fn operators_inside_comments_or_literals_are_ignored() {
        let sql = "SELECT 'order by embedding <=> $1' /* ORDER BY e <-> $1 */ FROM t ORDER BY id";
        assert_eq!(detect_vector_op(sql), None);
        assert_eq!(classify(sql, Some("vec")), VectorRoute::Default);
    }

    #[test]
    fn write_queries_never_route_to_vector_replica() {
        let sql =
            "DELETE FROM docs WHERE id IN (SELECT id FROM docs ORDER BY embedding <=> $1 LIMIT 10)";
        assert_eq!(detect_vector_op(sql), None);
        assert_eq!(classify(sql, Some("vec")), VectorRoute::Default);
    }

    #[test]
    fn no_operator_returns_default() {
        assert_eq!(
            classify("SELECT * FROM t", Some("vec")),
            VectorRoute::Default
        );
    }

    #[test]
    fn no_or_empty_vector_node_falls_back_to_default() {
        let sql = "SELECT id FROM docs ORDER BY embedding <=> $1 LIMIT 5";
        assert_eq!(classify(sql, None), VectorRoute::Default);
        assert_eq!(classify(sql, Some("")), VectorRoute::Default);
    }

    #[test]
    fn pool_selection_is_deterministic_and_skips_unhealthy_nodes() {
        let mut ctx = QueryContext::default();
        ctx.query = "SELECT id FROM docs ORDER BY embedding <=> $1 LIMIT 5".into();
        ctx.hook_context.request_id = "req-42".into();
        let cfg = VectorRouterConfig {
            pool: alloc::vec!["vec-a".into(), "vec-b".into(), "vec-c".into()],
            operator_pools: Vec::new(),
            unhealthy_nodes: alloc::vec!["vec-a".into(), "vec-c".into()],
        };
        assert_eq!(
            route_with_config(&ctx, &cfg),
            VectorRoute::Node("vec-b".into())
        );

        let all_unhealthy = VectorRouterConfig {
            pool: alloc::vec!["vec-a".into()],
            operator_pools: Vec::new(),
            unhealthy_nodes: alloc::vec!["vec-a".into()],
        };
        assert_eq!(
            route_with_config(&ctx, &all_unhealthy),
            VectorRoute::Default
        );
    }

    #[test]
    fn operator_specific_pool_overrides_default_pool() {
        let mut ctx = QueryContext::default();
        ctx.query = "SELECT id FROM docs ORDER BY embedding <=> $1 LIMIT 5".into();
        let cfg = VectorRouterConfig {
            pool: alloc::vec!["vec-general".into()],
            operator_pools: alloc::vec![("cosine".into(), alloc::vec!["vec-cosine-1".into()])],
            unhealthy_nodes: Vec::new(),
        };
        assert_eq!(
            route_with_config(&ctx, &cfg),
            VectorRoute::Node("vec-cosine-1".into())
        );
    }

    #[test]
    fn sdk_shim_signature_matches_abi() {
        let _route: extern "C" fn(i32, i32) -> i64 = __helios_hook_export_route::route;
        assert_eq!(_route(0, 0), 0);
        assert_eq!(helios_abi_version(), helios_plugin_sdk::ABI_VERSION);
    }
}
