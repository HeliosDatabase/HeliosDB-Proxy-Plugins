//! Data-residency routing plugin.
//!
//! Routes queries strictly to nodes within the user's or tenant's required
//! data-residency region and returns `RouteResult::Block` on disallowed
//! cross-region access (user-vs-tenant conflict, target-region mismatch,
//! missing required claim, or absent in-region replica when `enforce` is true).
//!
//! KV layout (per-plugin namespace `helios-plugin-residency-router`):
//! - `region_map`           -> JSON `Vec<(String, String)>` (`region -> node`)
//! - `region_pools`         -> optional JSON `Vec<(String, Vec<String>)>` (`region -> nodes`)
//! - `tenant_regions`       -> optional JSON `Vec<(String, String)>` (`tenant_id -> region`)
//! - `allowed_cross_region` -> optional JSON `Vec<(String, Vec<String>)>` allowlist
//! - `unhealthy_nodes`      -> optional JSON `Vec<String>` excluded from pool selection
//! - `enforce`              -> JSON `bool` (block on violations / missing replicas)
//! - `require_region`       -> optional JSON `bool` (when `enforce`, block requests with no region)

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use helios_plugin_sdk::{kv_read, plugin_exports, plugin_hook, QueryContext, RouteResult};

plugin_exports!();

#[derive(Debug, PartialEq, Eq)]
pub enum ResidencyDecision {
    /// Route to the named node tagged with the user's region.
    Node(String),
    /// Block — user's region has no in-region replica configured and
    /// the policy forbids cross-region reads.
    Block(&'static str),
    /// No region requirement; let default routing apply.
    NoRequirement,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResidencyConfig {
    /// (region, node_name) pairs.
    pub region_map: Vec<(String, String)>,
    /// Optional multi-node pools per region.
    #[serde(default)]
    pub region_pools: Vec<(String, Vec<String>)>,
    /// Optional tenant -> pinned residency region map.
    #[serde(default)]
    pub tenant_regions: Vec<(String, String)>,
    /// Optional explicit allowlist: source region -> permitted peer regions.
    #[serde(default)]
    pub allowed_cross_region: Vec<(String, Vec<String>)>,
    /// Nodes temporarily excluded from selection.
    #[serde(default)]
    pub unhealthy_nodes: Vec<String>,
    /// When true, block disallowed cross-region access and regions with no replica.
    pub enforce: bool,
    /// When true (with `enforce`), requests lacking both user and tenant region are blocked.
    #[serde(default)]
    pub require_region: bool,
}

/// Normalize a region label (`" EU-West "` -> `"eu-west"`).
pub fn normalize_region(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

/// Backward-compatible pure decision helper.
pub fn decide(user_region: Option<&str>, cfg: &ResidencyConfig) -> ResidencyDecision {
    let Some(region) = user_region.and_then(normalize_region) else {
        return ResidencyDecision::NoRequirement;
    };

    if let Some((_, node)) = cfg
        .region_map
        .iter()
        .find(|(r, _)| normalize_region(r).as_deref() == Some(region.as_str()))
    {
        return ResidencyDecision::Node(node.clone());
    }

    if cfg.enforce {
        ResidencyDecision::Block("no in-region replica for user")
    } else {
        ResidencyDecision::NoRequirement
    }
}

/// Full context-aware residency routing decision supporting tenant pins,
/// multi-node pools, explicit cross-region allowlists, and target-node checks.
pub fn decide_route(ctx: &QueryContext, cfg: &ResidencyConfig) -> RouteResult {
    let attrs = &ctx.hook_context.attributes;
    let user_region = attrs
        .get("helios.region")
        .or_else(|| attrs.get("tenant_region"))
        .and_then(|s| normalize_region(s));
    let tenant_id = attrs
        .get("tenant_id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let tenant_region = tenant_id.and_then(|tid| {
        cfg.tenant_regions
            .iter()
            .find(|(t, _)| t.trim() == tid)
            .and_then(|(_, r)| normalize_region(r))
    });

    if let (Some(u), Some(t)) = (&user_region, &tenant_region) {
        if u != t && !cross_region_allowed(cfg, t, u) {
            return if cfg.enforce {
                RouteResult::Block {
                    reason: format!(
                        "residency-router: cross-region access denied: user region '{}' conflicts with tenant '{}' residency '{}'",
                        u,
                        tenant_id.unwrap_or("unknown"),
                        t
                    ),
                }
            } else {
                RouteResult::Default
            };
        }
    }

    let effective_region = match (user_region.as_deref(), tenant_region.as_deref()) {
        (Some(u), _) => Some(u),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    };

    let Some(region) = effective_region else {
        return if cfg.enforce && cfg.require_region {
            RouteResult::Block {
                reason: "residency-router: missing required residency region claim".into(),
            }
        } else {
            RouteResult::Default
        };
    };

    let requested_target_region = attrs
        .get("helios.target_region")
        .and_then(|s| normalize_region(s))
        .or_else(|| {
            attrs
                .get("helios.target_node")
                .and_then(|n| region_for_node(cfg, n.trim()))
        });

    let seed = if !ctx.hook_context.request_id.is_empty() {
        ctx.hook_context.request_id.as_bytes()
    } else {
        ctx.query.as_bytes()
    };

    if let Some(target_reg) = requested_target_region {
        if target_reg != region && !cross_region_allowed(cfg, region, &target_reg) {
            return if cfg.enforce {
                RouteResult::Block {
                    reason: format!(
                        "residency-router: cross-region access denied: target region '{}' disallowed for residency region '{}'",
                        target_reg, region
                    ),
                }
            } else {
                RouteResult::Default
            };
        }
        if let Some(node) = select_node_for_region(cfg, &target_reg, seed) {
            return RouteResult::Node { target: node };
        }
    }

    if let Some(node) = select_node_for_region(cfg, region, seed) {
        return RouteResult::Node { target: node };
    }

    if let Some((_, fallbacks)) = cfg
        .allowed_cross_region
        .iter()
        .find(|(src, _)| normalize_region(src).as_deref() == Some(region))
    {
        for peer in fallbacks {
            if let Some(peer_norm) = normalize_region(peer) {
                if let Some(node) = select_node_for_region(cfg, &peer_norm, seed) {
                    return RouteResult::Node { target: node };
                }
            }
        }
    }

    if cfg.enforce {
        RouteResult::Block {
            reason: format!("no in-region replica for user (region '{}')", region),
        }
    } else {
        RouteResult::Default
    }
}

fn cross_region_allowed(cfg: &ResidencyConfig, source: &str, target: &str) -> bool {
    cfg.allowed_cross_region.iter().any(|(src, peers)| {
        normalize_region(src).as_deref() == Some(source)
            && peers
                .iter()
                .any(|p| normalize_region(p).as_deref() == Some(target))
    })
}

fn region_for_node(cfg: &ResidencyConfig, node: &str) -> Option<String> {
    if let Some((reg, _)) = cfg.region_map.iter().find(|(_, n)| n.trim() == node) {
        return normalize_region(reg);
    }
    for (reg, nodes) in &cfg.region_pools {
        if nodes.iter().any(|n| n.trim() == node) {
            return normalize_region(reg);
        }
    }
    None
}

fn select_node_for_region(cfg: &ResidencyConfig, region: &str, seed: &[u8]) -> Option<String> {
    let mut nodes: Vec<String> = Vec::new();
    if let Some((_, pool)) = cfg
        .region_pools
        .iter()
        .find(|(r, _)| normalize_region(r).as_deref() == Some(region))
    {
        for n in pool {
            let trimmed = n.trim();
            if !trimmed.is_empty() && !cfg.unhealthy_nodes.iter().any(|u| u.trim() == trimmed) {
                nodes.push(trimmed.to_string());
            }
        }
    }
    if nodes.is_empty() {
        if let Some((_, node)) = cfg
            .region_map
            .iter()
            .find(|(r, _)| normalize_region(r).as_deref() == Some(region))
        {
            let trimmed = node.trim();
            if !trimmed.is_empty() && !cfg.unhealthy_nodes.iter().any(|u| u.trim() == trimmed) {
                nodes.push(trimmed.to_string());
            }
        }
    }
    if nodes.is_empty() {
        None
    } else {
        let idx = (fnv1a64(seed) as usize) % nodes.len();
        Some(nodes[idx].clone())
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn load_config() -> ResidencyConfig {
    let region_map: Vec<(String, String)> = kv_read(b"region_map")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let region_pools: Vec<(String, Vec<String>)> = kv_read(b"region_pools")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let tenant_regions: Vec<(String, String)> = kv_read(b"tenant_regions")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let allowed_cross_region: Vec<(String, Vec<String>)> = kv_read(b"allowed_cross_region")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let unhealthy_nodes: Vec<String> = kv_read(b"unhealthy_nodes")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let enforce: bool = kv_read(b"enforce")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(false);
    let require_region: bool = kv_read(b"require_region")
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(false);
    ResidencyConfig {
        region_map,
        region_pools,
        tenant_regions,
        allowed_cross_region,
        unhealthy_nodes,
        enforce,
        require_region,
    }
}

#[plugin_hook]
pub fn route(ctx: QueryContext) -> RouteResult {
    let cfg = load_config();
    decide_route(&ctx, &cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(enforce: bool) -> ResidencyConfig {
        ResidencyConfig {
            region_map: alloc::vec![
                ("eu-west".into(), "pg-eu.svc".into()),
                ("us-east".into(), "pg-us.svc".into()),
            ],
            enforce,
            ..Default::default()
        }
    }

    #[test]
    fn routes_to_in_region_replica() {
        assert_eq!(
            decide(Some("eu-west"), &cfg(true)),
            ResidencyDecision::Node("pg-eu.svc".into())
        );
        assert_eq!(
            decide(Some(" US-East "), &cfg(true)),
            ResidencyDecision::Node("pg-us.svc".into())
        );
    }

    #[test]
    fn blocks_when_no_replica_and_enforced() {
        assert_eq!(
            decide(Some("ap-south"), &cfg(true)),
            ResidencyDecision::Block("no in-region replica for user")
        );
    }

    #[test]
    fn permits_when_no_replica_and_not_enforced() {
        assert_eq!(
            decide(Some("ap-south"), &cfg(false)),
            ResidencyDecision::NoRequirement
        );
    }

    #[test]
    fn no_user_region_means_no_requirement() {
        assert_eq!(decide(None, &cfg(true)), ResidencyDecision::NoRequirement);
        assert_eq!(
            decide(Some(""), &cfg(true)),
            ResidencyDecision::NoRequirement
        );
    }

    #[test]
    fn blocks_cross_region_user_vs_tenant_conflict() {
        let mut c = cfg(true);
        c.tenant_regions = alloc::vec![("acme-eu".into(), "eu-west".into())];
        let mut ctx = QueryContext::default();
        ctx.hook_context
            .attributes
            .insert("tenant_id".into(), "acme-eu".into());
        ctx.hook_context
            .attributes
            .insert("helios.region".into(), "us-east".into());
        match decide_route(&ctx, &c) {
            RouteResult::Block { reason } => {
                assert!(reason.contains("cross-region"), "{reason}");
                assert!(reason.contains("acme-eu"), "{reason}");
            }
            other => panic!("expected Block, got {:?}", other),
        }
    }

    #[test]
    fn blocks_disallowed_target_node_and_allows_allowlisted_peer() {
        let mut c = cfg(true);
        c.region_pools = alloc::vec![(
            "eu-central".into(),
            alloc::vec!["pg-eu-c1.svc".into(), "pg-eu-c2.svc".into()],
        )];
        c.unhealthy_nodes = alloc::vec!["pg-eu-c1.svc".into()];

        let mut ctx = QueryContext::default();
        ctx.hook_context
            .attributes
            .insert("helios.region".into(), "eu-west".into());
        ctx.hook_context
            .attributes
            .insert("helios.target_node".into(), "pg-us.svc".into());
        assert!(matches!(decide_route(&ctx, &c), RouteResult::Block { .. }));

        // Allowlist eu-west -> eu-central fallback
        c.allowed_cross_region = alloc::vec![("eu-west".into(), alloc::vec!["eu-central".into()])];
        ctx.hook_context
            .attributes
            .insert("helios.target_region".into(), "eu-central".into());
        match decide_route(&ctx, &c) {
            RouteResult::Node { target } => assert_eq!(target, "pg-eu-c2.svc"),
            other => panic!("expected Node(pg-eu-c2.svc), got {:?}", other),
        }
    }

    #[test]
    fn require_region_blocks_missing_claim() {
        let mut c = cfg(true);
        c.require_region = true;
        let ctx = QueryContext::default();
        assert!(matches!(decide_route(&ctx, &c), RouteResult::Block { .. }));
    }

    #[test]
    fn sdk_shim_signature_matches_abi() {
        let _route: extern "C" fn(i32, i32) -> i64 = __helios_hook_export_route::route;
        assert_eq!(_route(0, 0), 0);
        assert_eq!(helios_abi_version(), helios_plugin_sdk::ABI_VERSION);
    }
}
