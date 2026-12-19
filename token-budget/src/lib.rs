//! Token-budget plugin.
//!
//! Gates AI-tagged and tenant-attributed traffic on rolling per-`(agent_id, model_id)`
//! and/or per-`tenant_id` token budgets stored in the host KV namespace
//! (`helios-plugin-token-budget`).
//!
//! KV layout:
//!
//! - `agent:<agent>:<model>:spend`  -> JSON of [`AgentSpend`]
//! - `agent:<agent>:<model>:budget` -> JSON of [`AgentBudget`]
//! - `tenant:<tenant>:spend`        -> JSON of [`AgentSpend`]
//! - `tenant:<tenant>:budget`       -> JSON of [`AgentBudget`]
//! - `req:<request_id>:est`         -> JSON of [`PendingEstimate`] (removed in `post_query`)
//!
//! Pre-query:
//! - Estimates prompt tokens from `helios.estimated_tokens` (if valid `u64`) or
//!   `ceil(query.len() / 4)`.
//! - Rolls 1-minute / 24-hour windows when `helios.unix_secs` (or `timestamp_secs`)
//!   is supplied by the host/client context.
//! - Rejects projected overruns with `PreQueryResult::Block` containing structured
//!   rate-limit header and error metadata.
//! - Records per-request `req:<id>:est` reservation when allowed.
//!
//! Post-query:
//! - Removes `req:<id>:est` via `kv_remove` so per-request KV keys do not accumulate.
//! - Updates rolling cost and token counters for every active scope.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use helios_plugin_sdk::{
    kv_read, kv_remove, kv_write, plugin_exports, plugin_hook, PostQueryEnvelope, PreQueryResult,
    QueryContext,
};

plugin_exports!();

const MINUTE_SECS: u64 = 60;
const DAY_SECS: u64 = 86_400;
const DEFAULT_COST_PER_TOKEN: f64 = 1e-3;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AgentSpend {
    pub minute: f64,
    pub day: f64,
    #[serde(default)]
    pub tokens_minute: u64,
    #[serde(default)]
    pub tokens_day: u64,
    #[serde(default)]
    pub minute_window_start: u64,
    #[serde(default)]
    pub day_window_start: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AgentBudget {
    pub minute: f64,
    pub day: f64,
    #[serde(default)]
    pub max_tokens_minute: u64,
    #[serde(default)]
    pub max_tokens_day: u64,
    #[serde(default)]
    pub cost_per_token: Option<f64>,
}

impl AgentBudget {
    fn effective_cost_per_token(&self) -> f64 {
        match self.cost_per_token {
            Some(rate) if rate.is_finite() && rate >= 0.0 => rate,
            _ => DEFAULT_COST_PER_TOKEN,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PendingEstimate {
    pub prompt_tokens: u64,
    pub estimated_cost: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BudgetDecision {
    Allow,
    Block {
        reason: String,
        retry_after_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum DetailedDecision {
    Allow {
        prompt_tokens: u64,
    },
    Block {
        scope: String,
        window: &'static str,
        used: f64,
        limit: f64,
        estimated: f64,
        estimated_tokens: u64,
        retry_after_secs: u64,
        reason: String,
    },
}

impl DetailedDecision {
    pub fn format_block_reason(&self) -> String {
        match self {
            DetailedDecision::Allow { .. } => String::new(),
            DetailedDecision::Block {
                scope,
                window,
                used,
                limit,
                estimated,
                estimated_tokens,
                retry_after_secs,
                reason,
            } => format!(
                "token-budget: {} [scope={} window={} used={:.2} limit={:.2} est={:.4} retry_after_secs={}] headers=[x-ratelimit-limit={:.2}, x-ratelimit-remaining=0.00, retry-after={}, x-helios-token-est={}]",
                reason,
                scope,
                window,
                used,
                limit,
                estimated,
                retry_after_secs,
                limit,
                retry_after_secs,
                estimated_tokens,
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetScope {
    AgentModel { agent: String, model: String },
    Tenant { tenant: String },
}

impl BudgetScope {
    pub fn label(&self) -> String {
        match self {
            BudgetScope::AgentModel { agent, model } => format!("agent:{}:{}", agent, model),
            BudgetScope::Tenant { tenant } => format!("tenant:{}", tenant),
        }
    }

    pub fn spend_key(&self) -> Vec<u8> {
        format!("{}:spend", self.label()).into_bytes()
    }

    pub fn budget_key(&self) -> Vec<u8> {
        format!("{}:budget", self.label()).into_bytes()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenObservation {
    pub cost: f64,
    pub success: bool,
    pub estimated_tokens: u64,
    pub scopes_updated: u32,
}

/// Pure rolling-window rollover helper.
/// When `now_secs` is `None`, existing cumulative counters remain untouched.
pub fn roll_windows(spend: &mut AgentSpend, now_secs: Option<u64>) {
    let Some(now) = now_secs else {
        return;
    };
    if spend.minute_window_start == 0 {
        spend.minute_window_start = now;
    } else if now >= spend.minute_window_start.saturating_add(MINUTE_SECS) {
        spend.minute = 0.0;
        spend.tokens_minute = 0;
        spend.minute_window_start = now;
    }

    if spend.day_window_start == 0 {
        spend.day_window_start = now;
    } else if now >= spend.day_window_start.saturating_add(DAY_SECS) {
        spend.day = 0.0;
        spend.tokens_day = 0;
        spend.day_window_start = now;
    }
}

fn remaining_window_secs(window_start: u64, window_len: u64, now_secs: Option<u64>) -> u64 {
    match now_secs {
        Some(now) if window_start > 0 && now >= window_start => {
            let elapsed = now - window_start;
            if elapsed >= window_len {
                window_len
            } else {
                window_len - elapsed
            }
        }
        _ => window_len,
    }
}

/// Backward-compatible threshold check against current spend.
pub fn check(spend: &AgentSpend, budget: &AgentBudget) -> BudgetDecision {
    if budget.day > 0.0 && spend.day >= budget.day {
        return BudgetDecision::Block {
            reason: format!(
                "daily token budget exceeded ({:.2}/{:.2})",
                spend.day, budget.day
            ),
            retry_after_secs: DAY_SECS,
        };
    }
    if budget.max_tokens_day > 0 && spend.tokens_day >= budget.max_tokens_day {
        return BudgetDecision::Block {
            reason: format!(
                "daily token count exceeded ({}/{})",
                spend.tokens_day, budget.max_tokens_day
            ),
            retry_after_secs: DAY_SECS,
        };
    }
    if budget.minute > 0.0 && spend.minute >= budget.minute {
        return BudgetDecision::Block {
            reason: format!(
                "per-minute token budget exceeded ({:.2}/{:.2})",
                spend.minute, budget.minute
            ),
            retry_after_secs: MINUTE_SECS,
        };
    }
    if budget.max_tokens_minute > 0 && spend.tokens_minute >= budget.max_tokens_minute {
        return BudgetDecision::Block {
            reason: format!(
                "per-minute token count exceeded ({}/{})",
                spend.tokens_minute, budget.max_tokens_minute
            ),
            retry_after_secs: MINUTE_SECS,
        };
    }
    BudgetDecision::Allow
}

/// Evaluate a request with rolling-window reset and projected prompt cost/tokens.
pub fn check_with_estimate(
    scope: &str,
    spend: &AgentSpend,
    budget: &AgentBudget,
    prompt_tokens: u64,
    now_secs: Option<u64>,
) -> DetailedDecision {
    let mut rolled = spend.clone();
    roll_windows(&mut rolled, now_secs);

    let est_cost = sanitize_cost(prompt_tokens as f64 * budget.effective_cost_per_token());
    let day_retry = remaining_window_secs(rolled.day_window_start, DAY_SECS, now_secs);
    let min_retry = remaining_window_secs(rolled.minute_window_start, MINUTE_SECS, now_secs);

    if budget.day > 0.0 && (rolled.day >= budget.day || rolled.day + est_cost > budget.day) {
        return DetailedDecision::Block {
            scope: scope.to_string(),
            window: "day",
            used: rolled.day,
            limit: budget.day,
            estimated: est_cost,
            estimated_tokens: prompt_tokens,
            retry_after_secs: day_retry,
            reason: format!(
                "daily token budget exceeded ({:.2}+{:.4}/{:.2})",
                rolled.day, est_cost, budget.day
            ),
        };
    }
    if budget.max_tokens_day > 0
        && (rolled.tokens_day >= budget.max_tokens_day
            || rolled.tokens_day.saturating_add(prompt_tokens) > budget.max_tokens_day)
    {
        return DetailedDecision::Block {
            scope: scope.to_string(),
            window: "day_tokens",
            used: rolled.tokens_day as f64,
            limit: budget.max_tokens_day as f64,
            estimated: prompt_tokens as f64,
            estimated_tokens: prompt_tokens,
            retry_after_secs: day_retry,
            reason: format!(
                "daily token count exceeded ({}+{}/{})",
                rolled.tokens_day, prompt_tokens, budget.max_tokens_day
            ),
        };
    }
    if budget.minute > 0.0
        && (rolled.minute >= budget.minute || rolled.minute + est_cost > budget.minute)
    {
        return DetailedDecision::Block {
            scope: scope.to_string(),
            window: "minute",
            used: rolled.minute,
            limit: budget.minute,
            estimated: est_cost,
            estimated_tokens: prompt_tokens,
            retry_after_secs: min_retry,
            reason: format!(
                "per-minute token budget exceeded ({:.2}+{:.4}/{:.2})",
                rolled.minute, est_cost, budget.minute
            ),
        };
    }
    if budget.max_tokens_minute > 0
        && (rolled.tokens_minute >= budget.max_tokens_minute
            || rolled.tokens_minute.saturating_add(prompt_tokens) > budget.max_tokens_minute)
    {
        return DetailedDecision::Block {
            scope: scope.to_string(),
            window: "minute_tokens",
            used: rolled.tokens_minute as f64,
            limit: budget.max_tokens_minute as f64,
            estimated: prompt_tokens as f64,
            estimated_tokens: prompt_tokens,
            retry_after_secs: min_retry,
            reason: format!(
                "per-minute token count exceeded ({}+{}/{})",
                rolled.tokens_minute, prompt_tokens, budget.max_tokens_minute
            ),
        };
    }

    DetailedDecision::Allow { prompt_tokens }
}

fn sanitize_cost(cost: f64) -> f64 {
    if cost.is_finite() && cost > 0.0 {
        cost
    } else {
        0.0
    }
}

/// Deterministic ceil(bytes / 4) token estimator.
pub fn estimate_tokens(bytes: usize) -> u64 {
    (bytes as u64).saturating_add(3) / 4
}

/// Estimate prompt tokens from `helios.estimated_tokens` override or SQL byte length.
pub fn estimate_prompt_tokens(ctx: &QueryContext) -> u64 {
    if let Some(raw) = ctx.hook_context.attributes.get("helios.estimated_tokens") {
        if let Ok(parsed) = raw.trim().parse::<u64>() {
            return parsed;
        }
    }
    estimate_tokens(ctx.query.len())
}

/// Token-cost model:
///   tokens ≈ response_bytes / 4   (LLM response ≈ 4 bytes per token)
///   cost   = tokens × 1e-3
pub fn estimate_token_cost(response_bytes: u64) -> f64 {
    let tokens = (response_bytes as f64) / 4.0;
    tokens * DEFAULT_COST_PER_TOKEN
}

fn now_secs_from(ctx: &QueryContext) -> Option<u64> {
    ctx.hook_context
        .attributes
        .get("helios.unix_secs")
        .or_else(|| ctx.hook_context.attributes.get("timestamp_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn scopes_for(ctx: &QueryContext) -> Vec<BudgetScope> {
    let mut scopes = Vec::new();
    let attrs = &ctx.hook_context.attributes;
    if let (Some(agent), Some(model)) = (attrs.get("agent_id"), attrs.get("model_id")) {
        if !agent.trim().is_empty() && !model.trim().is_empty() {
            scopes.push(BudgetScope::AgentModel {
                agent: agent.trim().to_string(),
                model: model.trim().to_string(),
            });
        }
    }
    if let Some(tenant) = attrs.get("tenant_id") {
        if !tenant.trim().is_empty() {
            scopes.push(BudgetScope::Tenant {
                tenant: tenant.trim().to_string(),
            });
        }
    }
    scopes
}

#[cfg(test)]
fn key_spend(agent: &str, model: &str) -> Vec<u8> {
    format!("agent:{}:{}:spend", agent, model).into_bytes()
}

#[cfg(test)]
fn key_budget(agent: &str, model: &str) -> Vec<u8> {
    format!("agent:{}:{}:budget", agent, model).into_bytes()
}

#[cfg(test)]
fn key_tenant_spend(tenant: &str) -> Vec<u8> {
    format!("tenant:{}:spend", tenant).into_bytes()
}

#[cfg(test)]
fn key_tenant_budget(tenant: &str) -> Vec<u8> {
    format!("tenant:{}:budget", tenant).into_bytes()
}

fn key_req_est(request_id: &str) -> Vec<u8> {
    format!("req:{}:est", request_id).into_bytes()
}

pub fn decide_pre_query(ctx: &QueryContext) -> PreQueryResult {
    let scopes = scopes_for(ctx);
    if scopes.is_empty() {
        return PreQueryResult::Continue;
    }

    let prompt_tokens = estimate_prompt_tokens(ctx);
    let now_secs = now_secs_from(ctx);
    let mut matched_budget = false;
    let mut max_est_cost: f64 = 0.0;

    for scope in &scopes {
        let Some(budget) = kv_read(&scope.budget_key())
            .and_then(|b| serde_json::from_slice::<AgentBudget>(&b).ok())
        else {
            continue;
        };
        matched_budget = true;
        let est_cost = sanitize_cost(prompt_tokens as f64 * budget.effective_cost_per_token());
        if est_cost > max_est_cost {
            max_est_cost = est_cost;
        }
        let spend: AgentSpend = kv_read(&scope.spend_key())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let decision =
            check_with_estimate(&scope.label(), &spend, &budget, prompt_tokens, now_secs);
        if matches!(decision, DetailedDecision::Block { .. }) {
            return PreQueryResult::Block {
                reason: decision.format_block_reason(),
            };
        }
    }

    if matched_budget && !ctx.hook_context.request_id.is_empty() {
        let est = PendingEstimate {
            prompt_tokens,
            estimated_cost: max_est_cost,
        };
        if let Ok(bytes) = serde_json::to_vec(&est) {
            kv_write(&key_req_est(&ctx.hook_context.request_id), &bytes);
        }
    }

    PreQueryResult::Continue
}

pub fn observe_post_query(env: &PostQueryEnvelope) -> TokenObservation {
    let req_id = &env.query_context.hook_context.request_id;
    let prompt_tokens = if !req_id.is_empty() {
        let est_key = key_req_est(req_id);
        let stored = kv_read(&est_key)
            .and_then(|b| serde_json::from_slice::<PendingEstimate>(&b).ok())
            .map(|e| e.prompt_tokens);
        // Clean up per-request reservation key so KV stays bounded.
        kv_remove(&est_key);
        stored.unwrap_or_else(|| estimate_prompt_tokens(&env.query_context))
    } else {
        estimate_prompt_tokens(&env.query_context)
    };

    let response_tokens = estimate_tokens(env.outcome.response_bytes as usize);
    let total_tokens = prompt_tokens.saturating_add(response_tokens);
    let default_cost = estimate_token_cost(env.outcome.response_bytes);
    let now_secs = now_secs_from(&env.query_context);

    let mut scopes_updated = 0u32;
    let mut reported_cost = default_cost;

    for scope in scopes_for(&env.query_context) {
        let rate = kv_read(&scope.budget_key())
            .and_then(|b| serde_json::from_slice::<AgentBudget>(&b).ok())
            .map(|b| b.effective_cost_per_token())
            .unwrap_or(DEFAULT_COST_PER_TOKEN);
        let cost = sanitize_cost(total_tokens as f64 * rate);
        reported_cost = cost;

        let mut spend: AgentSpend = kv_read(&scope.spend_key())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        roll_windows(&mut spend, now_secs);
        spend.minute += cost;
        spend.day += cost;
        spend.tokens_minute = spend.tokens_minute.saturating_add(total_tokens);
        spend.tokens_day = spend.tokens_day.saturating_add(total_tokens);
        if let Ok(bytes) = serde_json::to_vec(&spend) {
            kv_write(&scope.spend_key(), &bytes);
            scopes_updated += 1;
        }
    }

    TokenObservation {
        cost: reported_cost,
        success: env.outcome.success,
        estimated_tokens: total_tokens,
        scopes_updated,
    }
}

// ---------------------------------------------------------------------------
// WASM exports via helios-plugin-sdk
// ---------------------------------------------------------------------------

#[plugin_hook]
pub fn pre_query(ctx: QueryContext) -> PreQueryResult {
    decide_pre_query(&ctx)
}

#[plugin_hook]
pub fn post_query(env: PostQueryEnvelope) -> TokenObservation {
    observe_post_query(&env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_under_budget() {
        let s = AgentSpend {
            minute: 0.5,
            day: 1.0,
            ..Default::default()
        };
        let b = AgentBudget {
            minute: 1.0,
            day: 10.0,
            ..Default::default()
        };
        assert!(matches!(check(&s, &b), BudgetDecision::Allow));
    }

    #[test]
    fn block_on_minute() {
        let s = AgentSpend {
            minute: 1.5,
            day: 0.5,
            ..Default::default()
        };
        let b = AgentBudget {
            minute: 1.0,
            day: 10.0,
            ..Default::default()
        };
        match check(&s, &b) {
            BudgetDecision::Block {
                retry_after_secs,
                reason,
            } => {
                assert_eq!(retry_after_secs, 60);
                assert!(reason.contains("minute"));
            }
            BudgetDecision::Allow => panic!("expected minute Block"),
        }
    }

    #[test]
    fn day_takes_precedence_over_minute() {
        let s = AgentSpend {
            minute: 5.0,
            day: 50.0,
            ..Default::default()
        };
        let b = AgentBudget {
            minute: 1.0,
            day: 10.0,
            ..Default::default()
        };
        match check(&s, &b) {
            BudgetDecision::Block {
                retry_after_secs,
                reason,
            } => {
                assert_eq!(retry_after_secs, 86_400);
                assert!(reason.contains("daily"));
            }
            BudgetDecision::Allow => panic!("expected daily Block"),
        }
    }

    #[test]
    fn untagged_query_is_passed_through() {
        let ctx = QueryContext::default();
        assert!(matches!(decide_pre_query(&ctx), PreQueryResult::Continue));
    }

    #[test]
    fn missing_budget_allows_tagged_query() {
        let mut ctx = QueryContext::default();
        ctx.hook_context
            .attributes
            .insert("agent_id".into(), "rag-bot".into());
        ctx.hook_context
            .attributes
            .insert("model_id".into(), "claude-opus-4-7".into());
        assert!(matches!(decide_pre_query(&ctx), PreQueryResult::Continue));
    }

    #[test]
    fn key_format_includes_agent_model_and_tenant() {
        assert_eq!(
            key_spend("rag-bot", "claude"),
            b"agent:rag-bot:claude:spend"
        );
        assert_eq!(
            key_budget("rag-bot", "claude"),
            b"agent:rag-bot:claude:budget"
        );
        assert_eq!(key_tenant_spend("acme"), b"tenant:acme:spend");
        assert_eq!(key_tenant_budget("acme"), b"tenant:acme:budget");
        assert_eq!(key_req_est("req-1"), b"req:req-1:est");
    }

    #[test]
    fn token_cost_at_4_bytes_per_token() {
        assert!((estimate_token_cost(4_000) - 1.0).abs() < 1e-9);
        assert!((estimate_token_cost(0) - 0.0).abs() < 1e-9);
        assert_eq!(estimate_tokens(0), 0);
        assert_eq!(estimate_tokens(1), 1);
        assert_eq!(estimate_tokens(4), 1);
        assert_eq!(estimate_tokens(5), 2);
    }

    #[test]
    fn rolling_window_resets_minute_and_day_independently() {
        let mut spend = AgentSpend {
            minute: 2.0,
            day: 5.0,
            tokens_minute: 2000,
            tokens_day: 5000,
            minute_window_start: 1_000,
            day_window_start: 1_000,
        };
        roll_windows(&mut spend, Some(1_061));
        assert_eq!(spend.minute, 0.0);
        assert_eq!(spend.tokens_minute, 0);
        assert_eq!(spend.minute_window_start, 1_061);
        assert_eq!(spend.day, 5.0);
        assert_eq!(spend.tokens_day, 5000);

        roll_windows(&mut spend, Some(87_401));
        assert_eq!(spend.day, 0.0);
        assert_eq!(spend.tokens_day, 0);
        assert_eq!(spend.day_window_start, 87_401);
    }

    #[test]
    fn check_with_estimate_blocks_projected_overrun_with_headers() {
        let spend = AgentSpend {
            minute: 0.90,
            day: 1.0,
            minute_window_start: 100,
            day_window_start: 100,
            ..Default::default()
        };
        let budget = AgentBudget {
            minute: 1.0,
            day: 10.0,
            ..Default::default()
        };
        let d = check_with_estimate("tenant:acme", &spend, &budget, 200, Some(125));
        match &d {
            DetailedDecision::Block {
                window,
                retry_after_secs,
                ..
            } => {
                assert_eq!(*window, "minute");
                assert_eq!(*retry_after_secs, 35);
            }
            other => panic!("expected Block, got {:?}", other),
        }
        let msg = d.format_block_reason();
        assert!(msg.contains("scope=tenant:acme"), "{msg}");
        assert!(msg.contains("retry-after=35"), "{msg}");
        assert!(msg.contains("x-ratelimit-limit=1.00"), "{msg}");
        assert!(msg.contains("x-helios-token-est=200"), "{msg}");
    }

    #[test]
    fn check_with_estimate_enforces_token_count_cap_and_allows_after_rollover() {
        let spend = AgentSpend {
            tokens_minute: 950,
            minute_window_start: 500,
            day_window_start: 500,
            ..Default::default()
        };
        let budget = AgentBudget {
            max_tokens_minute: 1000,
            ..Default::default()
        };
        assert!(matches!(
            check_with_estimate("agent:a:m", &spend, &budget, 100, Some(510)),
            DetailedDecision::Block {
                window: "minute_tokens",
                ..
            }
        ));
        assert!(matches!(
            check_with_estimate("agent:a:m", &spend, &budget, 100, Some(561)),
            DetailedDecision::Allow { prompt_tokens: 100 }
        ));
    }

    #[test]
    fn legacy_json_deserializes_with_defaults() {
        let s: AgentSpend = serde_json::from_str(r#"{"minute":1.25,"day":3.5}"#).unwrap();
        assert_eq!(s.minute, 1.25);
        assert_eq!(s.tokens_minute, 0);
        assert_eq!(s.minute_window_start, 0);
        let b: AgentBudget = serde_json::from_str(r#"{"minute":2.0,"day":10.0}"#).unwrap();
        assert_eq!(b.max_tokens_day, 0);
        assert!(b.cost_per_token.is_none());
    }

    #[test]
    fn prompt_token_override_is_respected() {
        let mut ctx = QueryContext::default();
        ctx.query = "SELECT 1".into();
        assert_eq!(estimate_prompt_tokens(&ctx), 2);
        ctx.hook_context
            .attributes
            .insert("helios.estimated_tokens".into(), "420".into());
        assert_eq!(estimate_prompt_tokens(&ctx), 420);
    }

    #[test]
    fn sdk_shim_signature_matches_abi() {
        let _pre: extern "C" fn(i32, i32) -> i64 = __helios_hook_export_pre_query::pre_query;
        let _post: extern "C" fn(i32, i32) -> i64 = __helios_hook_export_post_query::post_query;
        assert_eq!(_pre(0, 0), 0);
        assert_eq!(_post(0, 0), 0);
        assert_eq!(helios_abi_version(), helios_plugin_sdk::ABI_VERSION);
    }
}
