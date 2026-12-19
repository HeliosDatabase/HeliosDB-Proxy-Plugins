//! Tamper-evident audit-log plugin.
//!
//! Hash-chained log: each record embeds the lower-case hex SHA-256 of the
//! previous record's canonical serialized JSON bytes. Auditors recompute the
//! chain via [`verify_chain`] or [`verify_chain_from`] to detect field
//! tampering, deletion, insertion, or reordering.
//!
//! Hashing:
//! - On `wasm32-unknown-unknown`, delegates to the host `env.sha256_hex` import
//!   (backed by `sha2::Sha256` in `HeliosDB-Proxy`).
//! - On host targets (`cargo test` / host `rlib`), computes real SHA-256 via
//!   `sha2::Sha256` directly — producing byte-for-byte identical digests.
//!
//! KV layout (per-plugin namespace `helios-plugin-audit-chain`):
//! - `seq`         -> u64 LE, next sequence number to assign
//! - `head_seq`    -> u64 LE, earliest retained sequence number after compaction
//! - `tail_hash`   -> hex SHA-256 of the most recent record (chain tail)
//! - `anchor_hash` -> hex SHA-256 of the last evicted record (or `GENESIS`)
//! - `max_records` -> optional JSON `u64` or u64 LE ring-buffer retention cap (`0` = unbounded)
//! - `record:<seq>` -> JSON of [`AuditRecord`]
//!
//! Note: external durable sinks (S3/GCS/HTTP/RFC-3161 TSA) await a host sink
//! import in `HeliosDB-Proxy`; in-plugin KV provides bounded ring-buffer retention
//! with an integrity anchor checkpoint.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use serde::{Deserialize, Serialize};

use helios_plugin_sdk::{
    kv_read, kv_remove, kv_write, plugin_exports, plugin_hook, sha256_digest_hex, PostQueryEnvelope,
};

plugin_exports!();

pub const GENESIS: &str = "GENESIS";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp: String,
    pub prev_hash: String,
    pub client_ip: Option<String>,
    pub identity: Option<String>,
    pub query_fingerprint: String,
    pub target_node: Option<String>,
    pub elapsed_us: u64,
    pub success: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub response_bytes: u64,
    #[serde(default)]
    pub query_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAck {
    pub ok: bool,
    pub seq: u64,
    pub hash: String,
    pub prev_hash: String,
    pub head_seq: u64,
    pub evicted: u64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    AnchorMismatch {
        expected: String,
        actual: String,
    },
    StartSeqMismatch {
        expected: u64,
        actual: u64,
    },
    SeqGap {
        index: usize,
        expected: u64,
        actual: u64,
    },
    InvalidHashFormat {
        index: usize,
    },
    BrokenLink {
        index: usize,
    },
}

/// Compute the lower-case 64-hex SHA-256 of an audit record's serialized JSON.
pub fn record_hash(record: &AuditRecord) -> Option<String> {
    let bytes = serde_json::to_vec(record).ok()?;
    sha256_hex(&bytes)
}

/// Backward-compatible chain verifier returning the index of the first broken link.
pub fn verify_chain(records: &[AuditRecord]) -> Result<(), usize> {
    for (i, pair) in records.windows(2).enumerate() {
        if pair[1].seq != pair[0].seq.saturating_add(1) {
            return Err(i + 1);
        }
        let expected = match record_hash(&pair[0]) {
            Some(h) => h,
            None => return Err(i),
        };
        if pair[1].prev_hash != expected {
            return Err(i + 1);
        }
    }
    Ok(())
}

/// Full anchor-aware verifier checking anchor hash, sequence contiguity, hex
/// digest format, and SHA-256 chain linkage.
pub fn verify_chain_from(
    records: &[AuditRecord],
    expected_prev_hash: &str,
    expected_start_seq: u64,
) -> Result<(), ChainError> {
    let Some(first) = records.first() else {
        return Ok(());
    };
    if first.seq != expected_start_seq {
        return Err(ChainError::StartSeqMismatch {
            expected: expected_start_seq,
            actual: first.seq,
        });
    }
    if first.prev_hash != expected_prev_hash {
        return Err(ChainError::AnchorMismatch {
            expected: expected_prev_hash.to_string(),
            actual: first.prev_hash.clone(),
        });
    }
    if first.prev_hash != GENESIS && !is_hex_sha256(&first.prev_hash) {
        return Err(ChainError::InvalidHashFormat { index: 0 });
    }

    for (i, pair) in records.windows(2).enumerate() {
        let expected_seq = pair[0].seq.saturating_add(1);
        if pair[1].seq != expected_seq {
            return Err(ChainError::SeqGap {
                index: i + 1,
                expected: expected_seq,
                actual: pair[1].seq,
            });
        }
        if !is_hex_sha256(&pair[1].prev_hash) {
            return Err(ChainError::InvalidHashFormat { index: i + 1 });
        }
        let expected_hash = record_hash(&pair[0]).ok_or(ChainError::BrokenLink { index: i })?;
        if pair[1].prev_hash != expected_hash {
            return Err(ChainError::BrokenLink { index: i + 1 });
        }
    }
    Ok(())
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn read_u64_le(key: &[u8]) -> u64 {
    let bytes = kv_read(key).unwrap_or_default();
    if bytes.len() == 8 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes);
        u64::from_le_bytes(buf)
    } else {
        0
    }
}

fn read_max_records() -> u64 {
    let Some(bytes) = kv_read(b"max_records") else {
        return 0;
    };
    if let Ok(v) = serde_json::from_slice::<u64>(&bytes) {
        return v;
    }
    if bytes.len() == 8 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes);
        return u64::from_le_bytes(buf);
    }
    0
}

fn store_u64_le(key: &[u8], val: u64) {
    kv_write(key, &val.to_le_bytes());
}

fn tail_hash() -> String {
    kv_read(b"tail_hash")
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| s == GENESIS || is_hex_sha256(s))
        .unwrap_or_else(|| GENESIS.to_string())
}

/// Build the audit record for the given envelope.
pub fn build_record(
    env: &PostQueryEnvelope,
    seq: u64,
    prev_hash: String,
    now_iso: String,
) -> AuditRecord {
    let hc = &env.query_context.hook_context;
    let query_text = if env.query_context.normalized.is_empty() {
        env.query_context.query.clone()
    } else {
        env.query_context.normalized.clone()
    };
    let query_sha256 = sha256_hex(env.query_context.query.as_bytes());
    AuditRecord {
        seq,
        timestamp: now_iso,
        prev_hash,
        client_ip: hc.attributes.get("client_ip").cloned(),
        identity: hc.identity.clone(),
        query_fingerprint: query_text,
        target_node: env.outcome.target_node.clone(),
        elapsed_us: env.outcome.elapsed_us,
        success: env.outcome.success,
        error: env.outcome.error.clone(),
        request_id: if hc.request_id.is_empty() {
            None
        } else {
            Some(hc.request_id.clone())
        },
        database: hc.database.clone(),
        branch: hc.branch.clone(),
        response_bytes: env.outcome.response_bytes,
        query_sha256,
    }
}

fn compact_ring_buffer(next_seq_after_write: u64, max_records: u64) -> (u64, u64) {
    let mut head_seq = read_u64_le(b"head_seq");
    if max_records == 0 {
        return (head_seq, 0);
    }
    let mut evicted = 0u64;
    while next_seq_after_write.saturating_sub(head_seq) > max_records {
        let key = format!("record:{}", head_seq);
        if let Some(rec_bytes) = kv_read(key.as_bytes()) {
            if let Some(anchor) = sha256_hex(&rec_bytes) {
                kv_write(b"anchor_hash", anchor.as_bytes());
            }
        }
        kv_remove(key.as_bytes());
        head_seq = head_seq.saturating_add(1);
        evicted = evicted.saturating_add(1);
    }
    if evicted > 0 {
        store_u64_le(b"head_seq", head_seq);
    }
    (head_seq, evicted)
}

#[plugin_hook]
pub fn post_query(env: PostQueryEnvelope) -> AuditAck {
    let seq = read_u64_le(b"seq");
    let prev = tail_hash();
    let hc = &env.query_context.hook_context;
    let logical_ts = hc
        .attributes
        .get("helios.timestamp")
        .or_else(|| hc.attributes.get("timestamp"))
        .cloned()
        .unwrap_or_else(|| hc.request_id.clone());

    let record = build_record(&env, seq, prev.clone(), logical_ts);
    let Some(hash) = record_hash(&record) else {
        return AuditAck {
            ok: false,
            seq,
            hash: String::new(),
            prev_hash: prev,
            head_seq: read_u64_le(b"head_seq"),
            evicted: 0,
            error: Some("sha256 digest unavailable; chain state preserved".into()),
        };
    };

    if let Ok(rec_bytes) = serde_json::to_vec(&record) {
        let key = format!("record:{}", seq);
        kv_write(key.as_bytes(), &rec_bytes);
    } else {
        return AuditAck {
            ok: false,
            seq,
            hash: String::new(),
            prev_hash: prev,
            head_seq: read_u64_le(b"head_seq"),
            evicted: 0,
            error: Some("audit record serialization failed".into()),
        };
    }

    kv_write(b"tail_hash", hash.as_bytes());
    let next_seq = seq.saturating_add(1);
    store_u64_le(b"seq", next_seq);

    let max_records = read_max_records();
    let (head_seq, evicted) = compact_ring_buffer(next_seq, max_records);

    AuditAck {
        ok: true,
        seq,
        hash,
        prev_hash: prev,
        head_seq,
        evicted,
        error: None,
    }
}

/// Compute lower-case hex SHA-256 of `bytes`.
///
/// - On `wasm32`, calls host import `env.sha256_hex`.
/// - On host targets, computes SHA-256 directly via `sha2::Sha256`.
pub fn sha256_hex(bytes: &[u8]) -> Option<String> {
    #[cfg(target_arch = "wasm32")]
    {
        sha256_digest_hex(bytes)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use sha2::{Digest, Sha256};
        let _ = sha256_digest_hex;
        let digest = Sha256::digest(bytes);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in digest {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_plugin_sdk::{HookContext, PostQueryOutcome, QueryContext};

    fn rec(seq: u64, prev: &str) -> AuditRecord {
        AuditRecord {
            seq,
            timestamp: "2026-04-25T12:00:00Z".to_string(),
            prev_hash: prev.to_string(),
            client_ip: Some("10.0.0.1".to_string()),
            identity: Some("alice".to_string()),
            query_fingerprint: format!("q{}", seq),
            target_node: Some("primary".to_string()),
            elapsed_us: 100,
            success: true,
            error: None,
            request_id: Some(format!("req-{}", seq)),
            database: Some("app".to_string()),
            branch: Some("main".to_string()),
            response_bytes: 64,
            query_sha256: sha256_hex(b"SELECT 1"),
        }
    }

    #[test]
    fn host_sha256_matches_nist_abc_vector() {
        assert_eq!(
            sha256_hex(b"abc").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn chain_is_built_and_verified_from_genesis() {
        let r0 = rec(0, GENESIS);
        let r1 = rec(1, &record_hash(&r0).unwrap());
        let r2 = rec(2, &record_hash(&r1).unwrap());
        assert!(verify_chain(&[r0.clone(), r1.clone(), r2.clone()]).is_ok());
        assert_eq!(verify_chain_from(&[r0, r1, r2], GENESIS, 0), Ok(()));
    }

    #[test]
    fn tampering_and_seq_gaps_are_detected() {
        let r0 = rec(0, GENESIS);
        let mut r1 = rec(1, &record_hash(&r0).unwrap());
        let r2 = rec(2, &record_hash(&r1).unwrap());
        r1.elapsed_us = 999;
        assert_eq!(verify_chain(&[r0.clone(), r1.clone(), r2.clone()]), Err(2));
        assert_eq!(
            verify_chain_from(&[r0.clone(), r1, r2.clone()], GENESIS, 0),
            Err(ChainError::BrokenLink { index: 2 })
        );

        let mut r2_gap = r2;
        r2_gap.seq = 3;
        r2_gap.prev_hash = record_hash(&r0).unwrap();
        assert_eq!(
            verify_chain_from(&[r0, r2_gap], GENESIS, 0),
            Err(ChainError::SeqGap {
                index: 1,
                expected: 1,
                actual: 3,
            })
        );
    }

    #[test]
    fn anchor_verification_supports_compacted_chain_window() {
        let r0 = rec(0, GENESIS);
        let anchor = record_hash(&r0).unwrap();
        let r1 = rec(1, &anchor);
        let r2 = rec(2, &record_hash(&r1).unwrap());
        assert_eq!(
            verify_chain_from(&[r1.clone(), r2.clone()], &anchor, 1),
            Ok(())
        );
        assert!(matches!(
            verify_chain_from(&[r1, r2], GENESIS, 1),
            Err(ChainError::AnchorMismatch { .. })
        ));
    }

    #[test]
    fn build_record_uses_normalized_when_present_and_hashes_raw_query() {
        let env = PostQueryEnvelope {
            query_context: QueryContext {
                query: "SELECT 1".into(),
                normalized: "SELECT ?".into(),
                tables: Vec::new(),
                is_read_only: true,
                hook_context: HookContext {
                    request_id: "r-42".into(),
                    identity: Some("bob".into()),
                    database: Some("prod".into()),
                    ..Default::default()
                },
            },
            outcome: PostQueryOutcome {
                success: true,
                target_node: None,
                elapsed_us: 0,
                response_bytes: 128,
                error: None,
            },
        };
        let r = build_record(&env, 42, "prev".into(), "ts".into());
        assert_eq!(r.query_fingerprint, "SELECT ?");
        assert_eq!(r.identity.as_deref(), Some("bob"));
        assert_eq!(r.database.as_deref(), Some("prod"));
        assert_eq!(r.request_id.as_deref(), Some("r-42"));
        assert_eq!(r.response_bytes, 128);
        assert_eq!(r.query_sha256, sha256_hex(b"SELECT 1"));
        assert_eq!(r.seq, 42);
    }

    #[test]
    fn build_record_falls_back_to_query_when_normalized_missing() {
        let env = PostQueryEnvelope {
            query_context: QueryContext {
                query: "SELECT now()".into(),
                normalized: String::new(),
                tables: Vec::new(),
                is_read_only: true,
                hook_context: HookContext::default(),
            },
            outcome: PostQueryOutcome::default(),
        };
        let r = build_record(&env, 0, "prev".into(), "ts".into());
        assert_eq!(r.query_fingerprint, "SELECT now()");
    }

    #[test]
    fn sdk_shim_signature_matches_abi() {
        let _post: extern "C" fn(i32, i32) -> i64 = __helios_hook_export_post_query::post_query;
        assert_eq!(_post(0, 0), 0);
        assert_eq!(helios_abi_version(), helios_plugin_sdk::ABI_VERSION);
    }
}
