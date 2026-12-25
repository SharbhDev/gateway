//! Temperature-0 quantization canary evaluator, schedule config, and host quarantine registry.

use crate::privacy::RiskTier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const fn default_canary_interval_secs() -> u64 {
    300
}

/// Consecutive pre-response transport failures required to passively quarantine a host.
pub const PASSIVE_FAILURE_THRESHOLD: u32 = 3;

/// Default cooldown window (seconds) before a passively quarantined host is probed again.
pub const PASSIVE_COOLDOWN_SECS: i64 = 60;

fn now_utc_secs() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

/// Health verdict returned after evaluating a deterministic canary probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryProbeVerdict {
    Healthy,
    QuantizationDegraded,
    FormatCorrupted,
    Unreachable,
}

/// Specification for one temperature-0 JSON grammar canary probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryProbeSpec {
    pub probe_id: String,
    pub upstream_provider: String,
    pub model_id: String,
    pub required_json_keys: Vec<String>,
    pub expected_canonical_sha256: String,
}

/// Declarative configuration for periodic live temperature-0 canary probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryScheduleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_canary_interval_secs")]
    pub interval_secs: u64,
    pub risk_tier: RiskTier,
    pub probe_id: String,
    pub model_id: String,
    pub prompt: String,
    pub required_json_keys: Vec<String>,
    pub expected_canonical_sha256: String,
}

/// Evaluated canary probe outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryProbeRecord {
    pub upstream_provider: String,
    pub model_id: String,
    pub probe_id: String,
    pub verdict: CanaryProbeVerdict,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub checked_utc_secs: i64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extracts assistant text from OpenAI Chat Completions or Responses API JSON payloads.
pub fn extract_assistant_content(body: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    if let Some(content) = val
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c0| c0.get("message"))
        .and_then(|m| m.get("content"))
    {
        if let Some(s) = content.as_str() {
            return Some(s.to_owned());
        }
        if let Some(parts) = content.as_array() {
            for part in parts {
                if part.get("type").and_then(|t| t.as_str()) == Some("text")
                    && let Some(text) = part.get("text").and_then(|t| t.as_str())
                {
                    return Some(text.to_owned());
                }
            }
        }
    }
    if let Some(s) = val.get("output_text").and_then(|t| t.as_str()) {
        return Some(s.to_owned());
    }
    let output = val.get("output").and_then(|o| o.as_array())?;
    let mut fallback_text: Option<String> = None;
    for item in output {
        let item_type = item.get("type").and_then(|t| t.as_str());
        if item_type == Some("reasoning") {
            continue;
        }
        if let Some(parts) = item.get("content").and_then(|c| c.as_array()) {
            for part in parts {
                let part_type = part.get("type").and_then(|t| t.as_str());
                if part_type == Some("reasoning_text") {
                    continue;
                }
                if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                    if part_type == Some("output_text") {
                        return Some(text.to_owned());
                    }
                    if fallback_text.is_none() {
                        fallback_text = Some(text.to_owned());
                    }
                }
            }
        }
    }
    fallback_text
}

/// Evaluates raw temperature-0 canary output for JSON integrity and silent quantization drift.
pub fn evaluate_canary_response(
    spec: &CanaryProbeSpec,
    raw_output: &str,
    checked_utc_secs: i64,
) -> CanaryProbeRecord {
    let trimmed = raw_output.trim();
    let expected = spec.expected_canonical_sha256.trim();
    let actual_sha256 = sha256_hex(trimmed.as_bytes());
    let verdict = match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Object(obj)) => {
            if spec
                .required_json_keys
                .iter()
                .any(|k| !obj.contains_key(k.as_str()))
                || !is_valid_sha256_hex(expected)
                || !actual_sha256.eq_ignore_ascii_case(expected)
            {
                CanaryProbeVerdict::QuantizationDegraded
            } else {
                CanaryProbeVerdict::Healthy
            }
        }
        _ => CanaryProbeVerdict::FormatCorrupted,
    };
    CanaryProbeRecord {
        upstream_provider: spec.upstream_provider.clone(),
        model_id: spec.model_id.clone(),
        probe_id: spec.probe_id.clone(),
        verdict,
        expected_sha256: spec.expected_canonical_sha256.clone(),
        actual_sha256,
        checked_utc_secs,
    }
}

/// Registry quarantining upstream hosts that fail deterministic canary probes.
#[derive(Debug, Clone, Default)]
pub struct HostHealthRegistry {
    quarantined: Arc<Mutex<BTreeSet<String>>>,
    last_records: Arc<Mutex<BTreeMap<String, CanaryProbeRecord>>>,
    consecutive_failures: Arc<Mutex<BTreeMap<String, u32>>>,
    passive_quarantined_until: Arc<Mutex<BTreeMap<String, i64>>>,
}

impl HostHealthRegistry {
    /// Creates a healthy registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates host health from a canary probe record; non-healthy verdicts quarantine the host.
    /// Strictly older out-of-order probes are ignored so stale results cannot clear quarantine.
    pub fn record_probe(&self, record: &CanaryProbeRecord) {
        if record.upstream_provider.trim().is_empty() {
            return;
        }
        if let Ok(mut set) = self.quarantined.lock() {
            let Ok(mut map) = self.last_records.lock() else {
                // Fail closed when last_records is poisoned: quarantine non-healthy probes,
                // never clear an active quarantine without verifying probe recency.
                if record.verdict != CanaryProbeVerdict::Healthy {
                    set.insert(record.upstream_provider.clone());
                }
                return;
            };
            if map
                .get(&record.upstream_provider)
                .is_some_and(|prev| prev.checked_utc_secs > record.checked_utc_secs)
            {
                return;
            }
            map.insert(record.upstream_provider.clone(), record.clone());
            match record.verdict {
                CanaryProbeVerdict::Healthy => {
                    set.remove(&record.upstream_provider);
                    if let Ok(mut counts) = self.consecutive_failures.lock() {
                        counts.remove(&record.upstream_provider);
                    }
                    if let Ok(mut until_map) = self.passive_quarantined_until.lock() {
                        until_map.remove(&record.upstream_provider);
                    }
                }
                CanaryProbeVerdict::QuantizationDegraded
                | CanaryProbeVerdict::FormatCorrupted
                | CanaryProbeVerdict::Unreachable => {
                    set.insert(record.upstream_provider.clone());
                }
            }
        }
    }

    /// Records a pre-response transport or retryable 5xx failure at `now_secs`.
    /// Returns `true` only when this failure transitions `provider` into passive cooldown.
    pub fn record_connect_failure_at(
        &self,
        provider: &str,
        now_secs: i64,
        cooldown_secs: i64,
    ) -> bool {
        let new_count = if let Ok(mut counts) = self.consecutive_failures.lock() {
            let entry = counts.entry(provider.to_owned()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        } else {
            return false;
        };
        if new_count >= PASSIVE_FAILURE_THRESHOLD
            && let Ok(mut map) = self.passive_quarantined_until.lock()
        {
            let existing = map.get(provider).copied();
            let already_active = existing.is_some_and(|until| now_secs < until);
            let candidate_until = now_secs.saturating_add(cooldown_secs.max(1));
            let next_until = existing.map_or(candidate_until, |until| until.max(candidate_until));
            map.insert(provider.to_owned(), next_until);
            return !already_active;
        }
        false
    }

    /// Records a pre-response transport or retryable 5xx failure using the current UTC clock.
    /// Returns `true` only when this failure transitions `provider` into passive cooldown.
    pub fn record_connect_failure(&self, provider: &str) -> bool {
        self.record_connect_failure_at(provider, now_utc_secs(), PASSIVE_COOLDOWN_SECS)
    }

    /// Clears consecutive failures and passive cooldown after a successful upstream response.
    pub fn record_connect_success(&self, provider: &str) {
        if let Ok(mut counts) = self.consecutive_failures.lock() {
            counts.remove(provider);
        }
        if let Ok(mut map) = self.passive_quarantined_until.lock() {
            map.remove(provider);
        }
    }

    /// Returns the consecutive pre-response transport failure count for `provider`.
    pub fn consecutive_failures(&self, provider: &str) -> u32 {
        self.consecutive_failures
            .lock()
            .ok()
            .and_then(|map| map.get(provider).copied())
            .unwrap_or(0)
    }

    /// Returns `true` when `provider` is canary-quarantined or in passive cooldown at `now_secs`.
    /// Fails closed (returns `true`) if either quarantine lock is poisoned.
    pub fn is_quarantined_at(&self, provider: &str, now_secs: i64) -> bool {
        let canary_q = match self.quarantined.lock() {
            Ok(set) => set.contains(provider),
            Err(_) => return true,
        };
        if canary_q {
            return true;
        }
        match self.passive_quarantined_until.lock() {
            Ok(map) => map.get(provider).is_some_and(|&until| until > now_secs),
            Err(_) => true,
        }
    }

    /// Returns `true` when `provider` is currently quarantined.
    pub fn is_quarantined(&self, provider: &str) -> bool {
        self.is_quarantined_at(provider, now_utc_secs())
    }

    /// Returns the most recent canary probe record recorded for `provider`.
    pub fn last_record(&self, provider: &str) -> Option<CanaryProbeRecord> {
        self.last_records
            .lock()
            .ok()
            .and_then(|map| map.get(provider).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_quarantine_lock_fails_closed() {
        let reg = HostHealthRegistry::new();
        let q = Arc::clone(&reg.quarantined);
        let _ = std::thread::spawn(move || {
            let _guard = q.lock();
            panic!("intentional poison");
        })
        .join();
        assert!(reg.is_quarantined_at("together", 1_000));

        let reg2 = HostHealthRegistry::new();
        let p = Arc::clone(&reg2.passive_quarantined_until);
        let _ = std::thread::spawn(move || {
            let _guard = p.lock();
            panic!("intentional poison");
        })
        .join();
        assert!(reg2.is_quarantined_at("together", 1_000));
    }

    #[test]
    fn extract_assistant_content_skips_reasoning_items_in_responses_output() {
        let payload = br#"{"output":[{"type":"reasoning","summary":[]},{"type":"message","content":[{"type":"output_text","text":"{\"ok\":true}"}]}]}"#;
        assert_eq!(
            extract_assistant_content(payload).as_deref(),
            Some("{\"ok\":true}")
        );
    }

    #[test]
    fn evaluate_canary_matches_uppercase_sha256_and_rejects_malformed_expected_digest() {
        let body = r#"{"ok":true,"sum":4}"#;
        let upper = sha256_hex(body.as_bytes()).to_ascii_uppercase();
        let spec = CanaryProbeSpec {
            probe_id: "p1".to_owned(),
            upstream_provider: "together".to_owned(),
            model_id: "qwen".to_owned(),
            required_json_keys: vec!["ok".to_owned(), "sum".to_owned()],
            expected_canonical_sha256: upper,
        };
        let rec = evaluate_canary_response(&spec, body, 500);
        assert_eq!(rec.verdict, CanaryProbeVerdict::Healthy);

        let bad_spec = CanaryProbeSpec {
            expected_canonical_sha256: "not-a-sha256".to_owned(),
            ..spec
        };
        let rec_bad = evaluate_canary_response(&bad_spec, body, 501);
        assert_eq!(rec_bad.verdict, CanaryProbeVerdict::QuantizationDegraded);
    }

    #[test]
    fn stale_healthy_probe_cannot_clear_newer_quarantine_and_cooldown_never_shrinks() {
        let reg = HostHealthRegistry::new();
        reg.record_probe(&CanaryProbeRecord {
            upstream_provider: "together".to_owned(),
            model_id: "m".to_owned(),
            probe_id: "newer".to_owned(),
            verdict: CanaryProbeVerdict::QuantizationDegraded,
            expected_sha256: "a".repeat(64),
            actual_sha256: "b".repeat(64),
            checked_utc_secs: 2_000,
        });
        assert!(reg.is_quarantined_at("together", 2_000));

        // Out-of-order older Healthy probe must be ignored.
        reg.record_probe(&CanaryProbeRecord {
            upstream_provider: "together".to_owned(),
            model_id: "m".to_owned(),
            probe_id: "stale".to_owned(),
            verdict: CanaryProbeVerdict::Healthy,
            expected_sha256: "a".repeat(64),
            actual_sha256: "a".repeat(64),
            checked_utc_secs: 1_999,
        });
        assert!(reg.is_quarantined_at("together", 2_000));
        assert_eq!(
            reg.last_record("together").map(|r| r.probe_id),
            Some("newer".to_owned())
        );

        // Passive cooldown never shortens on skewed timestamps.
        assert!(!reg.record_connect_failure_at("fireworks", 1_000, 120));
        assert!(!reg.record_connect_failure_at("fireworks", 1_000, 120));
        assert!(reg.record_connect_failure_at("fireworks", 1_000, 120));
        assert!(reg.is_quarantined_at("fireworks", 1_119));
        // Skewed earlier timestamp with shorter cooldown must keep 1120 deadline.
        assert!(!reg.record_connect_failure_at("fireworks", 1_010, 30));
        assert!(reg.is_quarantined_at("fireworks", 1_119));
    }

    #[test]
    fn extract_assistant_content_ignores_reasoning_text_and_supports_multipart_chat() {
        let reasoning_first = br#"{"output":[{"type":"reasoning","content":[{"type":"reasoning_text","text":"let me think"}]},{"type":"message","content":[{"type":"output_text","text":"{\"ok\":true}"}]}]}"#;
        assert_eq!(
            extract_assistant_content(reasoning_first).as_deref(),
            Some("{\"ok\":true}")
        );

        let multipart_chat =
            br#"{"choices":[{"message":{"content":[{"type":"text","text":"{\"sum\":4}"}]}}]}"#;
        assert_eq!(
            extract_assistant_content(multipart_chat).as_deref(),
            Some("{\"sum\":4}")
        );
    }

    #[test]
    fn poisoned_last_records_lock_cannot_clear_quarantine_on_healthy_probe() {
        let reg = HostHealthRegistry::new();
        reg.record_probe(&CanaryProbeRecord {
            upstream_provider: "together".to_owned(),
            model_id: "m".to_owned(),
            probe_id: "bad".to_owned(),
            verdict: CanaryProbeVerdict::QuantizationDegraded,
            expected_sha256: "a".repeat(64),
            actual_sha256: "b".repeat(64),
            checked_utc_secs: 2_000,
        });
        assert!(reg.is_quarantined_at("together", 2_000));

        let lr = Arc::clone(&reg.last_records);
        let _ = std::thread::spawn(move || {
            let _guard = lr.lock();
            panic!("poison last_records");
        })
        .join();

        reg.record_probe(&CanaryProbeRecord {
            upstream_provider: "together".to_owned(),
            model_id: "m".to_owned(),
            probe_id: "stale-or-new".to_owned(),
            verdict: CanaryProbeVerdict::Healthy,
            expected_sha256: "a".repeat(64),
            actual_sha256: "a".repeat(64),
            checked_utc_secs: 2_001,
        });
        assert!(reg.is_quarantined_at("together", 2_001));
    }
}
