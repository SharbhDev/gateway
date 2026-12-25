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

/// Extracts assistant text from OpenAI Chat Completions or Responses API JSON payloads.
pub fn extract_assistant_content(body: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    if let Some(s) = val
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c0| c0.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
    {
        return Some(s.to_owned());
    }
    if let Some(s) = val.get("output_text").and_then(|t| t.as_str()) {
        return Some(s.to_owned());
    }
    val.get("output")
        .and_then(|o| o.get(0))
        .and_then(|o0| o0.get("content"))
        .and_then(|c| c.get(0))
        .and_then(|c0| c0.get("text"))
        .and_then(|t| t.as_str())
        .map(str::to_owned)
}

/// Evaluates raw temperature-0 canary output for JSON integrity and silent quantization drift.
pub fn evaluate_canary_response(
    spec: &CanaryProbeSpec,
    raw_output: &str,
    checked_utc_secs: i64,
) -> CanaryProbeRecord {
    let trimmed = raw_output.trim();
    let actual_sha256 = sha256_hex(trimmed.as_bytes());
    let verdict = match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Object(obj)) => {
            if spec
                .required_json_keys
                .iter()
                .any(|k| !obj.contains_key(k.as_str()))
                || actual_sha256 != spec.expected_canonical_sha256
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
    pub fn record_probe(&self, record: &CanaryProbeRecord) {
        if let Ok(mut set) = self.quarantined.lock() {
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
        if let Ok(mut map) = self.last_records.lock() {
            map.insert(record.upstream_provider.clone(), record.clone());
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
            let already_active = map.get(provider).is_some_and(|&until| now_secs < until);
            map.insert(
                provider.to_owned(),
                now_secs.saturating_add(cooldown_secs.max(1)),
            );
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
}
