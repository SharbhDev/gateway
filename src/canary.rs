//! Temperature-0 quantization canary evaluator and automatic host quarantine registry.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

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
                }
                CanaryProbeVerdict::QuantizationDegraded
                | CanaryProbeVerdict::FormatCorrupted
                | CanaryProbeVerdict::Unreachable => {
                    set.insert(record.upstream_provider.clone());
                }
            }
        }
    }

    /// Returns `true` when `provider` is currently quarantined.
    pub fn is_quarantined(&self, provider: &str) -> bool {
        self.quarantined
            .lock()
            .is_ok_and(|set| set.contains(provider))
    }
}
