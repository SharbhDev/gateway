//! Constant-time tenant auth, per-tenant HMAC `prompt_cache_key`, and risk-tier key sharding.

use crate::billing::GatewayMode;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

fn is_unsafe_token_char(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_safe_non_empty_token(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(is_unsafe_token_char)
}

fn is_safe_contract_id(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || (is_unsafe_token_char(c) && !c.is_ascii_whitespace()))
}

/// Risk tier determining which isolated upstream API key shard serves a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Vetted,
    Standard,
    Quarantine,
}

/// Authenticated tenant metadata bound to a SHA-256 hash of its `srx_gw_*` bearer key.
#[derive(Debug, Clone)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub key_sha256: [u8; 32],
    pub mode: GatewayMode,
    pub risk_tier: RiskTier,
    pub zdr_contract_id: String,
    pub max_rpm: Option<u32>,
    pub max_tpm: Option<u64>,
    pub allowed_models: Vec<String>,
}

impl TenantRecord {
    /// Returns `true` when `allowed_models` is empty or contains an exact match for `model_id`.
    pub fn allows_model(&self, model_id: &str) -> bool {
        self.allowed_models.is_empty() || self.allowed_models.iter().any(|m| m == model_id)
    }
}

/// In-memory hot-reloadable tenant authenticator using constant-time SHA-256 comparisons.
#[derive(Debug, Clone, Default)]
pub struct TenantRegistry {
    tenants: Arc<RwLock<Vec<TenantRecord>>>,
}

impl TenantRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a tenant API key (`srx_gw_*`) storing only its SHA-256 digest.
    pub fn register_key(
        &mut self,
        tenant_id: &str,
        raw_api_key: &str,
        mode: GatewayMode,
        risk_tier: RiskTier,
        zdr_contract_id: &str,
    ) {
        if !is_safe_non_empty_token(raw_api_key) {
            return;
        }
        let hash: [u8; 32] = Sha256::digest(raw_api_key.as_bytes()).into();
        self.register_key_sha256(tenant_id, hash, mode, risk_tier, zdr_contract_id);
    }

    /// Registers a tenant using a precomputed SHA-256 digest of its `srx_gw_*` bearer token.
    pub fn register_key_sha256(
        &mut self,
        tenant_id: &str,
        key_sha256: [u8; 32],
        mode: GatewayMode,
        risk_tier: RiskTier,
        zdr_contract_id: &str,
    ) {
        if !is_safe_non_empty_token(tenant_id)
            || !is_safe_contract_id(zdr_contract_id)
            || key_sha256 == [0u8; 32]
        {
            return;
        }
        if let Ok(mut list) = self.tenants.write() {
            list.push(TenantRecord {
                tenant_id: tenant_id.to_owned(),
                key_sha256,
                mode,
                risk_tier,
                zdr_contract_id: zdr_contract_id.to_owned(),
                max_rpm: None,
                max_tpm: None,
                allowed_models: Vec::new(),
            });
        }
    }

    /// Sets an optional per-tenant burst RPM cap for registered records matching `tenant_id`.
    pub fn set_tenant_max_rpm(&mut self, tenant_id: &str, max_rpm: Option<u32>) {
        if let Ok(mut list) = self.tenants.write() {
            for record in list.iter_mut() {
                if record.tenant_id == tenant_id {
                    record.max_rpm = max_rpm;
                }
            }
        }
    }

    /// Sets an optional per-tenant burst TPM cap for registered records matching `tenant_id`.
    pub fn set_tenant_max_tpm(&mut self, tenant_id: &str, max_tpm: Option<u64>) {
        if let Ok(mut list) = self.tenants.write() {
            for record in list.iter_mut() {
                if record.tenant_id == tenant_id {
                    record.max_tpm = max_tpm;
                }
            }
        }
    }

    /// Sets an exact-match model allowlist for registered records matching `tenant_id`.
    pub fn set_tenant_allowed_models(&mut self, tenant_id: &str, allowed_models: Vec<String>) {
        if let Ok(mut list) = self.tenants.write() {
            for record in list.iter_mut() {
                if record.tenant_id == tenant_id {
                    record.allowed_models = allowed_models.clone();
                }
            }
        }
    }

    /// Atomically replaces all tenant records from `other` during live policy reload.
    pub fn replace_from(&self, other: &Self) {
        if Arc::ptr_eq(&self.tenants, &other.tenants) {
            return;
        }
        let Ok(snapshot) = other.tenants.read().map(|v| v.clone()) else {
            return;
        };
        if let Ok(mut list) = self.tenants.write() {
            *list = snapshot;
        }
    }

    /// Verifies a `srx_gw_*` bearer token in constant time across registered tenants.
    pub fn authenticate(&self, bearer_token: &str) -> Option<TenantRecord> {
        if !bearer_token.starts_with("srx_gw_")
            || bearer_token.len() < 12
            || bearer_token.chars().any(is_unsafe_token_char)
        {
            return None;
        }
        let candidate: [u8; 32] = Sha256::digest(bearer_token.as_bytes()).into();
        let list = self.tenants.read().ok()?;
        let mut matched: Option<&TenantRecord> = None;
        let mut match_count: usize = 0;
        for record in list.iter() {
            let is_non_zero = record.key_sha256 != [0u8; 32];
            if is_non_zero && candidate.ct_eq(&record.key_sha256).unwrap_u8() == 1 {
                matched = Some(record);
                match_count = match_count.saturating_add(1);
            }
        }
        if match_count == 1 {
            matched.cloned()
        } else {
            None
        }
    }
}

/// Disjoint upstream API keys partitioned by tenant [`RiskTier`].
#[derive(Clone, Default)]
pub struct UpstreamKeyShards {
    shards: BTreeMap<RiskTier, Zeroizing<String>>,
}

impl std::fmt::Debug for UpstreamKeyShards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_map();
        for tier in self.shards.keys() {
            dbg.entry(tier, &"[REDACTED]");
        }
        dbg.finish()
    }
}

impl UpstreamKeyShards {
    /// Creates an empty shard map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Assigns an isolated upstream API key to `tier`.
    pub fn insert(&mut self, tier: RiskTier, api_key: impl Into<String>) {
        let key = api_key.into();
        if !is_safe_non_empty_token(&key) {
            self.shards.remove(&tier);
            return;
        }
        self.shards.insert(tier, Zeroizing::new(key));
    }

    /// Returns the credential assigned strictly to `tier`.
    pub fn key_for(&self, tier: RiskTier) -> Option<&str> {
        self.shards
            .get(&tier)
            .map(|s| s.as_str())
            .filter(|s| is_safe_non_empty_token(s))
    }
}

/// Derives a tenant-scoped opaque HMAC-SHA256 `prompt_cache_key` (never exposes raw tenant ID).
pub fn derive_prompt_cache_key(
    hmac_secret: &[u8],
    tenant_id: &str,
    client_cache_hint: &str,
) -> String {
    if hmac_secret.is_empty() || hmac_secret.iter().all(|&b| b == 0) || tenant_id.is_empty() {
        return String::new();
    }
    let mut mac = match HmacSha256::new_from_slice(hmac_secret) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(b"srx.gw.cachekey.v1\0");
    mac.update((tenant_id.len() as u64).to_le_bytes().as_slice());
    mac.update(tenant_id.as_bytes());
    mac.update(client_cache_hint.as_bytes());
    let tag = mac.finalize().into_bytes();
    tag[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_prompt_cache_key_fails_closed_on_empty_or_all_zero_secret() {
        assert!(derive_prompt_cache_key(&[], "tenant-a", "/v1/chat/completions").is_empty());
        assert!(derive_prompt_cache_key(&[0u8; 32], "tenant-a", "/v1/chat/completions").is_empty());
        assert!(
            derive_prompt_cache_key(b"valid-secret-key", "", "/v1/chat/completions").is_empty()
        );
        let ok = derive_prompt_cache_key(b"valid-secret-key", "tenant-a", "/v1/chat/completions");
        assert_eq!(ok.len(), 32);
    }

    #[test]
    fn tenant_registry_rejects_duplicate_key_shadowing_zero_hash_and_unsafe_tokens() {
        let mut reg = TenantRegistry::new();
        reg.register_key_sha256(
            "zero-tenant",
            [0u8; 32],
            GatewayMode::Metered,
            RiskTier::Standard,
            "zdr-1",
        );
        reg.register_key(
            "bad\ntenant",
            "srx_gw_valid_key_001",
            GatewayMode::Metered,
            RiskTier::Standard,
            "zdr-1",
        );
        assert!(reg.authenticate("srx_gw_valid_key_001").is_none());

        // Duplicate key hash across two tenants must fail closed rather than shadowing.
        reg.register_key(
            "tenant-a",
            "srx_gw_shared_secret_1",
            GatewayMode::Metered,
            RiskTier::Vetted,
            "zdr-a",
        );
        assert_eq!(
            reg.authenticate("srx_gw_shared_secret_1")
                .map(|t| t.tenant_id),
            Some("tenant-a".to_owned())
        );
        reg.register_key(
            "tenant-b",
            "srx_gw_shared_secret_1",
            GatewayMode::Metered,
            RiskTier::Quarantine,
            "zdr-b",
        );
        assert!(reg.authenticate("srx_gw_shared_secret_1").is_none());

        // Unsafe whitespace/control/BiDi tokens fail closed.
        reg.register_key(
            "tenant-c",
            "srx_gw_clean_secret_1",
            GatewayMode::Metered,
            RiskTier::Vetted,
            "zdr-c",
        );
        assert!(reg.authenticate("srx_gw_clean_secret_1\r\n").is_none());
        assert!(reg.authenticate("srx_gw_clean_secret_1\u{202E}").is_none());

        // Self-replacement is a safe no-op and preserves active records.
        reg.replace_from(&reg);
        assert_eq!(
            reg.authenticate("srx_gw_clean_secret_1")
                .map(|t| t.tenant_id),
            Some("tenant-c".to_owned())
        );
    }

    #[test]
    fn upstream_key_shards_rejects_unsafe_keys_and_redacts_debug() {
        let mut shards = UpstreamKeyShards::new();
        shards.insert(RiskTier::Vetted, "sk-live-secret-12345");
        assert_eq!(
            shards.key_for(RiskTier::Vetted),
            Some("sk-live-secret-12345")
        );
        let dbg = format!("{shards:?}");
        assert!(!dbg.contains("sk-live-secret-12345"));
        assert!(dbg.contains("REDACTED"));

        shards.insert(RiskTier::Standard, "bad\r\nheader-inject");
        assert_eq!(shards.key_for(RiskTier::Standard), None);
        shards.insert(RiskTier::Vetted, "   ");
        assert_eq!(shards.key_for(RiskTier::Vetted), None);
    }

    #[test]
    fn tenant_registry_rejects_unsafe_zdr_contract_id_and_unicode_tag_or_hangul_filler_tokens() {
        let mut reg = TenantRegistry::new();
        for bad_zdr in [
            "",
            "   ",
            " dpa-1",
            "dpa-1\r\n",
            "dpa\u{E0041}1",
            "dpa\u{3164}1",
        ] {
            reg.register_key(
                "tenant-bad-zdr",
                "srx_gw_bad_zdr_secret_1",
                GatewayMode::Metered,
                RiskTier::Standard,
                bad_zdr,
            );
        }
        assert!(reg.authenticate("srx_gw_bad_zdr_secret_1").is_none());

        reg.register_key(
            "tenant-ok",
            "srx_gw_valid_token_001",
            GatewayMode::Metered,
            RiskTier::Standard,
            "dpa-2026-01",
        );
        assert!(
            reg.authenticate("srx_gw_valid_token_001\u{E0041}")
                .is_none()
        );
        assert!(reg.authenticate("srx_gw_valid_token_001\u{3164}").is_none());
        assert_eq!(
            reg.authenticate("srx_gw_valid_token_001")
                .map(|t| t.tenant_id),
            Some("tenant-ok".to_owned())
        );
    }
}
