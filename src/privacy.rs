//! Constant-time tenant auth, per-tenant HMAC `prompt_cache_key`, and risk-tier key sharding.

use crate::billing::GatewayMode;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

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
}

/// In-memory tenant authenticator using constant-time SHA-256 comparisons.
#[derive(Debug, Clone, Default)]
pub struct TenantRegistry {
    tenants: Vec<TenantRecord>,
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
        self.tenants.push(TenantRecord {
            tenant_id: tenant_id.to_owned(),
            key_sha256,
            mode,
            risk_tier,
            zdr_contract_id: zdr_contract_id.to_owned(),
            max_rpm: None,
        });
    }

    /// Sets an optional per-tenant burst RPM cap for registered records matching `tenant_id`.
    pub fn set_tenant_max_rpm(&mut self, tenant_id: &str, max_rpm: Option<u32>) {
        for record in &mut self.tenants {
            if record.tenant_id == tenant_id {
                record.max_rpm = max_rpm;
            }
        }
    }

    /// Verifies a `srx_gw_*` bearer token in constant time across registered tenants.
    pub fn authenticate(&self, bearer_token: &str) -> Option<&TenantRecord> {
        if !bearer_token.starts_with("srx_gw_") || bearer_token.len() < 12 {
            return None;
        }
        let candidate: [u8; 32] = Sha256::digest(bearer_token.as_bytes()).into();
        let mut matched: Option<&TenantRecord> = None;
        for record in &self.tenants {
            if candidate.ct_eq(&record.key_sha256).unwrap_u8() == 1 {
                matched = Some(record);
            }
        }
        matched
    }
}

/// Disjoint upstream API keys partitioned by tenant [`RiskTier`].
#[derive(Clone, Default)]
pub struct UpstreamKeyShards {
    shards: BTreeMap<RiskTier, Zeroizing<String>>,
}

impl UpstreamKeyShards {
    /// Creates an empty shard map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Assigns an isolated upstream API key to `tier`.
    pub fn insert(&mut self, tier: RiskTier, api_key: impl Into<String>) {
        self.shards.insert(tier, Zeroizing::new(api_key.into()));
    }

    /// Returns the credential assigned strictly to `tier`.
    pub fn key_for(&self, tier: RiskTier) -> Option<&str> {
        self.shards.get(&tier).map(|s| s.as_str())
    }
}

/// Derives a tenant-scoped opaque HMAC-SHA256 `prompt_cache_key` (never exposes raw tenant ID).
pub fn derive_prompt_cache_key(
    hmac_secret: &[u8],
    tenant_id: &str,
    client_cache_hint: &str,
) -> String {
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
