//! Fail-closed self-host JSON configuration loader and secret-env resolver for `srx-gateway`.

use crate::billing::{
    BurstRpmLimiter, BurstTpmLimiter, GatewayMode, MeteredLedger, ModelPrice, ModelPriceTable,
    PackCaps, PackLedger, load_billing_snapshot,
};
use crate::billing_writer::BillingStateFile;
use crate::canary::{CanaryScheduleConfig, HostHealthRegistry};
use crate::metrics::GatewayMetrics;
use crate::privacy::{RiskTier, TenantRegistry, UpstreamKeyShards};
use crate::server::{GatewayConfig, UpstreamTarget, is_safe_upstream_url};
use ed25519_dalek::SigningKey;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

const MIN_HMAC_SECRET_BYTES: usize = 16;
const MAX_TLS_PEM_BYTES: usize = 256 * 1024;
const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;
const MAX_SIGNING_KEY_FILE_BYTES: usize = 4 * 1024;
static SECRET_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

/// Errors emitted while validating a self-hosted `srx-gateway` configuration file.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GatewayConfigError {
    #[error("I/O error on '{path}': {detail}")]
    Io { path: String, detail: String },
    #[error("invalid JSON config: {detail}")]
    Parse { detail: String },
    #[error("signing key file '{path}' has unsafe permissions {mode:#o}; require 0600 or stricter")]
    UnsafeKeyFilePermissions { path: String, mode: u32 },
    #[error("symlink rejected for '{path}'")]
    SymlinkRejected { path: String },
    #[error("invalid 64-character hex seed for '{field}'")]
    InvalidHexSeed { field: &'static str },
    #[error("missing secret environment variable '{name}'")]
    MissingSecretEnv { name: String },
    #[error("secret '{field}' must be at least {min_bytes} bytes")]
    EmptySecret { field: String, min_bytes: usize },
    #[error("duplicate tenant_id '{tenant_id}'")]
    DuplicateTenant { tenant_id: String },
    #[error("invalid tenant entry for '{tenant_id}': {detail}")]
    InvalidTenantToken { tenant_id: String, detail: String },
    #[error("missing upstream API key shard for risk tier '{tier:?}'")]
    MissingUpstreamShard { tier: RiskTier },
    #[error("invalid listen address '{raw}': {detail}")]
    InvalidListenAddr { raw: String, detail: String },
    #[error("config error: {detail}")]
    InvalidConfig { detail: String },
    #[error("signing key file '{path}' already exists; pass --force to overwrite")]
    KeyFileExists { path: String },
    #[error("CSPRNG entropy error: {detail}")]
    EntropyFailed { detail: String },
}

/// One fallback upstream entry in [`GatewayFileConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackUpstreamFileEntry {
    pub provider: String,
    pub base_url: String,
    #[serde(default)]
    pub upstream_shards: BTreeMap<RiskTier, String>,
    #[serde(default)]
    pub model_map: BTreeMap<String, String>,
}

/// On-disk JSON configuration for a self-hosted `srx-gateway` instance.
/// Contains zero raw secrets; signing keys and API keys resolve from restricted files or env vars.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayFileConfig {
    pub listen: String,
    pub upstream_base_url: String,
    pub upstream_provider: String,
    #[serde(default)]
    pub fallback_upstreams: Vec<FallbackUpstreamFileEntry>,
    pub signing_key_id: String,
    #[serde(default)]
    pub signing_key_path: Option<String>,
    #[serde(default)]
    pub signing_key_hex_env: Option<String>,
    pub hmac_secret_env: String,
    pub in_price_per_mtok_micros: u64,
    pub out_price_per_mtok_micros: u64,
    #[serde(default)]
    pub model_prices: BTreeMap<String, ModelPrice>,
    #[serde(default)]
    pub pack_caps: PackCaps,
    pub tenants: Vec<TenantFileEntry>,
    pub upstream_shards: BTreeMap<RiskTier, String>,
    #[serde(default)]
    pub billing_state_path: Option<String>,
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
    #[serde(default)]
    pub canary: Option<CanaryScheduleConfig>,
}

/// One tenant entry in [`GatewayFileConfig`]. Set strictly one of `key_sha256` or `token_env`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantFileEntry {
    pub tenant_id: String,
    #[serde(default)]
    pub key_sha256: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    pub mode: GatewayMode,
    pub risk_tier: RiskTier,
    pub zdr_contract_id: String,
    #[serde(default)]
    pub initial_credit_micros: u64,
    #[serde(default)]
    pub max_rpm: Option<u32>,
    #[serde(default)]
    pub max_tpm: Option<u64>,
    #[serde(default)]
    pub allowed_models: Vec<String>,
}

fn is_safe_config_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{115F}'..='\u{1160}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FEFF}'
                        | '\u{FFA0}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

fn check_no_symlink(path: &Path) -> Result<fs::Metadata, GatewayConfigError> {
    let meta = fs::symlink_metadata(path).map_err(|e| GatewayConfigError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(GatewayConfigError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    Ok(meta)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_32(raw: &str, field: &'static str) -> Result<[u8; 32], GatewayConfigError> {
    if raw.len() != 64 {
        return Err(GatewayConfigError::InvalidHexSeed { field });
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(GatewayConfigError::InvalidHexSeed { field })?;
        let lo =
            hex_nibble(bytes[i * 2 + 1]).ok_or(GatewayConfigError::InvalidHexSeed { field })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn load_signing_key<F>(
    file_cfg: &GatewayFileConfig,
    env_lookup: &F,
) -> Result<SigningKey, GatewayConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let seed_bytes = match (
        file_cfg.signing_key_path.as_deref(),
        file_cfg.signing_key_hex_env.as_deref(),
    ) {
        (Some(key_path), None) => {
            let p = Path::new(key_path);
            let bytes = Zeroizing::new(read_regular_file_capped(
                p,
                MAX_SIGNING_KEY_FILE_BYTES,
                true,
            )?);
            let raw = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|e| {
                GatewayConfigError::Io {
                    path: key_path.to_owned(),
                    detail: format!("invalid UTF-8 signing key file: {e}"),
                }
            })?);
            let trimmed = raw.trim();
            Zeroizing::new(decode_hex_32(trimmed, "signing_key_path")?)
        }
        (None, Some(env_name)) => {
            let raw = Zeroizing::new(env_lookup(env_name).ok_or_else(|| {
                GatewayConfigError::MissingSecretEnv {
                    name: env_name.to_owned(),
                }
            })?);
            let trimmed = raw.trim();
            Zeroizing::new(decode_hex_32(trimmed, "signing_key_hex_env")?)
        }
        _ => {
            return Err(GatewayConfigError::InvalidConfig {
                detail: "set strictly one of signing_key_path or signing_key_hex_env".to_owned(),
            });
        }
    };
    if *seed_bytes == [0u8; 32] {
        return Err(GatewayConfigError::InvalidHexSeed {
            field: "signing_key",
        });
    }
    Ok(SigningKey::from_bytes(&seed_bytes))
}

fn read_regular_file_capped(
    path: &Path,
    max_bytes: usize,
    enforce_private_mode: bool,
) -> Result<Vec<u8>, GatewayConfigError> {
    let meta = check_no_symlink(path)?;
    if !meta.file_type().is_file() {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!("path '{}' must be a regular file", path.display()),
        });
    }
    if meta.len() > max_bytes as u64 {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!("file '{}' exceeds {max_bytes} byte limit", path.display()),
        });
    }
    #[cfg(unix)]
    if enforce_private_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(GatewayConfigError::UnsafeKeyFilePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = enforce_private_mode;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| GatewayConfigError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    let opened_meta = file.metadata().map_err(|e| GatewayConfigError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!("path '{}' must be a regular file", path.display()),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(GatewayConfigError::Io {
                path: path.display().to_string(),
                detail: "file changed between stat and open".to_owned(),
            });
        }
        if enforce_private_mode {
            let mode = opened_meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(GatewayConfigError::UnsafeKeyFilePermissions {
                    path: path.display().to_string(),
                    mode,
                });
            }
        }
    }
    if opened_meta.len() > max_bytes as u64 {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!("file '{}' exceeds {max_bytes} byte limit", path.display()),
        });
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| GatewayConfigError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
    if buf.len() > max_bytes {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!("file '{}' exceeds {max_bytes} byte limit", path.display()),
        });
    }
    Ok(buf)
}

fn read_bounded_pem(
    path: &Path,
    enforce_private_mode: bool,
) -> Result<Vec<u8>, GatewayConfigError> {
    read_regular_file_capped(path, MAX_TLS_PEM_BYTES, enforce_private_mode)
}

/// Loads a fail-closed `rustls` TLS server config from PEM certificate chain and `0600` private key.
pub fn load_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, GatewayConfigError> {
    let cert_bytes = read_bounded_pem(cert_path, false)?;
    let key_bytes = Zeroizing::new(read_bounded_pem(key_path, true)?);
    let mut certs = Vec::new();
    for entry in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = entry.map_err(|e| GatewayConfigError::InvalidConfig {
            detail: format!("invalid TLS certificate PEM '{}': {e}", cert_path.display()),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!(
                "TLS certificate file '{}' contains no certificates",
                cert_path.display()
            ),
        });
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
        GatewayConfigError::InvalidConfig {
            detail: format!("invalid TLS private key PEM '{}': {e}", key_path.display()),
        }
    })?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| GatewayConfigError::InvalidConfig {
            detail: format!("rustls protocol versions: {e}"),
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| GatewayConfigError::InvalidConfig {
            detail: format!("invalid TLS cert/key pair: {e}"),
        })?;
    Ok(Arc::new(server_cfg))
}

/// Loads a self-hosted [`GatewayConfig`] and optional [`CanaryScheduleConfig`].
pub fn load_gateway_runtime_with_env<F>(
    path: &Path,
    env_lookup: F,
) -> Result<(SocketAddr, GatewayConfig, Option<CanaryScheduleConfig>), GatewayConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let (listen, cfg, canary, _tiers) = load_gateway_runtime_inner(path, env_lookup)?;
    Ok((listen, cfg, canary))
}

fn load_gateway_runtime_inner<F>(
    path: &Path,
    env_lookup: F,
) -> Result<
    (
        SocketAddr,
        GatewayConfig,
        Option<CanaryScheduleConfig>,
        BTreeSet<RiskTier>,
    ),
    GatewayConfigError,
>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_bytes = read_regular_file_capped(path, MAX_CONFIG_FILE_BYTES, false)?;
    let raw = String::from_utf8(raw_bytes).map_err(|e| GatewayConfigError::Parse {
        detail: format!("config file is not valid UTF-8: {e}"),
    })?;
    let file_cfg: GatewayFileConfig =
        serde_json::from_str(&raw).map_err(|e| GatewayConfigError::Parse {
            detail: e.to_string(),
        })?;

    if !is_safe_config_identifier(&file_cfg.signing_key_id) {
        return Err(GatewayConfigError::InvalidConfig {
            detail:
                "signing_key_id must be non-empty, trimmed, and free of control/invisible chars"
                    .to_owned(),
        });
    }
    if !is_safe_config_identifier(&file_cfg.upstream_provider) {
        return Err(GatewayConfigError::InvalidConfig {
            detail:
                "upstream_provider must be non-empty, trimmed, and free of control/invisible chars"
                    .to_owned(),
        });
    }
    let upstream_base_url = file_cfg.upstream_base_url.trim().to_owned();
    if !is_safe_upstream_url(&upstream_base_url) {
        return Err(GatewayConfigError::InvalidConfig {
            detail: format!(
                "upstream_base_url for '{}' must use https:// or loopback http://",
                file_cfg.upstream_provider
            ),
        });
    }
    let listen: SocketAddr =
        file_cfg
            .listen
            .parse()
            .map_err(|e| GatewayConfigError::InvalidListenAddr {
                raw: file_cfg.listen.clone(),
                detail: format!("{e}"),
            })?;

    let signing_key = load_signing_key(&file_cfg, &env_lookup)?;
    let tls_server_config = match (
        file_cfg.tls_cert_path.as_deref(),
        file_cfg.tls_key_path.as_deref(),
    ) {
        (Some(cert_p), Some(key_p)) => {
            if cert_p.trim().is_empty() || key_p.trim().is_empty() {
                return Err(GatewayConfigError::InvalidConfig {
                    detail: "tls_cert_path and tls_key_path must not be empty".to_owned(),
                });
            }
            Some(load_tls_server_config(Path::new(cert_p), Path::new(key_p))?)
        }
        (None, None) => None,
        _ => {
            return Err(GatewayConfigError::InvalidConfig {
                detail: "set both tls_cert_path and tls_key_path or neither".to_owned(),
            });
        }
    };

    let hmac_raw = env_lookup(&file_cfg.hmac_secret_env).ok_or_else(|| {
        GatewayConfigError::MissingSecretEnv {
            name: file_cfg.hmac_secret_env.clone(),
        }
    })?;
    let hmac_secret = Zeroizing::new(hmac_raw.into_bytes());
    if hmac_secret.len() < MIN_HMAC_SECRET_BYTES
        || hmac_secret
            .iter()
            .all(|&b| b == 0 || b.is_ascii_whitespace())
    {
        return Err(GatewayConfigError::EmptySecret {
            field: file_cfg.hmac_secret_env.clone(),
            min_bytes: MIN_HMAC_SECRET_BYTES,
        });
    }

    let mut key_shards = UpstreamKeyShards::new();
    for (tier, env_name) in &file_cfg.upstream_shards {
        let val = Zeroizing::new(env_lookup(env_name).ok_or_else(|| {
            GatewayConfigError::MissingSecretEnv {
                name: env_name.clone(),
            }
        })?);
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err(GatewayConfigError::EmptySecret {
                field: env_name.clone(),
                min_bytes: 1,
            });
        }
        if trimmed.chars().any(char::is_control) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: format!("upstream shard secret '{env_name}' contains control characters"),
            });
        }
        key_shards.insert(*tier, trimmed.to_owned());
    }

    let mut tenants = TenantRegistry::new();
    let metered = MeteredLedger::new();
    let pack = PackLedger::new(file_cfg.pack_caps);
    let now_secs = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    let mut restored_metered_ids: BTreeSet<String> = BTreeSet::new();
    let billing_state_path = if let Some(ref raw_path) = file_cfg.billing_state_path {
        if raw_path.trim().is_empty() {
            return Err(GatewayConfigError::InvalidConfig {
                detail: "billing_state_path must not be empty".to_owned(),
            });
        }
        let state_path = PathBuf::from(raw_path);
        if let Some(snapshot) = load_billing_snapshot(&state_path)
            .map_err(|detail| GatewayConfigError::InvalidConfig { detail })?
        {
            restored_metered_ids.extend(snapshot.metered_balances_micros.keys().cloned());
            metered
                .restore_balances(&snapshot.metered_balances_micros)
                .map_err(|e| GatewayConfigError::InvalidConfig {
                    detail: e.to_string(),
                })?;
            pack.restore_events(&snapshot.pack_events, now_secs)
                .map_err(|e| GatewayConfigError::InvalidConfig {
                    detail: e.to_string(),
                })?;
        }
        Some(BillingStateFile::new(state_path))
    } else {
        None
    };
    let mut seen_ids = BTreeSet::new();
    let mut seen_key_hashes: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut tenant_tiers: BTreeSet<RiskTier> = BTreeSet::new();
    for entry in &file_cfg.tenants {
        tenant_tiers.insert(entry.risk_tier);
        if !is_safe_config_identifier(&entry.tenant_id) {
            return Err(GatewayConfigError::InvalidTenantToken {
                tenant_id: entry.tenant_id.clone(),
                detail: "tenant_id must be non-empty, trimmed, and free of control/invisible chars"
                    .to_owned(),
            });
        }
        if !is_safe_config_identifier(&entry.zdr_contract_id) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: format!(
                    "tenant '{}' zdr_contract_id must be non-empty, trimmed, and free of control/invisible chars",
                    entry.tenant_id
                ),
            });
        }
        if !seen_ids.insert(entry.tenant_id.as_str()) {
            return Err(GatewayConfigError::DuplicateTenant {
                tenant_id: entry.tenant_id.clone(),
            });
        }
        if key_shards.key_for(entry.risk_tier).is_none() {
            return Err(GatewayConfigError::MissingUpstreamShard {
                tier: entry.risk_tier,
            });
        }
        if entry.max_rpm == Some(0) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: format!("tenant '{}' max_rpm must be >= 1", entry.tenant_id),
            });
        }
        if entry.max_tpm == Some(0) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: format!("tenant '{}' max_tpm must be >= 1", entry.tenant_id),
            });
        }
        match (entry.key_sha256.as_deref(), entry.token_env.as_deref()) {
            (Some(hex_digest), None) => {
                let digest = decode_hex_32(hex_digest, "key_sha256")?;
                if digest == [0u8; 32] {
                    return Err(GatewayConfigError::InvalidTenantToken {
                        tenant_id: entry.tenant_id.clone(),
                        detail: "key_sha256 must not be all-zero".to_owned(),
                    });
                }
                if !seen_key_hashes.insert(digest) {
                    return Err(GatewayConfigError::InvalidTenantToken {
                        tenant_id: entry.tenant_id.clone(),
                        detail: "duplicate tenant credential hash".to_owned(),
                    });
                }
                tenants.register_key_sha256(
                    &entry.tenant_id,
                    digest,
                    entry.mode,
                    entry.risk_tier,
                    &entry.zdr_contract_id,
                );
            }
            (None, Some(env_name)) => {
                let token = Zeroizing::new(env_lookup(env_name).ok_or_else(|| {
                    GatewayConfigError::MissingSecretEnv {
                        name: env_name.to_owned(),
                    }
                })?);
                let trimmed = token.trim();
                if !trimmed.starts_with("srx_gw_")
                    || trimmed.len() < 12
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(GatewayConfigError::InvalidTenantToken {
                        tenant_id: entry.tenant_id.clone(),
                        detail: "token must start with 'srx_gw_', be >= 12 bytes, and contain no control chars".to_owned(),
                    });
                }
                let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
                if !seen_key_hashes.insert(digest) {
                    return Err(GatewayConfigError::InvalidTenantToken {
                        tenant_id: entry.tenant_id.clone(),
                        detail: "duplicate tenant credential hash".to_owned(),
                    });
                }
                tenants.register_key(
                    &entry.tenant_id,
                    trimmed,
                    entry.mode,
                    entry.risk_tier,
                    &entry.zdr_contract_id,
                );
            }
            _ => {
                return Err(GatewayConfigError::InvalidTenantToken {
                    tenant_id: entry.tenant_id.clone(),
                    detail: "set strictly one of key_sha256 or token_env".to_owned(),
                });
            }
        }
        tenants.set_tenant_max_rpm(&entry.tenant_id, entry.max_rpm);
        tenants.set_tenant_max_tpm(&entry.tenant_id, entry.max_tpm);
        let mut allowed_models = Vec::with_capacity(entry.allowed_models.len());
        for raw_model in &entry.allowed_models {
            let trimmed = raw_model.trim();
            if !is_safe_config_identifier(trimmed) {
                return Err(GatewayConfigError::InvalidConfig {
                    detail: format!(
                        "tenant '{}' allowed_models entries must be non-empty and free of control/invisible chars",
                        entry.tenant_id
                    ),
                });
            }
            allowed_models.push(trimmed.to_owned());
        }
        tenants.set_tenant_allowed_models(&entry.tenant_id, allowed_models);
        if entry.mode == GatewayMode::Metered
            && entry.initial_credit_micros > 0
            && !restored_metered_ids.contains(&entry.tenant_id)
        {
            metered
                .credit(&entry.tenant_id, entry.initial_credit_micros)
                .map_err(|e| GatewayConfigError::InvalidConfig {
                    detail: e.to_string(),
                })?;
        }
    }

    if let Some(ref canary) = file_cfg.canary
        && canary.enabled
    {
        if key_shards.key_for(canary.risk_tier).is_none() {
            return Err(GatewayConfigError::MissingUpstreamShard {
                tier: canary.risk_tier,
            });
        }
        let expected_hash = decode_hex_32(
            &canary.expected_canonical_sha256,
            "canary.expected_canonical_sha256",
        )?;
        if expected_hash == [0u8; 32] {
            return Err(GatewayConfigError::InvalidHexSeed {
                field: "canary.expected_canonical_sha256",
            });
        }
        if canary.interval_secs == 0 {
            return Err(GatewayConfigError::InvalidConfig {
                detail: "canary.interval_secs must be >= 1".to_owned(),
            });
        }
        if !is_safe_config_identifier(canary.probe_id.trim())
            || !is_safe_config_identifier(canary.model_id.trim())
            || canary.prompt.trim().is_empty()
        {
            return Err(GatewayConfigError::InvalidConfig {
                detail:
                    "canary probe_id, model_id, and prompt must be non-empty without control/invisible chars"
                        .to_owned(),
            });
        }
    }

    let mut seen_providers = BTreeSet::new();
    seen_providers.insert(file_cfg.upstream_provider.clone());
    let mut fallback_upstreams = Vec::with_capacity(file_cfg.fallback_upstreams.len());
    for entry in &file_cfg.fallback_upstreams {
        let prov = entry.provider.trim();
        let url = entry.base_url.trim();
        if !is_safe_config_identifier(prov) || url.is_empty() {
            return Err(GatewayConfigError::InvalidConfig {
                detail: "fallback_upstreams entries require safe non-empty provider and base_url"
                    .to_owned(),
            });
        }
        if !seen_providers.insert(prov.to_owned()) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: format!("duplicate upstream provider '{prov}' in fallback_upstreams"),
            });
        }
        if !is_safe_upstream_url(url) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: format!(
                    "fallback upstream '{prov}' base_url must use https:// or loopback http://"
                ),
            });
        }
        let fallback_shards = if entry.upstream_shards.is_empty() {
            None
        } else {
            let mut shards = UpstreamKeyShards::new();
            for (tier, env_name) in &entry.upstream_shards {
                let val = Zeroizing::new(env_lookup(env_name).ok_or_else(|| {
                    GatewayConfigError::MissingSecretEnv {
                        name: env_name.clone(),
                    }
                })?);
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(GatewayConfigError::EmptySecret {
                        field: env_name.clone(),
                        min_bytes: 1,
                    });
                }
                if trimmed.chars().any(char::is_control) {
                    return Err(GatewayConfigError::InvalidConfig {
                        detail: format!(
                            "fallback upstream shard secret '{env_name}' contains control characters"
                        ),
                    });
                }
                shards.insert(*tier, trimmed.to_owned());
            }
            Some(shards)
        };
        let mut model_map = BTreeMap::new();
        for (from_model, to_model) in &entry.model_map {
            let from_trimmed = from_model.trim();
            let to_trimmed = to_model.trim();
            if !is_safe_config_identifier(from_trimmed) || !is_safe_config_identifier(to_trimmed) {
                return Err(GatewayConfigError::InvalidConfig {
                    detail: format!(
                        "fallback upstream '{prov}' model_map keys and values must be non-empty without control/invisible chars"
                    ),
                });
            }
            model_map.insert(from_trimmed.to_owned(), to_trimmed.to_owned());
        }
        fallback_upstreams.push(UpstreamTarget {
            provider: prov.to_owned(),
            base_url: url.to_owned(),
            key_shards: fallback_shards,
            model_map,
        });
    }

    let model_prices = ModelPriceTable::new();
    for (raw_model, price) in &file_cfg.model_prices {
        let trimmed = raw_model.trim();
        if !is_safe_config_identifier(trimmed) {
            return Err(GatewayConfigError::InvalidConfig {
                detail: "model_prices keys must be non-empty without control/invisible chars"
                    .to_owned(),
            });
        }
        model_prices.insert(trimmed, *price);
    }

    let cfg = GatewayConfig {
        upstream_base_url,
        upstream_provider: file_cfg.upstream_provider,
        fallback_upstreams,
        signing_key_id: file_cfg.signing_key_id,
        signing_key,
        hmac_secret,
        tenants,
        key_shards,
        metered,
        pack,
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path,
        tls_server_config,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: BurstTpmLimiter::new(),
        model_prices,
        in_price_per_mtok_micros: file_cfg.in_price_per_mtok_micros,
        out_price_per_mtok_micros: file_cfg.out_price_per_mtok_micros,
    };
    Ok((listen, cfg, file_cfg.canary, tenant_tiers))
}

/// Validates `path` and atomically reloads tenant auth records, model allowlists, and model prices.
/// Existing metered balances are preserved; newly added metered tenants receive `initial_credit_micros`.
pub fn reload_live_policy_with_env<F>(
    cfg: &Arc<GatewayConfig>,
    path: &Path,
    env_lookup: F,
) -> Result<(), GatewayConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let (_listen, new_cfg, _canary, reloaded_tiers) =
        match load_gateway_runtime_inner(path, env_lookup) {
            Ok(quad) => quad,
            Err(err) => {
                cfg.metrics.inc(&cfg.metrics.config_reloads_failed_total);
                return Err(err);
            }
        };
    for tier in reloaded_tiers {
        if cfg.key_shards.key_for(tier).is_none() {
            cfg.metrics.inc(&cfg.metrics.config_reloads_failed_total);
            return Err(GatewayConfigError::MissingUpstreamShard { tier });
        }
    }
    let balances = match new_cfg.metered.export_balances() {
        Ok(b) => b,
        Err(err) => {
            cfg.metrics.inc(&cfg.metrics.config_reloads_failed_total);
            return Err(GatewayConfigError::InvalidConfig {
                detail: err.to_string(),
            });
        }
    };
    let mut created_any = false;
    for (tenant_id, bal) in balances {
        if bal > 0 {
            match cfg.metered.credit_if_absent(&tenant_id, bal) {
                Ok(true) => created_any = true,
                Ok(false) => {}
                Err(err) => {
                    cfg.metrics.inc(&cfg.metrics.config_reloads_failed_total);
                    return Err(GatewayConfigError::InvalidConfig {
                        detail: err.to_string(),
                    });
                }
            }
        }
    }
    if created_any {
        cfg.persist_billing_snapshot();
    }
    cfg.tenants.replace_from(&new_cfg.tenants);
    cfg.model_prices.replace_from(&new_cfg.model_prices);
    cfg.metrics.inc(&cfg.metrics.config_reloads_total);
    Ok(())
}

/// Reloads tenant auth records, model allowlists, and model prices using process environment variables.
pub fn reload_live_policy(cfg: &Arc<GatewayConfig>, path: &Path) -> Result<(), GatewayConfigError> {
    reload_live_policy_with_env(cfg, path, |k| std::env::var(k).ok())
}

/// Loads a self-hosted [`GatewayConfig`] and optional [`CanaryScheduleConfig`] from process env.
pub fn load_gateway_runtime(
    path: &Path,
) -> Result<(SocketAddr, GatewayConfig, Option<CanaryScheduleConfig>), GatewayConfigError> {
    load_gateway_runtime_with_env(path, |k| std::env::var(k).ok())
}

/// Loads a self-hosted [`GatewayConfig`] using `env_lookup` for secret environment variables.
pub fn load_gateway_config_with_env<F>(
    path: &Path,
    env_lookup: F,
) -> Result<(SocketAddr, GatewayConfig), GatewayConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let (listen, cfg, _canary) = load_gateway_runtime_with_env(path, env_lookup)?;
    Ok((listen, cfg))
}

/// Loads a self-hosted [`GatewayConfig`] reading secrets from the process environment.
pub fn load_gateway_config(path: &Path) -> Result<(SocketAddr, GatewayConfig), GatewayConfigError> {
    load_gateway_config_with_env(path, |k| std::env::var(k).ok())
}

/// Returns the 64-character lowercase hex Ed25519 verifying key for pinning in Sharbh.
pub fn verifying_key_hex(cfg: &GatewayConfig) -> String {
    encode_hex_lower(&cfg.signing_key.verifying_key().to_bytes())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ensure_no_symlink_existing_ancestor(dir: &Path) -> Result<(), GatewayConfigError> {
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(GatewayConfigError::SymlinkRejected {
                        path: p.display().to_string(),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(GatewayConfigError::Io {
                        path: p.display().to_string(),
                        detail: "output parent must be a real directory".to_owned(),
                    });
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => cur = p.parent(),
            Err(e) => {
                return Err(GatewayConfigError::Io {
                    path: p.display().to_string(),
                    detail: e.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn write_private_secret_file(
    path: &Path,
    bytes: &[u8],
    force: bool,
    restrict_new_parent: bool,
) -> Result<(), GatewayConfigError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(GatewayConfigError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if !meta.file_type().is_file() {
            return Err(GatewayConfigError::Io {
                path: path.display().to_string(),
                detail: "output path must be a regular file".to_owned(),
            });
        }
        if !force {
            return Err(GatewayConfigError::KeyFileExists {
                path: path.display().to_string(),
            });
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(pm) => {
            if pm.file_type().is_symlink() {
                return Err(GatewayConfigError::SymlinkRejected {
                    path: parent.display().to_string(),
                });
            }
            if !pm.file_type().is_dir() {
                return Err(GatewayConfigError::Io {
                    path: parent.display().to_string(),
                    detail: "output parent must be a real directory".to_owned(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_no_symlink_existing_ancestor(parent)?;
            fs::create_dir_all(parent).map_err(|err| GatewayConfigError::Io {
                path: parent.display().to_string(),
                detail: err.to_string(),
            })?;
            let pm = fs::symlink_metadata(parent).map_err(|err| GatewayConfigError::Io {
                path: parent.display().to_string(),
                detail: err.to_string(),
            })?;
            if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                return Err(GatewayConfigError::SymlinkRejected {
                    path: parent.display().to_string(),
                });
            }
            #[cfg(unix)]
            if restrict_new_parent {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    GatewayConfigError::Io {
                        path: parent.display().to_string(),
                        detail: err.to_string(),
                    }
                })?;
            }
            #[cfg(not(unix))]
            let _ = restrict_new_parent;
        }
        Err(e) => {
            return Err(GatewayConfigError::Io {
                path: parent.display().to_string(),
                detail: e.to_string(),
            });
        }
    }

    let write_to = if force {
        let seq = SECRET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        parent.join(format!(
            ".srx-gateway-secret.tmp.{}.{seq}",
            std::process::id()
        ))
    } else {
        path.to_path_buf()
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts.open(&write_to).map_err(|e| {
        if !force && e.kind() == std::io::ErrorKind::AlreadyExists {
            GatewayConfigError::KeyFileExists {
                path: path.display().to_string(),
            }
        } else {
            GatewayConfigError::Io {
                path: write_to.display().to_string(),
                detail: e.to_string(),
            }
        }
    })?;

    let write_res: Result<(), GatewayConfigError> = (|| {
        let meta = file.metadata().map_err(|e| GatewayConfigError::Io {
            path: write_to.display().to_string(),
            detail: e.to_string(),
        })?;
        if !meta.file_type().is_file() {
            return Err(GatewayConfigError::Io {
                path: write_to.display().to_string(),
                detail: "created target is not a regular file".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| GatewayConfigError::Io {
                    path: write_to.display().to_string(),
                    detail: e.to_string(),
                })?;
        }
        file.write_all(bytes).map_err(|e| GatewayConfigError::Io {
            path: write_to.display().to_string(),
            detail: e.to_string(),
        })?;
        file.sync_all().map_err(|e| GatewayConfigError::Io {
            path: write_to.display().to_string(),
            detail: e.to_string(),
        })?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&write_to);
        return Err(err);
    }

    if force {
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            let _ = fs::remove_file(&write_to);
            return Err(GatewayConfigError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if let Err(e) = fs::rename(&write_to, path) {
            let _ = fs::remove_file(&write_to);
            return Err(GatewayConfigError::Io {
                path: path.display().to_string(),
                detail: e.to_string(),
            });
        }
    }
    Ok(())
}

/// Generates a CSPRNG Ed25519 signing seed file (`0600` on Unix) and returns its public key hex.
pub fn generate_signing_key_file(path: &Path, force: bool) -> Result<String, GatewayConfigError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| GatewayConfigError::EntropyFailed {
        detail: e.to_string(),
    })?;
    let mut hex_line = Zeroizing::new(encode_hex_lower(&*seed));
    hex_line.push('\n');
    write_private_secret_file(path, hex_line.as_bytes(), force, false)?;
    let sk = SigningKey::from_bytes(&seed);
    Ok(encode_hex_lower(&sk.verifying_key().to_bytes()))
}

/// Generates a CSPRNG `srx_gw_<64-hex>` Bearer token file (`0600` on Unix) and returns only its `key_sha256`.
pub fn generate_tenant_token_file(path: &Path, force: bool) -> Result<String, GatewayConfigError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw).map_err(|e| GatewayConfigError::EntropyFailed {
        detail: e.to_string(),
    })?;
    let token = Zeroizing::new(format!("srx_gw_{}", encode_hex_lower(&*raw)));
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let digest_hex = encode_hex_lower(&digest);
    let token_line = Zeroizing::new(format!("{}\n", *token));
    write_private_secret_file(path, token_line.as_bytes(), force, true)?;
    Ok(digest_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_generation_and_bounded_reads_reject_symlinks() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-gateway-cfg-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let key_path = dir.join("signing.key");
        let pk1 = match generate_signing_key_file(&key_path, false) {
            Ok(pk) => pk,
            Err(e) => panic!("gen key failed: {e}"),
        };
        assert_eq!(pk1.len(), 64);
        assert!(matches!(
            generate_signing_key_file(&key_path, false),
            Err(GatewayConfigError::KeyFileExists { .. })
        ));
        let pk2 = match generate_signing_key_file(&key_path, true) {
            Ok(pk) => pk,
            Err(e) => panic!("force gen key failed: {e}"),
        };
        assert_eq!(pk2.len(), 64);

        #[cfg(unix)]
        {
            let link_key = dir.join("link.key");
            if let Err(e) = std::os::unix::fs::symlink(&key_path, &link_key) {
                panic!("symlink key failed: {e}");
            }
            assert!(matches!(
                generate_signing_key_file(&link_key, true),
                Err(GatewayConfigError::SymlinkRejected { .. })
            ));
            assert!(matches!(
                read_regular_file_capped(&link_key, 4096, true),
                Err(GatewayConfigError::SymlinkRejected { .. })
            ));

            let link_dir = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(matches!(
                generate_signing_key_file(&link_dir.join("k.key"), true),
                Err(GatewayConfigError::SymlinkRejected { .. })
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_loader_rejects_weak_secrets_unsafe_identifiers_and_duplicate_tenant_hashes() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-gateway-cfg-harden-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let cfg_path = dir.join("gateway.json");
        let valid_seed = "11".repeat(32);
        let zero_seed = "00".repeat(32);
        let valid_hash = "aa".repeat(32);

        let base_cfg = || GatewayFileConfig {
            listen: "127.0.0.1:8080".to_owned(),
            upstream_base_url: "  https://api.example.com  ".to_owned(),
            upstream_provider: "together".to_owned(),
            fallback_upstreams: vec![],
            signing_key_id: "gw-1".to_owned(),
            signing_key_path: None,
            signing_key_hex_env: Some("GW_SK".to_owned()),
            hmac_secret_env: "GW_HMAC".to_owned(),
            in_price_per_mtok_micros: 100,
            out_price_per_mtok_micros: 200,
            model_prices: BTreeMap::new(),
            pack_caps: PackCaps::default(),
            tenants: vec![TenantFileEntry {
                tenant_id: "t1".to_owned(),
                key_sha256: Some(valid_hash.clone()),
                token_env: None,
                mode: GatewayMode::Metered,
                risk_tier: RiskTier::Vetted,
                zdr_contract_id: "dpa-1".to_owned(),
                initial_credit_micros: 100,
                max_rpm: None,
                max_tpm: None,
                allowed_models: vec![],
            }],
            upstream_shards: BTreeMap::from([(RiskTier::Vetted, "GW_SHARD".to_owned())]),
            billing_state_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            canary: None,
        };
        let env_map = |sk: &str, hmac: &str, shard: &str| {
            let sk = sk.to_owned();
            let hmac = hmac.to_owned();
            let shard = shard.to_owned();
            move |k: &str| match k {
                "GW_SK" => Some(sk.clone()),
                "GW_HMAC" => Some(hmac.clone()),
                "GW_SHARD" => Some(shard.clone()),
                _ => None,
            }
        };
        let write_cfg = |c: &GatewayFileConfig| {
            let json = serde_json::to_vec(c).unwrap_or_else(|e| panic!("serialize: {e}"));
            if let Err(e) = fs::write(&cfg_path, json) {
                panic!("write cfg: {e}");
            }
        };

        // Valid config trims upstream_base_url cleanly.
        write_cfg(&base_cfg());
        let (_addr, loaded, _) = load_gateway_runtime_with_env(
            &cfg_path,
            env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
        )
        .unwrap_or_else(|e| panic!("expected valid cfg: {e}"));
        assert_eq!(loaded.upstream_base_url, "https://api.example.com");

        // All-zero signing seed rejected.
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&zero_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        // All-whitespace HMAC secret rejected.
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "                ", "sk_live_ok"),
            )
            .is_err()
        );

        // Control char in upstream API shard rejected.
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live\r\nbad"),
            )
            .is_err()
        );

        // Empty upstream_provider or unsafe signing_key_id or empty zdr_contract_id rejected.
        let mut bad_prov = base_cfg();
        bad_prov.upstream_provider = "together\n".to_owned();
        write_cfg(&bad_prov);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        let mut bad_zdr = base_cfg();
        bad_zdr.tenants[0].zdr_contract_id = String::new();
        write_cfg(&bad_zdr);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        // All-zero key_sha256 rejected.
        let mut zero_key = base_cfg();
        zero_key.tenants[0].key_sha256 = Some(zero_seed.clone());
        write_cfg(&zero_key);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        // Duplicate tenant key_sha256 rejected.
        let mut dup_hash = base_cfg();
        let mut t2 = dup_hash.tenants[0].clone();
        t2.tenant_id = "t2".to_owned();
        dup_hash.tenants.push(t2);
        write_cfg(&dup_hash);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        // Unicode Tag / line-separator / Hangul filler in model names and canary fields rejected.
        let mut bad_model = base_cfg();
        bad_model.tenants[0].allowed_models = vec!["gpt-4\u{E0061}".to_owned()];
        write_cfg(&bad_model);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        let mut bad_canary = base_cfg();
        bad_canary.canary = Some(CanaryScheduleConfig {
            enabled: true,
            interval_secs: 0,
            risk_tier: RiskTier::Vetted,
            probe_id: "p1".to_owned(),
            model_id: "m1".to_owned(),
            prompt: "ping".to_owned(),
            required_json_keys: vec![],
            expected_canonical_sha256: valid_hash.clone(),
        });
        write_cfg(&bad_canary);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        let mut zero_canary = base_cfg();
        zero_canary.canary = Some(CanaryScheduleConfig {
            enabled: true,
            interval_secs: 60,
            risk_tier: RiskTier::Vetted,
            probe_id: "p1".to_owned(),
            model_id: "m1".to_owned(),
            prompt: "ping".to_owned(),
            required_json_keys: vec![],
            expected_canonical_sha256: zero_seed.clone(),
        });
        write_cfg(&zero_canary);
        assert!(
            load_gateway_runtime_with_env(
                &cfg_path,
                env_map(&valid_seed, "0123456789abcdef-secret", "sk_live_ok"),
            )
            .is_err()
        );

        // Live reload fails closed if a reloaded tenant requires a RiskTier absent from live key_shards.
        let live_cfg = Arc::new(loaded);
        let mut reload_new_tier = base_cfg();
        reload_new_tier
            .upstream_shards
            .insert(RiskTier::Quarantine, "GW_SHARD_QUAR".to_owned());
        reload_new_tier.tenants.push(TenantFileEntry {
            tenant_id: "t-quar".to_owned(),
            key_sha256: Some("bb".repeat(32)),
            token_env: None,
            mode: GatewayMode::Metered,
            risk_tier: RiskTier::Quarantine,
            zdr_contract_id: "dpa-quar".to_owned(),
            initial_credit_micros: 100,
            max_rpm: None,
            max_tpm: None,
            allowed_models: vec![],
        });
        write_cfg(&reload_new_tier);
        let reload_res = reload_live_policy_with_env(&live_cfg, &cfg_path, |k| match k {
            "GW_SK" => Some(valid_seed.clone()),
            "GW_HMAC" => Some("0123456789abcdef-secret".to_owned()),
            "GW_SHARD" => Some("sk_live_ok".to_owned()),
            "GW_SHARD_QUAR" => Some("sk_live_quar".to_owned()),
            _ => None,
        });
        assert!(matches!(
            reload_res,
            Err(GatewayConfigError::MissingUpstreamShard {
                tier: RiskTier::Quarantine
            })
        ));

        #[cfg(unix)]
        {
            let real_sub = dir.join("real_sub");
            if let Err(e) = fs::create_dir_all(&real_sub) {
                panic!("mkdir failed: {e}");
            }
            let link_sub = dir.join("link_sub");
            if let Err(e) = std::os::unix::fs::symlink(&real_sub, &link_sub) {
                panic!("symlink failed: {e}");
            }
            assert!(matches!(
                generate_signing_key_file(&link_sub.join("deep").join("signing.key"), false),
                Err(GatewayConfigError::SymlinkRejected { .. })
            ));
            assert!(!real_sub.join("deep").exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
