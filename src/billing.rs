//! `metered` prepaid reservation ledger and `pack` rolling-window quota engine.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Schema version written to persisted [`BillingLedgerSnapshot`] JSON files.
pub const BILLING_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
const MAX_BILLING_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

/// Maximum concurrent streams allowed on one `pack` subscription (`ADR-0014`).
pub const PACK_MAX_CONCURRENT_STREAMS: u32 = 2;
/// Cache-hit billing weight in basis points (`0.1x`).
pub const PACK_CACHE_HIT_WEIGHT_BPS: u16 = 1_000;
/// Interactive billing weight in basis points (`1.0x`).
pub const PACK_INTERACTIVE_WEIGHT_BPS: u16 = 10_000;
/// Off-peak preemptible batch weight in basis points (`0.35x`).
pub const PACK_BATCH_WEIGHT_BPS: u16 = 3_500;
/// Amber backpressure start threshold in basis points (`75%`).
pub const AMBER_THRESHOLD_LOW_BPS: u16 = 7_500;
/// Amber backpressure ceiling threshold in basis points (`95%`).
pub const AMBER_THRESHOLD_HIGH_BPS: u16 = 9_500;

const WINDOW_BURST_SECS: i64 = 60;
const WINDOW_5H_SECS: i64 = 5 * 3600;
const WINDOW_30D_SECS: i64 = 30 * 86_400;
const MAX_FUTURE_SKEW_SECS: i64 = 60;
const MAX_IDEMPOTENCY_ENTRIES: usize = 4_096;
const MAX_PACK_EVENTS_PER_TENANT: usize = 65_536;

fn is_within_pack_window(ts: i64, now_secs: i64) -> bool {
    ts <= now_secs.saturating_add(MAX_FUTURE_SKEW_SECS)
        && now_secs.saturating_sub(ts) < WINDOW_30D_SECS
}

/// Non-colliding billing modes exposed by Sharbh Gateway (`ADR-0014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayMode {
    Metered,
    Pack,
}

/// Backpressure state emitted in `x-srx-quota-state`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaBackpressureState {
    #[default]
    Green,
    Amber,
    Red,
}

impl QuotaBackpressureState {
    /// Returns the wire header string.
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Amber => "amber",
            Self::Red => "red",
        }
    }
}

/// Canonical quota window label emitted in `x-srx-limit-kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaWindowKind {
    Burst,
    Rolling5h,
    Rolling7d,
    Rolling30d,
}

impl QuotaWindowKind {
    /// Returns the wire header string.
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Burst => "burst",
            Self::Rolling5h => "rolling_5h",
            Self::Rolling7d => "rolling_7d",
            Self::Rolling30d => "rolling_30d",
        }
    }
}

/// Workload multiplier category for `pack` accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackWorkClass {
    CacheHit,
    Interactive,
    OffPeakBatch,
}

impl PackWorkClass {
    /// Returns basis-point multiplier (`0.1x`, `1.0x`, or `0.35x`).
    pub const fn weight_bps(self) -> u16 {
        match self {
            Self::CacheHit => PACK_CACHE_HIT_WEIGHT_BPS,
            Self::Interactive => PACK_INTERACTIVE_WEIGHT_BPS,
            Self::OffPeakBatch => PACK_BATCH_WEIGHT_BPS,
        }
    }
}

/// Computes weighted `wholesale_usd_micros` for a `pack` usage component.
pub fn weighted_pack_micros(raw_wholesale_micros: u64, class: PackWorkClass) -> u64 {
    let scaled = u128::from(raw_wholesale_micros).saturating_mul(u128::from(class.weight_bps()));
    u64::try_from(scaled.div_ceil(10_000)).unwrap_or(u64::MAX)
}

/// Computes worst-case pre-flight reservation (`prefill_estimate + max_output * out_price`).
pub fn estimate_worst_case_micros(
    prefill_tokens: u64,
    in_price_per_mtok_micros: u64,
    max_output_tokens: u64,
    out_price_per_mtok_micros: u64,
) -> u64 {
    let prefill = u128::from(prefill_tokens)
        .saturating_mul(u128::from(in_price_per_mtok_micros))
        .div_ceil(1_000_000);
    let output = u128::from(max_output_tokens)
        .saturating_mul(u128::from(out_price_per_mtok_micros))
        .div_ceil(1_000_000);
    u64::try_from(prefill.saturating_add(output)).unwrap_or(u64::MAX)
}

/// Errors emitted by `metered` and `pack` billing ledgers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BillingError {
    #[error("insufficient prepaid balance: need {needed_micros}, available {available_micros}")]
    InsufficientBalance {
        needed_micros: u64,
        available_micros: u64,
    },
    #[error("duplicate idempotency key '{key}' already active or settled")]
    DuplicateIdempotencyKey { key: String },
    #[error("active reservation cap ({max}) reached")]
    ReservationLimitExceeded { max: usize },
    #[error("unknown reservation id '{id}'")]
    UnknownReservation { id: String },
    #[error("bulk DarkFactory/Refinery wave denied on pack tier")]
    PackBulkWaveDenied,
    #[error("pack concurrent stream cap ({max}) reached")]
    PackStreamLimitExceeded { max: u32 },
    #[error("pack rolling quota exhausted ({window:?}) until {reset_at_secs}")]
    PackQuotaExhausted {
        window: QuotaWindowKind,
        reset_at_secs: i64,
    },
    #[error("billing ledger lock poisoned")]
    InternalLockPoisoned,
}

#[derive(Debug, Clone)]
struct MeteredAccount {
    balance_micros: u64,
    reserved_micros: u64,
}

#[derive(Debug, Clone)]
struct Reservation {
    tenant_id: String,
    reserved_micros: u64,
    settled: bool,
    settled_micros: u64,
}

#[derive(Debug, Default)]
struct MeteredState {
    accounts: BTreeMap<String, MeteredAccount>,
    reservations: BTreeMap<String, Reservation>,
    idempotency_order: VecDeque<String>,
}

/// Per-model input and output pricing override in USD micros per 1M tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPrice {
    pub in_price_per_mtok_micros: u64,
    pub out_price_per_mtok_micros: u64,
}

/// Thread-safe hot-reloadable table of per-model pricing overrides.
#[derive(Debug, Clone, Default)]
pub struct ModelPriceTable {
    inner: Arc<std::sync::RwLock<BTreeMap<String, ModelPrice>>>,
}

impl ModelPriceTable {
    /// Creates an empty pricing override table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates a pricing override for `model_id`.
    pub fn insert(&self, model_id: impl Into<String>, price: ModelPrice) {
        if let Ok(mut map) = self.inner.write() {
            map.insert(model_id.into(), price);
        }
    }

    /// Returns `(in_price_per_mtok_micros, out_price_per_mtok_micros)` for `model_id`,
    /// falling back to the provided defaults when no override exists.
    pub fn price_for(&self, model_id: &str, default_in: u64, default_out: u64) -> (u64, u64) {
        if let Ok(map) = self.inner.read()
            && let Some(p) = map.get(model_id)
        {
            return (p.in_price_per_mtok_micros, p.out_price_per_mtok_micros);
        }
        (default_in, default_out)
    }

    /// Atomically replaces all pricing overrides from `other` during live config reload.
    pub fn replace_from(&self, other: &Self) {
        if Arc::ptr_eq(&self.inner, &other.inner) {
            return;
        }
        let Ok(snapshot) = other.inner.read().map(|m| m.clone()) else {
            return;
        };
        if let Ok(mut map) = self.inner.write() {
            *map = snapshot;
        }
    }
}

/// Atomic prepaid reservation ledger with `Idempotency-Key` deduplication and bill-on-disconnect.
#[derive(Debug, Clone, Default)]
pub struct MeteredLedger {
    inner: Arc<Mutex<MeteredState>>,
}

impl MeteredLedger {
    /// Creates an empty prepaid ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Credits a tenant prepaid balance in USD micros.
    pub fn credit(&self, tenant_id: &str, amount_micros: u64) -> Result<u64, BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        let acct = st
            .accounts
            .entry(tenant_id.to_owned())
            .or_insert(MeteredAccount {
                balance_micros: 0,
                reserved_micros: 0,
            });
        acct.balance_micros = acct.balance_micros.saturating_add(amount_micros);
        Ok(acct.balance_micros)
    }

    /// Credits `amount_micros` only if `tenant_id` does not yet exist in the ledger.
    /// Returns `Ok(true)` when a new account was created and credited.
    pub fn credit_if_absent(
        &self,
        tenant_id: &str,
        amount_micros: u64,
    ) -> Result<bool, BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        if st.accounts.contains_key(tenant_id) {
            return Ok(false);
        }
        st.accounts.insert(
            tenant_id.to_owned(),
            MeteredAccount {
                balance_micros: amount_micros,
                reserved_micros: 0,
            },
        );
        Ok(true)
    }

    /// Returns currently spendable (unreserved) balance in USD micros.
    pub fn available_micros(&self, tenant_id: &str) -> Result<u64, BillingError> {
        let st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        Ok(st
            .accounts
            .get(tenant_id)
            .map(|a| a.balance_micros.saturating_sub(a.reserved_micros))
            .unwrap_or(0))
    }

    /// Atomically reserves worst-case request cost under an idempotency key.
    pub fn reserve(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        worst_case_micros: u64,
    ) -> Result<u64, BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        if st.reservations.contains_key(idempotency_key) {
            return Err(BillingError::DuplicateIdempotencyKey {
                key: idempotency_key.to_owned(),
            });
        }
        let acct = st
            .accounts
            .get(tenant_id)
            .ok_or(BillingError::InsufficientBalance {
                needed_micros: worst_case_micros,
                available_micros: 0,
            })?;
        let available = acct.balance_micros.saturating_sub(acct.reserved_micros);
        if available < worst_case_micros {
            return Err(BillingError::InsufficientBalance {
                needed_micros: worst_case_micros,
                available_micros: available,
            });
        }
        let mut scanned = 0usize;
        let max_scan = st.idempotency_order.len();
        while st.reservations.len() >= MAX_IDEMPOTENCY_ENTRIES && scanned < max_scan {
            let Some(oldest) = st.idempotency_order.pop_front() else {
                break;
            };
            scanned += 1;
            if st.reservations.get(&oldest).is_some_and(|r| r.settled) {
                st.reservations.remove(&oldest);
            } else {
                st.idempotency_order.push_back(oldest);
            }
        }
        if st.reservations.len() >= MAX_IDEMPOTENCY_ENTRIES {
            return Err(BillingError::ReservationLimitExceeded {
                max: MAX_IDEMPOTENCY_ENTRIES,
            });
        }
        let Some(acct) = st.accounts.get_mut(tenant_id) else {
            return Err(BillingError::InsufficientBalance {
                needed_micros: worst_case_micros,
                available_micros: 0,
            });
        };
        acct.reserved_micros = acct.reserved_micros.saturating_add(worst_case_micros);
        let remaining = acct.balance_micros.saturating_sub(acct.reserved_micros);
        st.idempotency_order.push_back(idempotency_key.to_owned());
        st.reservations.insert(
            idempotency_key.to_owned(),
            Reservation {
                tenant_id: tenant_id.to_owned(),
                reserved_micros: worst_case_micros,
                settled: false,
                settled_micros: 0,
            },
        );
        Ok(remaining)
    }

    /// Settles consumed cost (normal completion or mid-stream disconnect) and refunds excess reserve.
    pub fn settle(
        &self,
        idempotency_key: &str,
        actual_consumed_micros: u64,
    ) -> Result<(u64, u64), BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        let (already_settled, tenant_id, reserved, settled_micros) = {
            let res = st.reservations.get(idempotency_key).ok_or_else(|| {
                BillingError::UnknownReservation {
                    id: idempotency_key.to_owned(),
                }
            })?;
            (
                res.settled,
                res.tenant_id.clone(),
                res.reserved_micros,
                res.settled_micros,
            )
        };
        if already_settled {
            let remaining = st
                .accounts
                .get(&tenant_id)
                .map(|a| a.balance_micros.saturating_sub(a.reserved_micros))
                .unwrap_or(0);
            return Ok((settled_micros, remaining));
        }
        if !st.accounts.contains_key(&tenant_id) {
            return Err(BillingError::UnknownReservation {
                id: idempotency_key.to_owned(),
            });
        }
        let charge = actual_consumed_micros.min(reserved);
        if let Some(res) = st.reservations.get_mut(idempotency_key) {
            res.settled = true;
            res.settled_micros = charge;
        }
        let acct =
            st.accounts
                .get_mut(&tenant_id)
                .ok_or_else(|| BillingError::UnknownReservation {
                    id: idempotency_key.to_owned(),
                })?;
        acct.reserved_micros = acct.reserved_micros.saturating_sub(reserved);
        acct.balance_micros = acct.balance_micros.saturating_sub(charge);
        let remaining = acct.balance_micros.saturating_sub(acct.reserved_micros);
        Ok((charge, remaining))
    }

    /// Exports all tenant prepaid balances in USD micros for crash-safe persistence.
    pub fn export_balances(&self) -> Result<BTreeMap<String, u64>, BillingError> {
        let st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        Ok(st
            .accounts
            .iter()
            .map(|(k, v)| (k.clone(), v.balance_micros))
            .collect())
    }

    /// Restores tenant prepaid balances from a persisted snapshot with zero in-flight reserve.
    pub fn restore_balances(&self, balances: &BTreeMap<String, u64>) -> Result<(), BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        for (tenant_id, balance_micros) in balances {
            st.accounts.insert(
                tenant_id.clone(),
                MeteredAccount {
                    balance_micros: *balance_micros,
                    reserved_micros: 0,
                },
            );
        }
        Ok(())
    }

    /// Returns `(tenant_count, total_balance_micros, total_reserved_micros)` for gauges.
    pub fn snapshot_stats(&self) -> (usize, u64, u64) {
        let Ok(st) = self.inner.lock() else {
            return (0, 0, 0);
        };
        let mut total_balance = 0u64;
        let mut total_reserved = 0u64;
        for acct in st.accounts.values() {
            total_balance = total_balance.saturating_add(acct.balance_micros);
            total_reserved = total_reserved.saturating_add(acct.reserved_micros);
        }
        (st.accounts.len(), total_balance, total_reserved)
    }
}

/// Three-layer quota limits for a monthly `pack` subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PackCaps {
    pub burst_micros: u64,
    pub rolling_5h_micros: u64,
    pub rolling_30d_micros: u64,
    pub max_concurrent_streams: u32,
}

impl Default for PackCaps {
    fn default() -> Self {
        Self {
            burst_micros: 500_000,
            rolling_5h_micros: 2_500_000,
            rolling_30d_micros: 20_000_000,
            max_concurrent_streams: PACK_MAX_CONCURRENT_STREAMS,
        }
    }
}

/// Snapshot returned after admitting or recording `pack` usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackQuotaStatus {
    pub state: QuotaBackpressureState,
    pub remaining_micros: u64,
    pub reset_at_secs: i64,
    pub limit_kind: QuotaWindowKind,
}

#[derive(Debug, Default)]
struct PackTenantState {
    events: Vec<(i64, u64)>,
    active_streams: u32,
}

#[derive(Debug, Default)]
struct PackState {
    tenants: BTreeMap<String, PackTenantState>,
}

/// Rolling-window `pack` quota engine enforcing `<= 2` streams, bulk denial, and amber state.
#[derive(Debug, Clone)]
pub struct PackLedger {
    caps: PackCaps,
    inner: Arc<Mutex<PackState>>,
}

impl PackLedger {
    /// Creates a `pack` ledger with the supplied three-layer caps.
    pub fn new(caps: PackCaps) -> Self {
        Self {
            caps,
            inner: Arc::new(Mutex::new(PackState::default())),
        }
    }

    /// Acquires one concurrent stream slot and rejects bulk waves or exhausted windows.
    pub fn acquire_stream(
        &self,
        tenant_id: &str,
        is_bulk_wave: bool,
        now_secs: i64,
    ) -> Result<(StreamSlotGuard, PackQuotaStatus), BillingError> {
        if is_bulk_wave {
            return Err(BillingError::PackBulkWaveDenied);
        }
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        let tenant = st.tenants.entry(tenant_id.to_owned()).or_default();
        let status = self.evaluate_locked(tenant, now_secs)?;
        if tenant.active_streams >= self.caps.max_concurrent_streams {
            return Err(BillingError::PackStreamLimitExceeded {
                max: self.caps.max_concurrent_streams,
            });
        }
        tenant.active_streams = tenant.active_streams.saturating_add(1);
        let guard = StreamSlotGuard {
            tenant_id: tenant_id.to_owned(),
            inner: Arc::clone(&self.inner),
        };
        Ok((guard, status))
    }

    /// Records weighted `wholesale_usd_micros` usage and returns updated backpressure status.
    pub fn record_usage(
        &self,
        tenant_id: &str,
        weighted_micros: u64,
        now_secs: i64,
    ) -> Result<PackQuotaStatus, BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        let tenant = st.tenants.entry(tenant_id.to_owned()).or_default();
        tenant
            .events
            .retain(|(ts, _)| is_within_pack_window(*ts, now_secs));
        if tenant.events.len() >= MAX_PACK_EVENTS_PER_TENANT {
            compact_pack_events(&mut tenant.events, now_secs);
        }
        tenant.events.push((now_secs, weighted_micros));
        Ok(self.compute_status(tenant, now_secs))
    }

    /// Exports rolling 30-day usage events per tenant for crash-safe persistence.
    pub fn export_events(
        &self,
        now_secs: i64,
    ) -> Result<BTreeMap<String, Vec<(i64, u64)>>, BillingError> {
        let st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        let mut out = BTreeMap::new();
        for (tenant_id, tenant) in &st.tenants {
            let kept: Vec<(i64, u64)> = tenant
                .events
                .iter()
                .copied()
                .filter(|(ts, _)| is_within_pack_window(*ts, now_secs))
                .collect();
            if !kept.is_empty() {
                out.insert(tenant_id.clone(), kept);
            }
        }
        Ok(out)
    }

    /// Restores rolling 30-day usage events from a persisted snapshot with zero active streams.
    pub fn restore_events(
        &self,
        events: &BTreeMap<String, Vec<(i64, u64)>>,
        now_secs: i64,
    ) -> Result<(), BillingError> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| BillingError::InternalLockPoisoned)?;
        for (tenant_id, list) in events {
            let mut kept: Vec<(i64, u64)> = list
                .iter()
                .copied()
                .filter(|(ts, _)| is_within_pack_window(*ts, now_secs))
                .collect();
            if kept.len() > MAX_PACK_EVENTS_PER_TENANT {
                compact_pack_events(&mut kept, now_secs);
            }
            if !kept.is_empty() {
                st.tenants.insert(
                    tenant_id.clone(),
                    PackTenantState {
                        events: kept,
                        active_streams: 0,
                    },
                );
            }
        }
        Ok(())
    }

    /// Returns `(tenant_count, total_active_streams)` for Prometheus gauges.
    pub fn snapshot_stats(&self) -> (usize, u64) {
        let Ok(st) = self.inner.lock() else {
            return (0, 0);
        };
        let mut active = 0u64;
        for tenant in st.tenants.values() {
            active = active.saturating_add(u64::from(tenant.active_streams));
        }
        (st.tenants.len(), active)
    }

    fn evaluate_locked(
        &self,
        tenant: &mut PackTenantState,
        now_secs: i64,
    ) -> Result<PackQuotaStatus, BillingError> {
        tenant
            .events
            .retain(|(ts, _)| is_within_pack_window(*ts, now_secs));
        let (burst_used, h5_used, d30_used) = sum_windows(&tenant.events, now_secs);
        if burst_used >= self.caps.burst_micros {
            return Err(BillingError::PackQuotaExhausted {
                window: QuotaWindowKind::Burst,
                reset_at_secs: now_secs.saturating_add(WINDOW_BURST_SECS),
            });
        }
        if h5_used >= self.caps.rolling_5h_micros {
            return Err(BillingError::PackQuotaExhausted {
                window: QuotaWindowKind::Rolling5h,
                reset_at_secs: now_secs.saturating_add(WINDOW_5H_SECS),
            });
        }
        if d30_used >= self.caps.rolling_30d_micros {
            return Err(BillingError::PackQuotaExhausted {
                window: QuotaWindowKind::Rolling30d,
                reset_at_secs: now_secs.saturating_add(WINDOW_30D_SECS),
            });
        }
        Ok(self.compute_status(tenant, now_secs))
    }

    fn compute_status(&self, tenant: &mut PackTenantState, now_secs: i64) -> PackQuotaStatus {
        tenant
            .events
            .retain(|(ts, _)| is_within_pack_window(*ts, now_secs));
        let (burst_used, h5_used, d30_used) = sum_windows(&tenant.events, now_secs);
        let ratio_h5 = ratio_bps(h5_used, self.caps.rolling_5h_micros);
        let ratio_30d = ratio_bps(d30_used, self.caps.rolling_30d_micros);
        let ratio_burst = ratio_bps(burst_used, self.caps.burst_micros);
        let max_ratio = ratio_h5.max(ratio_30d).max(ratio_burst);
        let state = if max_ratio >= 10_000 {
            QuotaBackpressureState::Red
        } else if max_ratio >= AMBER_THRESHOLD_LOW_BPS {
            QuotaBackpressureState::Amber
        } else {
            QuotaBackpressureState::Green
        };
        let (limit_kind, remaining_micros, reset_at_secs) =
            if ratio_burst > ratio_h5 && ratio_burst > ratio_30d {
                (
                    QuotaWindowKind::Burst,
                    self.caps.burst_micros.saturating_sub(burst_used),
                    now_secs.saturating_add(WINDOW_BURST_SECS),
                )
            } else if ratio_h5 >= ratio_30d {
                (
                    QuotaWindowKind::Rolling5h,
                    self.caps.rolling_5h_micros.saturating_sub(h5_used),
                    now_secs.saturating_add(WINDOW_5H_SECS),
                )
            } else {
                (
                    QuotaWindowKind::Rolling30d,
                    self.caps.rolling_30d_micros.saturating_sub(d30_used),
                    now_secs.saturating_add(WINDOW_30D_SECS),
                )
            };
        PackQuotaStatus {
            state,
            remaining_micros,
            reset_at_secs,
            limit_kind,
        }
    }
}

/// RAII guard releasing one concurrent `pack` stream slot on completion or disconnect.
pub struct StreamSlotGuard {
    tenant_id: String,
    inner: Arc<Mutex<PackState>>,
}

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.inner.lock()
            && let Some(tenant) = st.tenants.get_mut(&self.tenant_id)
        {
            tenant.active_streams = tenant.active_streams.saturating_sub(1);
        }
    }
}

fn compact_pack_events(events: &mut Vec<(i64, u64)>, now_secs: i64) {
    let (burst, h5, d30) = sum_windows(events, now_secs);
    events.clear();
    let only_30d = d30.saturating_sub(h5);
    if only_30d > 0 {
        events.push((now_secs.saturating_sub(WINDOW_5H_SECS), only_30d));
    }
    let only_5h = h5.saturating_sub(burst);
    if only_5h > 0 {
        events.push((now_secs.saturating_sub(WINDOW_BURST_SECS), only_5h));
    }
    if burst > 0 {
        events.push((now_secs, burst));
    }
}

fn sum_windows(events: &[(i64, u64)], now_secs: i64) -> (u64, u64, u64) {
    let mut burst = 0u64;
    let mut h5 = 0u64;
    let mut d30 = 0u64;
    for &(ts, micros) in events {
        if !is_within_pack_window(ts, now_secs) {
            continue;
        }
        let age = now_secs.saturating_sub(ts);
        if age < WINDOW_30D_SECS {
            d30 = d30.saturating_add(micros);
        }
        if age < WINDOW_5H_SECS {
            h5 = h5.saturating_add(micros);
        }
        if age < WINDOW_BURST_SECS {
            burst = burst.saturating_add(micros);
        }
    }
    (burst, h5, d30)
}

fn ratio_bps(used: u64, cap: u64) -> u16 {
    if cap == 0 {
        return 10_000;
    }
    let bps = u128::from(used)
        .saturating_mul(10_000)
        .div_ceil(u128::from(cap));
    u16::try_from(bps.min(10_000)).unwrap_or(10_000)
}

/// Crash-safe JSON snapshot storing `metered` balances and `pack` rolling usage events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingLedgerSnapshot {
    pub schema_version: u32,
    pub metered_balances_micros: BTreeMap<String, u64>,
    pub pack_events: BTreeMap<String, Vec<(i64, u64)>>,
}

fn ensure_no_symlink_existing_ancestor(dir: &Path) -> Result<(), String> {
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("billing snapshot parent must be a regular directory".to_owned());
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => cur = p.parent(),
            Err(e) => return Err(format!("cannot stat billing snapshot parent: {e}")),
        }
    }
    Ok(())
}

/// Atomically persists `metered` balances and `pack` 30-day events to `path` (`0600` on Unix).
pub fn save_billing_snapshot_atomic(
    path: &Path,
    metered: &MeteredLedger,
    pack: &PackLedger,
    now_secs: i64,
) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("billing snapshot path must not be empty".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("billing snapshot target must not be a symlink or non-regular file".to_owned());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(pmeta) => {
            if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
                return Err("billing snapshot parent must be a regular directory".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_no_symlink_existing_ancestor(parent)?;
            fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create billing snapshot parent: {err}"))?;
            let pmeta = fs::symlink_metadata(parent)
                .map_err(|err| format!("cannot stat billing snapshot parent: {err}"))?;
            if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
                return Err("billing snapshot parent must be a regular directory".to_owned());
            }
        }
        Err(e) => return Err(format!("cannot stat billing snapshot parent: {e}")),
    }

    let snapshot = BillingLedgerSnapshot {
        schema_version: BILLING_SNAPSHOT_SCHEMA_VERSION,
        metered_balances_micros: metered.export_balances().map_err(|e| e.to_string())?,
        pack_events: pack.export_events(now_secs).map_err(|e| e.to_string())?,
    };
    let encoded = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| format!("serialize billing snapshot: {e}"))?;
    if encoded.len() > MAX_BILLING_SNAPSHOT_BYTES {
        return Err(format!(
            "billing snapshot size {} exceeds limit {MAX_BILLING_SNAPSHOT_BYTES}",
            encoded.len()
        ));
    }

    let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".srx-gateway-billing.tmp.{}.{seq}",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let write_res: Result<(), String> = (|| {
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create temp billing snapshot: {e}"))?;
        let fmeta = f
            .metadata()
            .map_err(|e| format!("stat temp billing snapshot: {e}"))?;
        if !fmeta.file_type().is_file() {
            return Err("temp billing snapshot is not a regular file".to_owned());
        }
        f.write_all(&encoded)
            .map_err(|e| format!("write temp billing snapshot: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp billing snapshot: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod temp billing snapshot: {e}"))?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err("billing snapshot target must not be a symlink or non-regular file".to_owned());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename billing snapshot: {err}"));
    }
    Ok(())
}

/// Loads a persisted [`BillingLedgerSnapshot`] from `path`, returning `Ok(None)` when absent.
pub fn load_billing_snapshot(path: &Path) -> Result<Option<BillingLedgerSnapshot>, String> {
    if path.as_os_str().is_empty() {
        return Err("billing snapshot path must not be empty".to_owned());
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat billing snapshot: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("billing snapshot must be a regular non-symlink file".to_owned());
    }
    if meta.len() > MAX_BILLING_SNAPSHOT_BYTES as u64 {
        return Err(format!(
            "billing snapshot size {} exceeds limit {MAX_BILLING_SNAPSHOT_BYTES}",
            meta.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open billing snapshot: {e}"))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened billing snapshot: {e}"))?;
    if !opened_meta.file_type().is_file() {
        return Err("billing snapshot must be a regular non-symlink file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err("billing snapshot changed between stat and open".to_owned());
        }
    }
    if opened_meta.len() > MAX_BILLING_SNAPSHOT_BYTES as u64 {
        return Err(format!(
            "billing snapshot size {} exceeds limit {MAX_BILLING_SNAPSHOT_BYTES}",
            opened_meta.len()
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_BILLING_SNAPSHOT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read billing snapshot: {e}"))?;
    if buf.len() > MAX_BILLING_SNAPSHOT_BYTES {
        return Err(format!(
            "billing snapshot size {} exceeds limit {MAX_BILLING_SNAPSHOT_BYTES}",
            buf.len()
        ));
    }
    let snapshot: BillingLedgerSnapshot =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid billing snapshot JSON: {e}"))?;
    if snapshot.schema_version != BILLING_SNAPSHOT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported billing snapshot schema_version {} (expected {BILLING_SNAPSHOT_SCHEMA_VERSION})",
            snapshot.schema_version
        ));
    }
    Ok(Some(snapshot))
}

/// Sliding 60-second per-tenant burst RPM limiter protecting upstream capacity.
#[derive(Debug, Clone, Default)]
pub struct BurstRpmLimiter {
    inner: Arc<Mutex<BTreeMap<String, VecDeque<i64>>>>,
}

impl BurstRpmLimiter {
    /// Creates an empty burst RPM limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one request for `tenant_id` if under `max_rpm` inside the rolling 60s window.
    /// Returns `Err(reset_at_secs)` when the limit is reached or the internal lock is poisoned.
    pub fn check_and_record(
        &self,
        tenant_id: &str,
        max_rpm: u32,
        now_secs: i64,
    ) -> Result<(), i64> {
        if max_rpm == 0 {
            return Err(now_secs.saturating_add(WINDOW_BURST_SECS));
        }
        let Ok(mut map) = self.inner.lock() else {
            return Err(now_secs.saturating_add(WINDOW_BURST_SECS));
        };
        let queue = map.entry(tenant_id.to_owned()).or_default();
        let cutoff = now_secs.saturating_sub(WINDOW_BURST_SECS);
        while let Some(&oldest) = queue.front() {
            if oldest <= cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= max_rpm as usize {
            let reset_at = queue
                .front()
                .copied()
                .unwrap_or(now_secs)
                .saturating_add(WINDOW_BURST_SECS);
            return Err(reset_at);
        }
        queue.push_back(now_secs);
        Ok(())
    }
}

type TpmWindows = BTreeMap<String, VecDeque<(i64, u64)>>;

/// Sliding 60-second per-tenant burst TPM (tokens-per-minute) limiter.
#[derive(Debug, Clone, Default)]
pub struct BurstTpmLimiter {
    inner: Arc<Mutex<TpmWindows>>,
}

impl BurstTpmLimiter {
    /// Creates an empty burst TPM limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves `requested_tokens` for `tenant_id` if total usage inside the rolling 60s window
    /// stays at or below `max_tpm`. Returns `Err(reset_at_secs)` when denied or lock-poisoned.
    pub fn check_and_record(
        &self,
        tenant_id: &str,
        max_tpm: u64,
        requested_tokens: u64,
        now_secs: i64,
    ) -> Result<(), i64> {
        if max_tpm == 0 || requested_tokens > max_tpm {
            return Err(now_secs.saturating_add(WINDOW_BURST_SECS));
        }
        let Ok(mut map) = self.inner.lock() else {
            return Err(now_secs.saturating_add(WINDOW_BURST_SECS));
        };
        if requested_tokens == 0 {
            return Ok(());
        }
        let queue = map.entry(tenant_id.to_owned()).or_default();
        let cutoff = now_secs.saturating_sub(WINDOW_BURST_SECS);
        while let Some(&(oldest_ts, _)) = queue.front() {
            if oldest_ts <= cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        let mut used = 0u64;
        for &(_, toks) in queue.iter() {
            used = used.saturating_add(toks);
        }
        if used.saturating_add(requested_tokens) > max_tpm {
            let mut freed = 0u64;
            let needed = used
                .saturating_add(requested_tokens)
                .saturating_sub(max_tpm);
            let mut reset_ts = now_secs;
            for &(ts, toks) in queue.iter() {
                freed = freed.saturating_add(toks);
                reset_ts = ts;
                if freed >= needed {
                    break;
                }
            }
            return Err(reset_ts.saturating_add(WINDOW_BURST_SECS));
        }
        queue.push_back((now_secs, requested_tokens));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn billing_snapshot_round_trips_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-gateway-billing-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let metered = MeteredLedger::new();
        let pack = PackLedger::new(PackCaps::default());
        let snap_path = dir.join("billing.json");
        if let Err(e) = save_billing_snapshot_atomic(&snap_path, &metered, &pack, 1_000) {
            panic!("save failed: {e}");
        }
        let loaded = match load_billing_snapshot(&snap_path) {
            Ok(Some(s)) => s,
            Ok(None) => panic!("expected snapshot"),
            Err(e) => panic!("load failed: {e}"),
        };
        assert_eq!(loaded.schema_version, BILLING_SNAPSHOT_SCHEMA_VERSION);

        #[cfg(unix)]
        {
            let link_file = dir.join("link.json");
            if let Err(e) = std::os::unix::fs::symlink(&snap_path, &link_file) {
                panic!("symlink file failed: {e}");
            }
            assert!(load_billing_snapshot(&link_file).is_err());
            assert!(save_billing_snapshot_atomic(&link_file, &metered, &pack, 1_000).is_err());

            let dangling_parent = dir.join("dangling-parent");
            if let Err(e) = std::os::unix::fs::symlink(dir.join("nowhere"), &dangling_parent) {
                panic!("symlink parent failed: {e}");
            }
            assert!(
                save_billing_snapshot_atomic(
                    &dangling_parent.join("b.json"),
                    &metered,
                    &pack,
                    1_000,
                )
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn model_price_table_replace_from_handles_self_and_poisoned_source() {
        let table = ModelPriceTable::new();
        let override_price = ModelPrice {
            in_price_per_mtok_micros: 123,
            out_price_per_mtok_micros: 456,
        };
        table.insert("m1", override_price);
        table.replace_from(&table);
        assert_eq!(table.price_for("m1", 1, 2), (123, 456));

        let poisoned = ModelPriceTable::new();
        let _ = std::panic::catch_unwind(|| {
            let _guard = poisoned.inner.write();
            panic!("poison model price table");
        });
        table.replace_from(&poisoned);
        assert_eq!(table.price_for("m1", 1, 2), (123, 456));
    }

    #[test]
    fn metered_ledger_caps_unsettled_reservations_and_evicts_settled_entries() {
        let ledger = MeteredLedger::new();
        assert!(ledger.credit("t1", 1_000_000).is_ok());

        assert!(ledger.reserve("t1", "unsettled-0", 1).is_ok());
        for i in 1..MAX_IDEMPOTENCY_ENTRIES {
            let key = format!("k-{i}");
            assert!(ledger.reserve("t1", &key, 1).is_ok());
            assert!(ledger.settle(&key, 1).is_ok());
        }
        // Evicting settled keys must preserve the active unsettled reservation while keeping
        // the map bounded and allowing new reservations.
        assert!(ledger.reserve("t1", "after-evict", 1).is_ok());
        assert_eq!(
            ledger.settle("unsettled-0", 1).ok().map(|(c, _)| c),
            Some(1)
        );
        assert!(ledger.settle("after-evict", 1).is_ok());

        let full = MeteredLedger::new();
        assert!(full.credit("t1", 1_000_000).is_ok());
        for i in 0..MAX_IDEMPOTENCY_ENTRIES {
            assert!(full.reserve("t1", &format!("active-{i}"), 1).is_ok());
        }
        assert_eq!(
            full.reserve("t1", "overflow", 1),
            Err(BillingError::ReservationLimitExceeded {
                max: MAX_IDEMPOTENCY_ENTRIES,
            })
        );
    }

    #[test]
    fn pack_ledger_ignores_far_future_snapshot_events_and_tpm_skips_zero_tokens() {
        let pack = PackLedger::new(PackCaps {
            burst_micros: 100,
            rolling_5h_micros: 500,
            rolling_30d_micros: 1_000,
            max_concurrent_streams: 2,
        });
        let mut snapshot = BTreeMap::new();
        snapshot.insert("t1".to_owned(), vec![(10_000, 999), (1_000, 10)]);
        assert!(pack.restore_events(&snapshot, 1_000).is_ok());
        let (_guard, status) = pack
            .acquire_stream("t1", false, 1_000)
            .unwrap_or_else(|e| panic!("far-future event should be ignored: {e}"));
        assert_eq!(status.state, QuotaBackpressureState::Green);

        let tpm = BurstTpmLimiter::new();
        for _ in 0..10 {
            assert!(tpm.check_and_record("t1", 100, 0, 1_000).is_ok());
        }
        let len = tpm
            .inner
            .lock()
            .map(|m| m.get("t1").map_or(0, VecDeque::len))
            .unwrap_or(usize::MAX);
        assert_eq!(len, 0);
    }

    #[test]
    fn pack_compute_status_reports_burst_when_burst_is_tightest_and_compaction_preserves_windows() {
        let pack = PackLedger::new(PackCaps {
            burst_micros: 500,
            rolling_5h_micros: 2_500,
            rolling_30d_micros: 20_000,
            max_concurrent_streams: 2,
        });
        let st = pack
            .record_usage("t1", 450, 100_000)
            .unwrap_or_else(|e| panic!("record_usage failed: {e}"));
        assert_eq!(st.state, QuotaBackpressureState::Amber);
        assert_eq!(st.limit_kind, QuotaWindowKind::Burst);
        assert_eq!(st.remaining_micros, 50);
        assert_eq!(st.reset_at_secs, 100_000 + WINDOW_BURST_SECS);

        // Compacting > MAX_PACK_EVENTS_PER_TENANT 30d-old events must not inflate burst or 5h.
        let now = 2_000_000i64;
        let mut events = vec![(now - WINDOW_5H_SECS - 10, 1u64); MAX_PACK_EVENTS_PER_TENANT + 5];
        events.push((now - WINDOW_BURST_SECS - 5, 200));
        events.push((now - 10, 50));
        let before = sum_windows(&events, now);
        compact_pack_events(&mut events, now);
        assert!(events.len() <= 3);
        let after = sum_windows(&events, now);
        assert_eq!(before, after);
        assert_eq!(after.0, 50);
        assert_eq!(after.1, 250);
        assert_eq!(after.2, 250 + (MAX_PACK_EVENTS_PER_TENANT as u64) + 5);
    }

    #[cfg(unix)]
    #[test]
    fn billing_snapshot_rejects_nested_symlink_ancestor_before_mkdir() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-gateway-billing-anc-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let real_target = dir.join("real_target");
        if let Err(e) = fs::create_dir_all(&real_target) {
            panic!("mkdir failed: {e}");
        }
        let link_dir = dir.join("link_dir");
        if let Err(e) = std::os::unix::fs::symlink(&real_target, &link_dir) {
            panic!("symlink failed: {e}");
        }
        let metered = MeteredLedger::new();
        let pack = PackLedger::new(PackCaps::default());
        assert!(
            save_billing_snapshot_atomic(
                &link_dir.join("nested").join("billing.json"),
                &metered,
                &pack,
                1_000,
            )
            .is_err()
        );
        assert!(!real_target.join("nested").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
