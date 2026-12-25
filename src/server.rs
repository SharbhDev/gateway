//! Blind-streaming `hyper 1.x` OpenAI-compatible router with zero body logging.

use crate::attestation::{
    RouteAttestationPayload, encode_route_attestation_header, sign_route_attestation,
};
use crate::billing::{
    BillingError, BurstRpmLimiter, BurstTpmLimiter, GatewayMode, MeteredLedger, ModelPriceTable,
    PackLedger, PackWorkClass, QuotaBackpressureState, QuotaWindowKind, StreamSlotGuard,
    estimate_worst_case_micros, save_billing_snapshot_atomic, weighted_pack_micros,
};
use crate::billing_writer::BillingStateFile;
use crate::canary::{
    CanaryProbeRecord, CanaryProbeSpec, CanaryProbeVerdict, CanaryScheduleConfig,
    HostHealthRegistry, evaluate_canary_response, extract_assistant_content,
};
use crate::metrics::GatewayMetrics;
use crate::privacy::{
    RiskTier, TenantRecord, TenantRegistry, UpstreamKeyShards, derive_prompt_cache_key,
};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST,
    RETRY_AFTER,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SSE_USAGE_LINE_BYTES: usize = 8 * 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_BODY_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_CLIENT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CLIENT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CLIENT_HTTP1_BUF_BYTES: usize = 64 * 1024;
/// Maximum concurrent client TCP connections accepted simultaneously.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 1024;
const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IDLE_CONNS_PER_ORIGIN: usize = 16;
const MAX_POOLED_ORIGINS: usize = 64;
const IDLE_CONN_TTL: Duration = Duration::from_secs(45);
static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

type UpstreamOriginKey = (bool, String, u16);
type UpstreamSender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

struct PooledUpstreamConn {
    sender: UpstreamSender,
    last_used: Instant,
}

#[derive(Default)]
struct UpstreamConnPool {
    idle: Mutex<BTreeMap<UpstreamOriginKey, VecDeque<PooledUpstreamConn>>>,
}

impl UpstreamConnPool {
    fn new() -> Self {
        Self::default()
    }

    fn take(&self, key: &UpstreamOriginKey) -> Option<UpstreamSender> {
        let mut map = self.idle.lock().ok()?;
        let mut picked = None;
        let remove_key = if let Some(queue) = map.get_mut(key) {
            while let Some(entry) = queue.pop_back() {
                if entry.last_used.elapsed() < IDLE_CONN_TTL && !entry.sender.is_closed() {
                    picked = Some(entry.sender);
                    break;
                }
            }
            queue.is_empty()
        } else {
            false
        };
        if remove_key {
            map.remove(key);
        }
        picked
    }

    fn put(&self, key: UpstreamOriginKey, sender: UpstreamSender) {
        if sender.is_closed() {
            return;
        }
        let Ok(mut map) = self.idle.lock() else {
            return;
        };
        if !map.contains_key(&key) && map.len() >= MAX_POOLED_ORIGINS {
            map.retain(|_, queue| {
                queue.retain(|e| e.last_used.elapsed() < IDLE_CONN_TTL && !e.sender.is_closed());
                !queue.is_empty()
            });
            if map.len() >= MAX_POOLED_ORIGINS {
                return;
            }
        }
        let queue = map.entry(key).or_default();
        queue.retain(|e| e.last_used.elapsed() < IDLE_CONN_TTL && !e.sender.is_closed());
        while queue.len() >= MAX_IDLE_CONNS_PER_ORIGIN {
            queue.pop_front();
        }
        queue.push_back(PooledUpstreamConn {
            sender,
            last_used: Instant::now(),
        });
    }
}

fn response_requests_close(resp: &Response<Incoming>) -> bool {
    resp.headers().get_all(CONNECTION).iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
    })
}

fn shared_rustls_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CLIENT_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CLIENT_CFG.get_or_init(build_rustls_config).clone()
}

fn record_upstream_latency(metrics: &GatewayMetrics, started: Instant) {
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    metrics.observe_upstream_latency_ms(elapsed_ms);
}

/// Secondary upstream target used for automatic canary-aware failover.
#[derive(Clone)]
pub struct UpstreamTarget {
    pub provider: String,
    pub base_url: String,
    pub key_shards: Option<UpstreamKeyShards>,
    pub model_map: BTreeMap<String, String>,
}

impl std::fmt::Debug for UpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTarget")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("has_key_shards", &self.key_shards.is_some())
            .field("model_map_len", &self.model_map.len())
            .finish()
    }
}

/// Runtime configuration for the stateless blind-streaming gateway server.
pub struct GatewayConfig {
    pub upstream_base_url: String,
    pub upstream_provider: String,
    pub fallback_upstreams: Vec<UpstreamTarget>,
    pub signing_key_id: String,
    pub signing_key: SigningKey,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub tenants: TenantRegistry,
    pub key_shards: UpstreamKeyShards,
    pub metered: MeteredLedger,
    pub pack: PackLedger,
    pub health: HostHealthRegistry,
    pub metrics: Arc<GatewayMetrics>,
    pub billing_state_path: Option<BillingStateFile>,
    pub tls_server_config: Option<Arc<rustls::ServerConfig>>,
    pub rpm_limiter: BurstRpmLimiter,
    pub tpm_limiter: BurstTpmLimiter,
    pub model_prices: ModelPriceTable,
    pub in_price_per_mtok_micros: u64,
    pub out_price_per_mtok_micros: u64,
}

impl GatewayConfig {
    /// Selects the primary upstream if healthy, otherwise the first non-quarantined fallback.
    /// Returns `(provider, base_url, sticky_hit)`.
    pub fn select_healthy_upstream(&self) -> Option<(&str, &str, bool)> {
        if !self.health.is_quarantined(&self.upstream_provider) {
            return Some((&self.upstream_provider, &self.upstream_base_url, true));
        }
        for target in &self.fallback_upstreams {
            if !self.health.is_quarantined(&target.provider) {
                return Some((&target.provider, &target.base_url, false));
            }
        }
        None
    }

    /// Returns all currently non-quarantined upstream targets in failover priority order:
    /// `(provider, base_url, sticky_hit)`.
    pub fn healthy_upstream_candidates(&self) -> Vec<(&str, &str, bool)> {
        let mut out = Vec::with_capacity(1 + self.fallback_upstreams.len());
        if !self.health.is_quarantined(&self.upstream_provider) {
            out.push((
                self.upstream_provider.as_str(),
                self.upstream_base_url.as_str(),
                true,
            ));
        }
        for target in &self.fallback_upstreams {
            if !self.health.is_quarantined(&target.provider) {
                out.push((target.provider.as_str(), target.base_url.as_str(), false));
            }
        }
        out
    }

    /// Resolves the upstream API key shard for `provider` and `tier`, falling back to primary shards.
    pub fn upstream_key_for(&self, provider: &str, tier: RiskTier) -> Option<&str> {
        if provider == self.upstream_provider {
            return self.key_shards.key_for(tier);
        }
        if let Some(target) = self
            .fallback_upstreams
            .iter()
            .find(|t| t.provider == provider)
            && let Some(ref shards) = target.key_shards
        {
            return shards
                .key_for(tier)
                .or_else(|| self.key_shards.key_for(tier));
        }
        self.key_shards.key_for(tier)
    }

    /// Returns `(in_price_per_mtok_micros, out_price_per_mtok_micros)` for `model_id`.
    pub fn price_for_model(&self, model_id: &str) -> (u64, u64) {
        self.model_prices.price_for(
            model_id,
            self.in_price_per_mtok_micros,
            self.out_price_per_mtok_micros,
        )
    }

    /// Returns a provider-specific model alias when configured for a fallback upstream.
    pub fn mapped_model_for(&self, provider: &str, model_id: &str) -> Option<&str> {
        self.fallback_upstreams
            .iter()
            .find(|t| t.provider == provider)
            .and_then(|t| t.model_map.get(model_id))
            .map(String::as_str)
    }

    /// Schedules an atomic billing snapshot write when `billing_state_path` is configured.
    ///
    /// Returns at once. The single background writer persists the latest ledger state off
    /// the Tokio workers and coalesces bursts. Failed writes count in
    /// `billing_snapshots_failed_total`; the next request schedules a new write.
    pub fn persist_billing_snapshot(self: &Arc<Self>) {
        let Some(ref file) = self.billing_state_path else {
            return;
        };
        let cfg = Arc::clone(self);
        file.request_write(move || cfg.write_billing_snapshot_now());
    }

    /// Writes the latest billing snapshot and waits for that write to finish (shutdown flush).
    pub async fn flush_billing_snapshot(self: &Arc<Self>) {
        let Some(ref file) = self.billing_state_path else {
            return;
        };
        let cfg = Arc::clone(self);
        file.flush(move || cfg.write_billing_snapshot_now()).await;
    }

    /// Blocking snapshot write; only called from the [`BillingStateFile`] writer job.
    fn write_billing_snapshot_now(&self) {
        let Some(ref file) = self.billing_state_path else {
            return;
        };
        match save_billing_snapshot_atomic(file.path(), &self.metered, &self.pack, now_utc_secs()) {
            Ok(()) => self
                .metrics
                .inc(&self.metrics.billing_snapshots_saved_total),
            Err(_) => self
                .metrics
                .inc(&self.metrics.billing_snapshots_failed_total),
        }
    }
}

type RespBody = BoxBody<Bytes, hyper::Error>;

/// Zero-buffering SSE body holding `PackStreamGuard` and settling billing on EOF or drop.
struct BlindSseStreamBody {
    inner: Pin<Box<Incoming>>,
    bytes_forwarded: u64,
    line_buf: Vec<u8>,
    line_overflow: bool,
    observed_usage: Option<(u64, u64, u64)>,
    status_success: bool,
    settled: bool,
    cfg: Arc<GatewayConfig>,
    mode: GatewayMode,
    tenant_id: String,
    idem_key: String,
    prefill_est: u64,
    in_price_per_mtok_micros: u64,
    out_price_per_mtok_micros: u64,
    work_class: PackWorkClass,
    _pack_guard: Option<StreamSlotGuard>,
    pool: Option<Arc<UpstreamConnPool>>,
    origin_key: Option<UpstreamOriginKey>,
    sender: Option<UpstreamSender>,
}

impl BlindSseStreamBody {
    fn process_sse_line(&mut self) {
        if self.line_overflow {
            return;
        }
        let mut line = self.line_buf.as_slice();
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        let Some(data) = line.strip_prefix(b"data:") else {
            return;
        };
        let trimmed = data.trim_ascii();
        if !trimmed.starts_with(b"{") || !trimmed.windows(5).any(|w| w == b"usage") {
            return;
        }
        if let Some(usage) = extract_usage_tokens(trimmed) {
            self.observed_usage = Some(usage);
        }
    }

    fn scan_sse_bytes(&mut self, data: &[u8]) {
        for &b in data {
            if b == b'\n' {
                self.process_sse_line();
                self.line_buf.clear();
                self.line_overflow = false;
            } else if !self.line_overflow {
                if self.line_buf.len() < MAX_SSE_USAGE_LINE_BYTES {
                    self.line_buf.push(b);
                } else {
                    self.line_buf.clear();
                    self.line_overflow = true;
                }
            }
        }
    }

    fn settle_once(&mut self, disconnected: bool) {
        if self.settled {
            return;
        }
        self.settled = true;
        if disconnected {
            self.cfg
                .metrics
                .inc(&self.cfg.metrics.sse_disconnect_settlements_total);
        }
        if !self.line_buf.is_empty() {
            self.process_sse_line();
        }
        self.line_buf.clear();
        let usage = self.observed_usage.or_else(|| {
            self.status_success.then(|| {
                let est_out = if self.bytes_forwarded == 0 {
                    0
                } else {
                    (self.bytes_forwarded / 4).max(1)
                };
                (self.prefill_est, est_out, 0)
            })
        });
        let (in_tok, out_tok, cached_tok) = usage.unwrap_or_default();
        let uncached_in_tok = in_tok.saturating_sub(cached_tok);
        let cached_in_cost =
            estimate_worst_case_micros(cached_tok, self.in_price_per_mtok_micros, 0, 0);
        let uncached_and_out_cost = estimate_worst_case_micros(
            uncached_in_tok,
            self.in_price_per_mtok_micros,
            out_tok,
            self.out_price_per_mtok_micros,
        );
        match self.mode {
            GatewayMode::Metered => {
                let metered_cost = uncached_and_out_cost.saturating_add(weighted_pack_micros(
                    cached_in_cost,
                    PackWorkClass::CacheHit,
                ));
                if let Ok((charged, _)) = self.cfg.metered.settle(&self.idem_key, metered_cost) {
                    self.cfg
                        .metrics
                        .add(&self.cfg.metrics.metered_billed_micros_total, charged);
                    self.cfg.persist_billing_snapshot();
                }
            }
            GatewayMode::Pack => {
                let weighted = weighted_pack_micros(cached_in_cost, PackWorkClass::CacheHit)
                    .saturating_add(weighted_pack_micros(uncached_and_out_cost, self.work_class));
                if usage.is_some()
                    && self
                        .cfg
                        .pack
                        .record_usage(&self.tenant_id, weighted, now_utc_secs())
                        .is_ok()
                {
                    self.cfg
                        .metrics
                        .add(&self.cfg.metrics.pack_weighted_micros_total, weighted);
                    self.cfg.persist_billing_snapshot();
                }
            }
        }
    }
}

impl Body for BlindSseStreamBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.bytes_forwarded = this.bytes_forwarded.saturating_add(data.len() as u64);
                    this.scan_sse_bytes(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                if let (Some(pool), Some(key), Some(sender)) =
                    (this.pool.take(), this.origin_key.take(), this.sender.take())
                {
                    pool.put(key, sender);
                }
                this.settle_once(false);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.pool = None;
                this.origin_key = None;
                this.sender = None;
                this.settle_once(true);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for BlindSseStreamBody {
    fn drop(&mut self) {
        self.settle_once(true);
    }
}

fn json_error(status: StatusCode, msg: &str) -> Response<RespBody> {
    let payload = serde_json::json!({"error": {"message": msg}}).to_string();
    let body = Full::new(Bytes::from(payload))
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed()))
}

fn json_rate_limited(
    msg: &str,
    limit_kind: QuotaWindowKind,
    reset_at_secs: i64,
    now_secs: i64,
) -> Response<RespBody> {
    let retry_after = reset_at_secs.saturating_sub(now_secs).max(1);
    let payload = serde_json::json!({"error": {"message": msg}}).to_string();
    let body = Full::new(Bytes::from(payload))
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header(RETRY_AFTER, retry_after.to_string())
        .header("x-srx-limit-kind", limit_kind.as_header_str())
        .header(
            "x-srx-quota-state",
            QuotaBackpressureState::Red.as_header_str(),
        )
        .header("x-srx-quota-reset-at", reset_at_secs.to_string())
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed()))
}

fn method_not_allowed(allow: &'static str) -> Response<RespBody> {
    let payload = serde_json::json!({
        "error": {"message": format!("method not allowed; expected {allow}")}
    })
    .to_string();
    let body = Full::new(Bytes::from(payload))
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(ALLOW, allow)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed()))
}

/// Extracts `(prompt_tokens, completion_tokens, cached_tokens)` from OpenAI JSON `usage` only.
fn extract_usage_tokens(resp_bytes: &[u8]) -> Option<(u64, u64, u64)> {
    let val: serde_json::Value = serde_json::from_slice(resp_bytes).ok()?;
    let usage = val
        .get("usage")
        .or_else(|| val.get("response").and_then(|r| r.get("usage")))?
        .as_object()?;
    let prompt_tokens = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(|v| v.as_u64())?;
    let completion_tokens = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cached_raw = usage
        .get("prompt_tokens_details")
        .or_else(|| usage.get("input_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Some((
        prompt_tokens,
        completion_tokens,
        cached_raw.min(prompt_tokens),
    ))
}

fn now_utc_secs() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

fn next_request_id() -> String {
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("gw_req_{seq:016x}")
}

fn build_rustls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn parse_strict_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid upstream port".to_owned());
    }
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "invalid upstream port".to_owned())
}

fn parse_upstream_url(raw: &str) -> Result<(bool, String, u16, String), String> {
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'\\' || b == b'?' || b == b'#')
    {
        return Err("upstream URL contains disallowed characters".to_owned());
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    let (is_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("upstream URL must use http:// or https://".to_owned());
    };
    let (authority, prefix) = match rest.find('/') {
        Some(idx) => rest.split_at(idx),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("upstream URL must not contain userinfo".to_owned());
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| "invalid IPv6 upstream host".to_owned())?;
        let h = &authority[1..end];
        if h.is_empty() || h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 upstream host".to_owned());
        }
        let rest = &authority[end + 1..];
        let p = if rest.is_empty() {
            if is_tls { 443 } else { 80 }
        } else if let Some(port_str) = rest.strip_prefix(':') {
            parse_strict_port(port_str)?
        } else {
            return Err("invalid upstream authority".to_owned());
        };
        (h.to_owned(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed = parse_strict_port(p)?;
        (h.to_owned(), parsed)
    } else {
        (authority.to_owned(), if is_tls { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err("upstream host must not be empty".to_owned());
    }
    if port == 0 {
        return Err("upstream port must not be zero".to_owned());
    }
    Ok((is_tls, host, port, prefix.to_owned()))
}

/// Returns `true` when `raw` uses `https://` or loopback `http://` (`127.0.0.1`, `localhost`, `[::1]`).
pub fn is_safe_upstream_url(raw: &str) -> bool {
    let Ok((is_tls, host, _port, _prefix)) = parse_upstream_url(raw) else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    if is_tls {
        return true;
    }
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1"
}

fn inject_prompt_cache_key(body: &[u8], cache_key: &str) -> (Bytes, String, u64, u64) {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (Bytes::copy_from_slice(body), "unknown".to_owned(), 256, 256);
    };
    let model = val
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let max_out = val
        .get("max_output_tokens")
        .or_else(|| val.get("max_completion_tokens"))
        .or_else(|| val.get("max_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(1_024)
        .min(65_536);
    let prefill_est = u64::try_from(body.len() / 4).unwrap_or(1).max(1);
    if let Some(obj) = val.as_object_mut() {
        if cache_key.is_empty() {
            obj.remove("prompt_cache_key");
        } else {
            obj.insert(
                "prompt_cache_key".to_owned(),
                serde_json::Value::String(cache_key.to_owned()),
            );
        }
    }
    let out = serde_json::to_vec(&val).unwrap_or_else(|_| body.to_vec());
    (Bytes::from(out), model, prefill_est, max_out)
}

fn is_safe_request_id(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 128 && raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn rewrite_json_model_field(body: &Bytes, mapped_model: &str) -> Bytes {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return body.clone();
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "model".to_owned(),
            serde_json::Value::String(mapped_model.to_owned()),
        );
        return serde_json::to_vec(&val)
            .map(Bytes::from)
            .unwrap_or_else(|_| body.clone());
    }
    body.clone()
}

fn filter_models_list_for_tenant(resp_bytes: Bytes, tenant: &TenantRecord) -> Bytes {
    if tenant.allowed_models.is_empty() {
        return resp_bytes;
    }
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&resp_bytes) else {
        return resp_bytes;
    };
    if let Some(arr) = val
        .get_mut("data")
        .and_then(serde_json::Value::as_array_mut)
    {
        arr.retain(|item| {
            item.get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| tenant.allows_model(id))
        });
        return serde_json::to_vec(&val)
            .map(Bytes::from)
            .unwrap_or(resp_bytes);
    }
    resp_bytes
}

fn prepare_embeddings_body(body: Bytes) -> (Bytes, String, u64, u64) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (body, "unknown".to_owned(), 256, 0);
    };
    let model = val
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let prefill_est = u64::try_from(body.len()).unwrap_or(1).max(1);
    (body, model, prefill_est, 0)
}

/// Returns `true` when `ip` is permitted for outbound upstream dialing (blocks IMDS, link-local,
/// unspecified, `0.0.0.0/8`, reserved `240.0.0.0/4`, multicast, broadcast, and IPv4-mapped equivalents).
pub fn is_allowed_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let first = v4.octets()[0];
            !(v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || first == 0
                || first >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_upstream_ip(IpAddr::V4(v4));
            }
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !(v6.is_unspecified() || v6.is_multicast() || is_link_local)
        }
    }
}

async fn connect_checked_upstream(
    up_host: &str,
    up_port: u16,
) -> Result<tokio::net::TcpStream, UpstreamPostError> {
    let resolved = tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        tokio::net::lookup_host((up_host, up_port)),
    )
    .await
    .map_err(|_| UpstreamPostError::BeforeResponse("upstream DNS lookup timed out".to_owned()))?
    .map_err(|_| UpstreamPostError::BeforeResponse("upstream DNS lookup failed".to_owned()))?;
    let addrs: Vec<SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err(UpstreamPostError::BeforeResponse(
            "upstream host resolved to no addresses".to_owned(),
        ));
    }
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|addr| is_allowed_upstream_ip(addr.ip()))
        .collect();
    if allowed.is_empty() {
        return Err(UpstreamPostError::BeforeResponse(
            "upstream resolved to disallowed IP address".to_owned(),
        ));
    }
    let mut last_err = "upstream connect failed".to_owned();
    for addr in allowed {
        match tokio::time::timeout(UPSTREAM_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => last_err = "upstream connect failed".to_owned(),
            Err(_) => last_err = "upstream connect timed out".to_owned(),
        }
    }
    Err(UpstreamPostError::BeforeResponse(last_err))
}

async fn handle_request(
    req: Request<Incoming>,
    cfg: Arc<GatewayConfig>,
    pool: Arc<UpstreamConnPool>,
    body_read_timeout: Duration,
) -> Result<Response<RespBody>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if path == "/healthz" {
        if method != Method::GET {
            return Ok(method_not_allowed("GET"));
        }
        let quarantined = cfg.select_healthy_upstream().is_none();
        let payload = format!(r#"{{"status":"ok","quarantined":{quarantined}}}"#);
        let body = Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header(CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .body(body)
            .unwrap_or_else(|_| {
                Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            }));
    }
    if path == "/readyz" {
        if method != Method::GET {
            return Ok(method_not_allowed("GET"));
        }
        let (status, payload) = match cfg.select_healthy_upstream() {
            Some((provider, _, true)) => (
                StatusCode::OK,
                serde_json::json!({
                    "ready": true,
                    "upstream_provider": provider,
                    "degraded": false,
                })
                .to_string(),
            ),
            Some((provider, _, false)) => (
                StatusCode::OK,
                serde_json::json!({
                    "ready": true,
                    "upstream_provider": provider,
                    "degraded": true,
                    "primary_quarantined": true,
                })
                .to_string(),
            ),
            None => (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "ready": false,
                    "reason": "upstream_quarantined",
                    "upstream_provider": cfg.upstream_provider,
                })
                .to_string(),
            ),
        };
        let body = Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        return Ok(Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .header(CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .body(body)
            .unwrap_or_else(|_| {
                Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            }));
    }
    if path == "/metrics" {
        if method != Method::GET {
            return Ok(method_not_allowed("GET"));
        }
        let mut providers = Vec::with_capacity(1 + cfg.fallback_upstreams.len());
        providers.push((
            cfg.upstream_provider.as_str(),
            cfg.health.is_quarantined(&cfg.upstream_provider),
        ));
        for target in &cfg.fallback_upstreams {
            providers.push((
                target.provider.as_str(),
                cfg.health.is_quarantined(&target.provider),
            ));
        }
        let payload = cfg
            .metrics
            .render_prometheus_multi(&providers, &cfg.metered, &cfg.pack);
        let body = Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
            .header(CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .body(body)
            .unwrap_or_else(|_| {
                Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            }));
    }
    if path == "/v1/models" {
        if method != Method::GET {
            return Ok(method_not_allowed("GET"));
        }
        cfg.metrics.inc(&cfg.metrics.requests_total);
        if req.headers().contains_key(COOKIE) {
            return Ok(json_error(
                StatusCode::BAD_REQUEST,
                "cookies rejected on api origin",
            ));
        }
        let candidates: Vec<(String, String, bool)> = cfg
            .healthy_upstream_candidates()
            .into_iter()
            .map(|(p, u, s)| (p.to_owned(), u.to_owned(), s))
            .collect();
        if candidates.is_empty() {
            cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
            return Ok(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream provider quarantined by canary probe",
            ));
        }
        let bearer = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        let Some(tenant) = cfg.tenants.authenticate(bearer) else {
            cfg.metrics.inc(&cfg.metrics.requests_unauthorized_total);
            return Ok(json_error(
                StatusCode::UNAUTHORIZED,
                "invalid gateway API key",
            ));
        };
        let has_any_key = candidates
            .iter()
            .any(|(p, _, _)| cfg.upstream_key_for(p, tenant.risk_tier).is_some());
        if !has_any_key {
            cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
            return Ok(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream key shard unavailable",
            ));
        }
        let request_id = req
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| is_safe_request_id(s))
            .map(str::to_owned)
            .unwrap_or_else(next_request_id);
        let total_candidates = candidates.len();
        let mut last_before_err: Option<String> = None;
        let mut saw_timeout = false;
        for (idx, (cand_provider, cand_base_url, cand_sticky)) in candidates.into_iter().enumerate()
        {
            let Some(upstream_key) = cfg
                .upstream_key_for(&cand_provider, tenant.risk_tier)
                .map(str::to_owned)
            else {
                last_before_err = Some("upstream key shard unavailable".to_owned());
                continue;
            };
            let t0 = Instant::now();
            match send_upstream_request(
                &cand_base_url,
                "GET",
                "/v1/models",
                &upstream_key,
                None,
                &request_id,
                Some(pool.as_ref()),
                Some(cfg.metrics.as_ref()),
            )
            .await
            {
                Ok((status, content_type, resp_bytes)) => {
                    record_upstream_latency(&cfg.metrics, t0);
                    if is_retryable_upstream_status(status) {
                        if cfg.health.record_connect_failure(&cand_provider) {
                            cfg.metrics.inc(&cfg.metrics.passive_quarantines_total);
                        }
                        if idx + 1 < total_candidates {
                            last_before_err =
                                Some(format!("upstream returned status {}", status.as_u16()));
                            continue;
                        }
                    } else {
                        cfg.health.record_connect_success(&cand_provider);
                    }
                    if !cand_sticky {
                        cfg.metrics.inc(&cfg.metrics.upstream_failovers_total);
                    }
                    let resp_bytes = if status.is_success() {
                        filter_models_list_for_tenant(resp_bytes, &tenant)
                    } else {
                        resp_bytes
                    };
                    let body = Full::new(resp_bytes).map_err(|n| match n {}).boxed();
                    return Ok(Response::builder()
                        .status(status)
                        .header(CONTENT_TYPE, content_type)
                        .header(CACHE_CONTROL, "no-store")
                        .header("x-content-type-options", "nosniff")
                        .header("x-request-id", &request_id)
                        .header("x-srx-upstream-provider", &cand_provider)
                        .header(
                            "x-srx-sticky-hit",
                            if cand_sticky { "true" } else { "false" },
                        )
                        .header("x-srx-zdr-assurance", "contractual_dpa_pinned")
                        .body(body)
                        .unwrap_or_else(|_| {
                            Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
                        }));
                }
                Err(UpstreamPostError::BeforeResponse(msg)) => {
                    if cfg.health.record_connect_failure(&cand_provider) {
                        cfg.metrics.inc(&cfg.metrics.passive_quarantines_total);
                    }
                    last_before_err = Some(msg);
                }
                Err(UpstreamPostError::ResponseTimeout) => {
                    saw_timeout = true;
                    last_before_err = Some("upstream response timed out".to_owned());
                }
                Err(UpstreamPostError::BodyInterrupted) => {
                    cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
                    return Ok(json_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream stream interrupted",
                    ));
                }
            }
        }
        cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
        if saw_timeout {
            return Ok(json_error(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream response timed out",
            ));
        }
        return Ok(json_error(
            StatusCode::BAD_GATEWAY,
            &last_before_err.unwrap_or_else(|| "upstream connect failed".to_owned()),
        ));
    }
    if !matches!(
        path.as_str(),
        "/v1/chat/completions" | "/v1/responses" | "/v1/embeddings"
    ) {
        return Ok(json_error(StatusCode::NOT_FOUND, "unsupported route"));
    }
    if method != Method::POST {
        return Ok(method_not_allowed("POST"));
    }
    let is_embeddings = path == "/v1/embeddings";
    cfg.metrics.inc(&cfg.metrics.requests_total);
    if req.headers().contains_key(COOKIE) {
        return Ok(json_error(
            StatusCode::BAD_REQUEST,
            "cookies rejected on api origin",
        ));
    }
    let candidates: Vec<(String, String, bool)> = cfg
        .healthy_upstream_candidates()
        .into_iter()
        .map(|(p, u, s)| (p.to_owned(), u.to_owned(), s))
        .collect();
    if candidates.is_empty() {
        cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
        return Ok(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream provider quarantined by canary probe",
        ));
    }

    let bearer = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let Some(tenant) = cfg.tenants.authenticate(bearer) else {
        cfg.metrics.inc(&cfg.metrics.requests_unauthorized_total);
        return Ok(json_error(
            StatusCode::UNAUTHORIZED,
            "invalid gateway API key",
        ));
    };
    let has_any_key = candidates
        .iter()
        .any(|(p, _, _)| cfg.upstream_key_for(p, tenant.risk_tier).is_some());
    if !has_any_key {
        cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
        return Ok(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream key shard unavailable",
        ));
    }
    let is_bulk_wave = req
        .headers()
        .get("x-srx-bulk-wave")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let work_class = match req
        .headers()
        .get("x-srx-work-class")
        .and_then(|v| v.to_str().ok())
    {
        Some(raw) if raw.trim().eq_ignore_ascii_case("off_peak_batch") => {
            PackWorkClass::OffPeakBatch
        }
        _ => PackWorkClass::Interactive,
    };
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_safe_request_id(s))
        .map(str::to_owned)
        .unwrap_or_else(next_request_id);
    let idem_key = req
        .headers()
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_safe_request_id(s))
        .map(str::to_owned)
        .unwrap_or_else(|| request_id.clone());

    let limited = Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES);
    let raw_body = match tokio::time::timeout(body_read_timeout, limited.collect()).await {
        Ok(Ok(c)) => c.to_bytes(),
        Ok(Err(_)) => {
            return Ok(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeded limit",
            ));
        }
        Err(_) => {
            return Ok(json_error(
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out",
            ));
        }
    };

    let (fwd_body, model_id, prefill_est, max_out) = if is_embeddings {
        prepare_embeddings_body(raw_body)
    } else {
        let cache_key = derive_prompt_cache_key(&cfg.hmac_secret, &tenant.tenant_id, &path);
        inject_prompt_cache_key(&raw_body, &cache_key)
    };
    if !tenant.allows_model(&model_id) {
        cfg.metrics.inc(&cfg.metrics.requests_model_denied_total);
        return Ok(json_error(
            StatusCode::FORBIDDEN,
            "model not permitted for tenant",
        ));
    }
    let (in_price_per_mtok_micros, out_price_per_mtok_micros) = cfg.price_for_model(&model_id);
    let worst_case = estimate_worst_case_micros(
        prefill_est,
        in_price_per_mtok_micros,
        max_out,
        out_price_per_mtok_micros,
    );
    let now = now_utc_secs();
    if let Some(max_rpm) = tenant.max_rpm
        && let Err(reset_at) = cfg
            .rpm_limiter
            .check_and_record(&tenant.tenant_id, max_rpm, now)
    {
        cfg.metrics.inc(&cfg.metrics.requests_rate_limited_total);
        return Ok(json_rate_limited(
            "tenant burst RPM limit exceeded",
            QuotaWindowKind::Burst,
            reset_at,
            now,
        ));
    }
    if let Some(max_tpm) = tenant.max_tpm {
        let est_tokens = prefill_est.saturating_add(max_out);
        if let Err(reset_at) =
            cfg.tpm_limiter
                .check_and_record(&tenant.tenant_id, max_tpm, est_tokens, now)
        {
            cfg.metrics.inc(&cfg.metrics.requests_rate_limited_total);
            cfg.metrics.inc(&cfg.metrics.requests_tpm_limited_total);
            return Ok(json_rate_limited(
                "tenant burst TPM limit exceeded",
                QuotaWindowKind::Burst,
                reset_at,
                now,
            ));
        }
    }

    let mut _pack_guard = None;
    let (quota_state, limit_kind, mut quota_remaining, quota_reset_at) = match tenant.mode {
        GatewayMode::Metered => match cfg
            .metered
            .reserve(&tenant.tenant_id, &idem_key, worst_case)
        {
            Ok(rem) => {
                cfg.metrics.inc(&cfg.metrics.requests_metered_total);
                (
                    QuotaBackpressureState::Green,
                    QuotaWindowKind::Burst,
                    rem,
                    now.saturating_add(60),
                )
            }
            Err(BillingError::InsufficientBalance { .. }) => {
                cfg.metrics.inc(&cfg.metrics.requests_rate_limited_total);
                return Ok(json_error(
                    StatusCode::PAYMENT_REQUIRED,
                    "insufficient prepaid credit",
                ));
            }
            Err(BillingError::DuplicateIdempotencyKey { .. }) => {
                return Ok(json_error(
                    StatusCode::CONFLICT,
                    "duplicate idempotency key",
                ));
            }
            Err(e) => {
                return Ok(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &e.to_string(),
                ));
            }
        },
        GatewayMode::Pack => match cfg
            .pack
            .acquire_stream(&tenant.tenant_id, is_bulk_wave, now)
        {
            Ok((guard, status)) => {
                cfg.metrics.inc(&cfg.metrics.requests_pack_total);
                _pack_guard = Some(guard);
                (
                    status.state,
                    status.limit_kind,
                    status.remaining_micros,
                    status.reset_at_secs,
                )
            }
            Err(BillingError::PackBulkWaveDenied) => {
                cfg.metrics.inc(&cfg.metrics.requests_rate_limited_total);
                return Ok(json_error(
                    StatusCode::FORBIDDEN,
                    "bulk fan-out denied on pack tier",
                ));
            }
            Err(BillingError::PackStreamLimitExceeded { .. }) => {
                cfg.metrics.inc(&cfg.metrics.requests_rate_limited_total);
                return Ok(json_rate_limited(
                    "pack concurrent stream cap reached",
                    QuotaWindowKind::Burst,
                    now.saturating_add(5),
                    now,
                ));
            }
            Err(BillingError::PackQuotaExhausted {
                window,
                reset_at_secs,
            }) => {
                cfg.metrics.inc(&cfg.metrics.requests_rate_limited_total);
                return Ok(json_rate_limited(
                    "pack rolling quota exhausted",
                    window,
                    reset_at_secs,
                    now,
                ));
            }
            Err(e) => {
                return Ok(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &e.to_string(),
                ));
            }
        },
    };

    let total_candidates = candidates.len();
    let mut chosen: Option<(String, String, bool, UpstreamHead)> = None;
    let mut last_before_err: Option<String> = None;
    for (idx, (cand_provider, cand_base_url, cand_sticky)) in candidates.into_iter().enumerate() {
        let Some(upstream_key) = cfg
            .upstream_key_for(&cand_provider, tenant.risk_tier)
            .map(str::to_owned)
        else {
            last_before_err = Some("upstream key shard unavailable".to_owned());
            continue;
        };
        let mapped_model = cfg.mapped_model_for(&cand_provider, &model_id);
        let attempt_body = match mapped_model {
            Some(alias) => rewrite_json_model_field(&fwd_body, alias),
            None => fwd_body.clone(),
        };
        let t0 = Instant::now();
        match send_upstream_head(
            &cand_base_url,
            "POST",
            &path,
            &upstream_key,
            Some(attempt_body),
            &request_id,
            Some(pool.as_ref()),
            Some(cfg.metrics.as_ref()),
        )
        .await
        {
            Ok(head) => {
                record_upstream_latency(&cfg.metrics, t0);
                if is_retryable_upstream_status(head.resp.status()) {
                    if cfg.health.record_connect_failure(&cand_provider) {
                        cfg.metrics.inc(&cfg.metrics.passive_quarantines_total);
                    }
                    if idx + 1 < total_candidates {
                        last_before_err = Some(format!(
                            "upstream returned status {}",
                            head.resp.status().as_u16()
                        ));
                        continue;
                    }
                } else {
                    cfg.health.record_connect_success(&cand_provider);
                }
                if !cand_sticky {
                    cfg.metrics.inc(&cfg.metrics.upstream_failovers_total);
                }
                let served_model_id = mapped_model.unwrap_or(&model_id).to_owned();
                chosen = Some((cand_provider, served_model_id, cand_sticky, head));
                break;
            }
            Err(UpstreamPostError::BeforeResponse(msg)) => {
                if cfg.health.record_connect_failure(&cand_provider) {
                    cfg.metrics.inc(&cfg.metrics.passive_quarantines_total);
                }
                last_before_err = Some(msg);
            }
            Err(UpstreamPostError::ResponseTimeout) => {
                cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
                if tenant.mode == GatewayMode::Metered {
                    let _ = cfg.metered.settle(&idem_key, 0);
                }
                return Ok(json_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream response timed out",
                ));
            }
            Err(UpstreamPostError::BodyInterrupted) => {
                cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
                if tenant.mode == GatewayMode::Metered {
                    let prefill_cost =
                        estimate_worst_case_micros(prefill_est, in_price_per_mtok_micros, 0, 0);
                    if let Ok((charged, _)) = cfg.metered.settle(&idem_key, prefill_cost) {
                        cfg.metrics
                            .add(&cfg.metrics.metered_billed_micros_total, charged);
                        cfg.persist_billing_snapshot();
                    }
                }
                return Ok(json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream stream interrupted",
                ));
            }
        }
    }
    let Some((sel_provider, served_model_id, sticky_hit, up_head)) = chosen else {
        cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
        if tenant.mode == GatewayMode::Metered {
            let _ = cfg.metered.settle(&idem_key, 0);
        }
        return Ok(json_error(
            StatusCode::BAD_GATEWAY,
            &last_before_err.unwrap_or_else(|| "upstream connect failed".to_owned()),
        ));
    };
    let UpstreamHead {
        resp: up_resp,
        sender: up_sender,
        origin_key: up_origin_key,
        keep_alive: up_keep_alive,
    } = up_head;
    let status = up_resp.status();
    let content_type = up_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let is_sse = content_type
        .to_ascii_lowercase()
        .starts_with("text/event-stream");
    if is_sse {
        cfg.metrics.inc(&cfg.metrics.requests_sse_total);
        let prefill_cost = if status.is_success() {
            estimate_worst_case_micros(prefill_est, in_price_per_mtok_micros, 0, 0)
        } else {
            0
        };
        let att_payload = RouteAttestationPayload {
            request_id: request_id.clone(),
            upstream_provider: sel_provider.clone(),
            model_id: served_model_id,
            zdr_contract_id: tenant.zdr_contract_id,
            cache_hit_tokens: 0,
            cost_micros: prefill_cost,
        };
        let att_hdr = sign_route_attestation(&att_payload, &cfg.signing_key_id, &cfg.signing_key)
            .and_then(|att| encode_route_attestation_header(&att))
            .unwrap_or_default();
        let (sse_pool, sse_key, sse_sender) = if up_keep_alive {
            (
                Some(Arc::clone(&pool)),
                Some(up_origin_key),
                Some(up_sender),
            )
        } else {
            (None, None, None)
        };
        let stream_body = BlindSseStreamBody {
            inner: Box::pin(up_resp.into_body()),
            bytes_forwarded: 0,
            line_buf: Vec::new(),
            line_overflow: false,
            observed_usage: None,
            status_success: status.is_success(),
            settled: false,
            cfg: Arc::clone(&cfg),
            mode: tenant.mode,
            tenant_id: tenant.tenant_id,
            idem_key,
            prefill_est,
            in_price_per_mtok_micros,
            out_price_per_mtok_micros,
            work_class,
            _pack_guard: _pack_guard.take(),
            pool: sse_pool,
            origin_key: sse_key,
            sender: sse_sender,
        }
        .boxed();
        let resp = Response::builder()
            .status(status)
            .header(CONTENT_TYPE, content_type)
            .header(CACHE_CONTROL, "no-cache")
            .header("x-content-type-options", "nosniff")
            .header("x-request-id", &request_id)
            .header("x-srx-upstream-provider", &sel_provider)
            .header(
                "x-srx-sticky-hit",
                if sticky_hit { "true" } else { "false" },
            )
            .header("x-srx-zdr-assurance", "contractual_dpa_pinned")
            .header("x-srx-cost-micros", prefill_cost.to_string())
            .header("x-srx-quota-remaining-micros", quota_remaining.to_string())
            .header("x-srx-quota-reset-at", quota_reset_at.to_string())
            .header("x-srx-quota-state", quota_state.as_header_str())
            .header("x-srx-limit-kind", limit_kind.as_header_str())
            .header("x-srx-route-attestation", att_hdr)
            .body(stream_body)
            .unwrap_or_else(|_| {
                Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            });
        return Ok(resp);
    }

    let resp_bytes =
        match collect_bounded_body(up_resp.into_body(), MAX_UPSTREAM_RESPONSE_BYTES).await {
            Ok(bytes) => {
                if up_keep_alive {
                    pool.put(up_origin_key, up_sender);
                }
                bytes
            }
            Err(()) => {
                // Bill-on-disconnect: settle consumed prefill estimate even on interrupted body.
                cfg.metrics.inc(&cfg.metrics.requests_upstream_errors_total);
                if tenant.mode == GatewayMode::Metered {
                    let prefill_cost =
                        estimate_worst_case_micros(prefill_est, in_price_per_mtok_micros, 0, 0);
                    if let Ok((charged, _)) = cfg.metered.settle(&idem_key, prefill_cost) {
                        cfg.metrics
                            .add(&cfg.metrics.metered_billed_micros_total, charged);
                        cfg.persist_billing_snapshot();
                    }
                }
                return Ok(json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream stream interrupted",
                ));
            }
        };

    // A final non-2xx response without an upstream `usage` object is not billed: the
    // reservation is released and the error body is never counted as output tokens.
    let usage = extract_usage_tokens(&resp_bytes).or_else(|| {
        status.is_success().then(|| {
            let est_out = if is_embeddings {
                0
            } else {
                u64::try_from(resp_bytes.len() / 4).unwrap_or(1).max(1)
            };
            (prefill_est, est_out, 0)
        })
    });
    let (in_tok, out_tok, cached_tok) = usage.unwrap_or_default();
    let uncached_in_tok = in_tok.saturating_sub(cached_tok);
    let cached_in_cost = estimate_worst_case_micros(cached_tok, in_price_per_mtok_micros, 0, 0);
    let uncached_and_out_cost = estimate_worst_case_micros(
        uncached_in_tok,
        in_price_per_mtok_micros,
        out_tok,
        out_price_per_mtok_micros,
    );
    let (cost_micros, final_state, final_kind, final_reset) = match tenant.mode {
        GatewayMode::Metered => {
            let metered_cost = uncached_and_out_cost.saturating_add(weighted_pack_micros(
                cached_in_cost,
                PackWorkClass::CacheHit,
            ));
            let (charged, rem) = cfg
                .metered
                .settle(&idem_key, metered_cost)
                .unwrap_or((0, 0));
            cfg.metrics
                .add(&cfg.metrics.metered_billed_micros_total, charged);
            cfg.persist_billing_snapshot();
            quota_remaining = rem;
            (charged, quota_state, limit_kind, quota_reset_at)
        }
        GatewayMode::Pack => {
            let weighted = weighted_pack_micros(cached_in_cost, PackWorkClass::CacheHit)
                .saturating_add(weighted_pack_micros(uncached_and_out_cost, work_class));
            let settled_at = now_utc_secs();
            let st = usage.and_then(|_| {
                cfg.pack
                    .record_usage(&tenant.tenant_id, weighted, settled_at)
                    .ok()
            });
            if let Some(s) = st {
                cfg.metrics
                    .add(&cfg.metrics.pack_weighted_micros_total, weighted);
                cfg.persist_billing_snapshot();
                quota_remaining = s.remaining_micros;
                (weighted, s.state, s.limit_kind, s.reset_at_secs)
            } else {
                (weighted, quota_state, limit_kind, quota_reset_at)
            }
        }
    };

    let att_payload = RouteAttestationPayload {
        request_id: request_id.clone(),
        upstream_provider: sel_provider.clone(),
        model_id: served_model_id,
        zdr_contract_id: tenant.zdr_contract_id,
        cache_hit_tokens: cached_tok,
        cost_micros,
    };
    let att_hdr = sign_route_attestation(&att_payload, &cfg.signing_key_id, &cfg.signing_key)
        .and_then(|att| encode_route_attestation_header(&att))
        .unwrap_or_default();

    let body = Full::new(resp_bytes).map_err(|n| match n {}).boxed();
    let resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("x-request-id", &request_id)
        .header("x-srx-upstream-provider", &sel_provider)
        .header(
            "x-srx-sticky-hit",
            if sticky_hit { "true" } else { "false" },
        )
        .header("x-srx-zdr-assurance", "contractual_dpa_pinned")
        .header("x-srx-cost-micros", cost_micros.to_string())
        .header("x-srx-quota-remaining-micros", quota_remaining.to_string())
        .header("x-srx-quota-reset-at", final_reset.to_string())
        .header("x-srx-quota-state", final_state.as_header_str())
        .header("x-srx-limit-kind", final_kind.as_header_str())
        .header("x-srx-route-attestation", att_hdr)
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed()));
    Ok(resp)
}

fn is_retryable_upstream_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 502 | 503 | 504 | 529)
}

enum UpstreamPostError {
    BeforeResponse(String),
    /// The upstream accepted the request but sent no response head in time. This depends on
    /// the request (for example a long non-streaming completion), so it is not a host failure.
    ResponseTimeout,
    BodyInterrupted,
}

struct UpstreamHead {
    resp: Response<Incoming>,
    sender: UpstreamSender,
    origin_key: UpstreamOriginKey,
    keep_alive: bool,
}

async fn post_upstream_json(
    upstream_base_url: &str,
    path: &str,
    api_key: &str,
    body: Vec<u8>,
    request_id: &str,
) -> Result<(StatusCode, String, Bytes), UpstreamPostError> {
    send_upstream_request(
        upstream_base_url,
        "POST",
        path,
        api_key,
        Some(Bytes::from(body)),
        request_id,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_upstream_request(
    upstream_base_url: &str,
    method: &str,
    path: &str,
    api_key: &str,
    body: Option<Bytes>,
    request_id: &str,
    pool: Option<&UpstreamConnPool>,
    metrics: Option<&GatewayMetrics>,
) -> Result<(StatusCode, String, Bytes), UpstreamPostError> {
    let head = send_upstream_head(
        upstream_base_url,
        method,
        path,
        api_key,
        body,
        request_id,
        pool,
        metrics,
    )
    .await?;
    let status = head.resp.status();
    let content_type = head
        .resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let resp_bytes = collect_bounded_body(head.resp.into_body(), MAX_UPSTREAM_RESPONSE_BYTES)
        .await
        .map_err(|()| UpstreamPostError::BodyInterrupted)?;
    if head.keep_alive
        && let Some(p) = pool
    {
        p.put(head.origin_key, head.sender);
    }
    Ok((status, content_type, resp_bytes))
}

async fn dial_upstream(
    is_tls: bool,
    up_host: &str,
    up_port: u16,
) -> Result<UpstreamSender, UpstreamPostError> {
    if is_tls {
        let tls_cfg = shared_rustls_client_config().map_err(UpstreamPostError::BeforeResponse)?;
        let tcp = connect_checked_upstream(up_host, up_port).await?;
        let sni = ServerName::try_from(up_host.to_owned())
            .map_err(|_| UpstreamPostError::BeforeResponse("invalid upstream SNI".to_owned()))?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let tls = tokio::time::timeout(UPSTREAM_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| UpstreamPostError::BeforeResponse("upstream TLS timed out".to_owned()))?
            .map_err(|_| {
                UpstreamPostError::BeforeResponse("upstream TLS handshake failed".to_owned())
            })?;
        let (snd, conn) = tokio::time::timeout(
            UPSTREAM_TIMEOUT,
            hyper::client::conn::http1::handshake(TokioIo::new(tls)),
        )
        .await
        .map_err(|_| UpstreamPostError::BeforeResponse("upstream HTTP timed out".to_owned()))?
        .map_err(|_| {
            UpstreamPostError::BeforeResponse("upstream HTTP handshake failed".to_owned())
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(snd)
    } else {
        let tcp = connect_checked_upstream(up_host, up_port).await?;
        let (snd, conn) = tokio::time::timeout(
            UPSTREAM_TIMEOUT,
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)),
        )
        .await
        .map_err(|_| UpstreamPostError::BeforeResponse("upstream HTTP timed out".to_owned()))?
        .map_err(|_| {
            UpstreamPostError::BeforeResponse("upstream HTTP handshake failed".to_owned())
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(snd)
    }
}

fn build_upstream_request(
    method: &str,
    up_path: &str,
    authority: &str,
    api_key: &str,
    body: Option<Bytes>,
    request_id: &str,
) -> Result<Request<Full<Bytes>>, UpstreamPostError> {
    let payload_bytes = body.unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(up_path)
        .header(HOST, authority)
        .header(AUTHORIZATION, format!("Bearer {api_key}"))
        .header("x-request-id", request_id)
        .header(
            "user-agent",
            format!("sharbh-gateway/{}", env!("CARGO_PKG_VERSION")),
        );
    if !payload_bytes.is_empty() || method == "POST" {
        builder = builder
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, payload_bytes.len());
    }
    builder
        .body(Full::new(payload_bytes))
        .map_err(|_| UpstreamPostError::BeforeResponse("build upstream request failed".to_owned()))
}

#[allow(clippy::too_many_arguments)]
async fn send_upstream_head(
    upstream_base_url: &str,
    method: &str,
    path: &str,
    api_key: &str,
    body: Option<Bytes>,
    request_id: &str,
    pool: Option<&UpstreamConnPool>,
    metrics: Option<&GatewayMetrics>,
) -> Result<UpstreamHead, UpstreamPostError> {
    let (is_tls, up_host, up_port, up_prefix) =
        parse_upstream_url(upstream_base_url).map_err(UpstreamPostError::BeforeResponse)?;
    let up_path = format!("{up_prefix}{path}");
    let authority = if up_host.contains(':') {
        if (is_tls && up_port == 443) || (!is_tls && up_port == 80) {
            format!("[{up_host}]")
        } else {
            format!("[{up_host}]:{up_port}")
        }
    } else if (is_tls && up_port == 443) || (!is_tls && up_port == 80) {
        up_host.clone()
    } else {
        format!("{up_host}:{up_port}")
    };
    let origin_key: UpstreamOriginKey = (is_tls, up_host.clone(), up_port);

    if let Some(p) = pool
        && let Some(mut sender) = p.take(&origin_key)
    {
        let req = build_upstream_request(
            method,
            &up_path,
            &authority,
            api_key,
            body.clone(),
            request_id,
        )?;
        let ready_ok = tokio::time::timeout(UPSTREAM_TIMEOUT, sender.ready())
            .await
            .is_ok_and(|r| r.is_ok());
        if ready_ok {
            match tokio::time::timeout(UPSTREAM_TIMEOUT, sender.send_request(req)).await {
                Ok(Ok(up_resp)) => {
                    if let Some(m) = metrics {
                        m.inc(&m.upstream_pool_hits_total);
                    }
                    let keep_alive = !response_requests_close(&up_resp);
                    return Ok(UpstreamHead {
                        resp: up_resp,
                        sender,
                        origin_key,
                        keep_alive,
                    });
                }
                // Stale keep-alive socket: redial below.
                Ok(Err(_)) => {}
                // The upstream has the request; sending it again would duplicate the work.
                Err(_) => return Err(UpstreamPostError::ResponseTimeout),
            }
        }
    }

    let mut sender = dial_upstream(is_tls, &up_host, up_port).await?;
    let req = build_upstream_request(method, &up_path, &authority, api_key, body, request_id)?;
    let up_resp = tokio::time::timeout(UPSTREAM_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| UpstreamPostError::ResponseTimeout)?
        .map_err(|_| UpstreamPostError::BeforeResponse("upstream send failed".to_owned()))?;
    if let Some(m) = metrics {
        m.inc(&m.upstream_pool_misses_total);
    }
    let keep_alive = !response_requests_close(&up_resp);
    Ok(UpstreamHead {
        resp: up_resp,
        sender,
        origin_key,
        keep_alive,
    })
}

async fn run_canary_probe_for_target(
    cfg: &GatewayConfig,
    schedule: &CanaryScheduleConfig,
    provider: &str,
    base_url: &str,
) -> CanaryProbeRecord {
    let checked = now_utc_secs();
    let target_model = cfg
        .mapped_model_for(provider, &schedule.model_id)
        .unwrap_or(&schedule.model_id);
    let failed_record = |verdict: CanaryProbeVerdict| CanaryProbeRecord {
        upstream_provider: provider.to_owned(),
        model_id: target_model.to_owned(),
        probe_id: schedule.probe_id.clone(),
        verdict,
        expected_sha256: schedule.expected_canonical_sha256.clone(),
        actual_sha256: String::new(),
        checked_utc_secs: checked,
    };
    let Some(api_key) = cfg.upstream_key_for(provider, schedule.risk_tier) else {
        let rec = failed_record(CanaryProbeVerdict::Unreachable);
        cfg.health.record_probe(&rec);
        return rec;
    };
    let body = serde_json::json!({
        "model": target_model,
        "temperature": 0,
        "max_tokens": 256,
        "messages": [{"role": "user", "content": schedule.prompt}],
    });
    let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let request_id = format!("canary_{}", next_request_id());
    let (status, _ct, resp_bytes) = match post_upstream_json(
        base_url,
        "/v1/chat/completions",
        api_key,
        body_bytes,
        &request_id,
    )
    .await
    {
        Ok(triple) => triple,
        Err(_) => {
            let rec = failed_record(CanaryProbeVerdict::Unreachable);
            cfg.health.record_probe(&rec);
            return rec;
        }
    };
    if !status.is_success() {
        let rec = failed_record(CanaryProbeVerdict::Unreachable);
        cfg.health.record_probe(&rec);
        return rec;
    }
    let Some(content) = extract_assistant_content(&resp_bytes) else {
        let rec = failed_record(CanaryProbeVerdict::FormatCorrupted);
        cfg.health.record_probe(&rec);
        return rec;
    };
    let spec = CanaryProbeSpec {
        probe_id: schedule.probe_id.clone(),
        upstream_provider: provider.to_owned(),
        model_id: target_model.to_owned(),
        required_json_keys: schedule.required_json_keys.clone(),
        expected_canonical_sha256: schedule.expected_canonical_sha256.clone(),
    };
    let record = evaluate_canary_response(&spec, &content, checked);
    cfg.health.record_probe(&record);
    record
}

/// Runs one deterministic temperature-0 canary probe against the primary upstream and updates `cfg.health`.
pub async fn run_canary_probe_once(
    cfg: &GatewayConfig,
    schedule: &CanaryScheduleConfig,
) -> CanaryProbeRecord {
    run_canary_probe_for_target(
        cfg,
        schedule,
        &cfg.upstream_provider,
        &cfg.upstream_base_url,
    )
    .await
}

/// Probes the primary upstream and every configured fallback target, updating `cfg.health`.
pub async fn run_canary_probes_all(
    cfg: &GatewayConfig,
    schedule: &CanaryScheduleConfig,
) -> Vec<CanaryProbeRecord> {
    let mut records = Vec::with_capacity(1 + cfg.fallback_upstreams.len());
    records.push(
        run_canary_probe_for_target(
            cfg,
            schedule,
            &cfg.upstream_provider,
            &cfg.upstream_base_url,
        )
        .await,
    );
    for target in &cfg.fallback_upstreams {
        records.push(
            run_canary_probe_for_target(cfg, schedule, &target.provider, &target.base_url).await,
        );
    }
    records
}

/// Spawns a periodic background task running temperature-0 canary probes across all upstreams.
pub fn spawn_canary_scheduler(
    cfg: Arc<GatewayConfig>,
    schedule: CanaryScheduleConfig,
) -> tokio::task::JoinHandle<()> {
    let period = Duration::from_secs(schedule.interval_secs.max(10));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        loop {
            ticker.tick().await;
            let _ = run_canary_probes_all(&cfg, &schedule).await;
        }
    })
}

struct ActiveConnGuard {
    metrics: Arc<GatewayMetrics>,
    drain_notify: Arc<tokio::sync::Notify>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self
            .metrics
            .active_connections
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.drain_notify.notify_waiters();
        }
    }
}

async fn wait_for_shutdown_watch(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Runs the blind-streaming `hyper 1.x` gateway server with explicit Slowloris header/body
/// timeouts, capping concurrent connections and draining keep-alive sockets on shutdown.
pub async fn serve_on_listener_with_timeouts<F>(
    listener: tokio::net::TcpListener,
    cfg: Arc<GatewayConfig>,
    shutdown: F,
    drain_timeout: Duration,
    header_read_timeout: Duration,
    body_read_timeout: Duration,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    let tls_acceptor = cfg
        .tls_server_config
        .as_ref()
        .map(|s| tokio_rustls::TlsAcceptor::from(Arc::clone(s)));
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let drain_notify = Arc::new(tokio::sync::Notify::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let pool = Arc::new(UpstreamConnPool::new());
    loop {
        let permit = tokio::select! {
            _ = &mut shutdown => break,
            acquired = Arc::clone(&conn_sem).acquire_owned() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => break,
                }
            }
        };
        let stream = tokio::select! {
            _ = &mut shutdown => {
                drop(permit);
                break;
            }
            accepted = listener.accept() => {
                let (s, _peer) = accepted.map_err(|e| format!("accept failed: {e}"))?;
                s
            }
        };
        cfg.metrics
            .active_connections
            .fetch_add(1, Ordering::AcqRel);
        let guard = ActiveConnGuard {
            metrics: Arc::clone(&cfg.metrics),
            drain_notify: Arc::clone(&drain_notify),
            _permit: permit,
        };
        let cfg_clone = Arc::clone(&cfg);
        let pool_clone = Arc::clone(&pool);
        let acceptor = tls_acceptor.clone();
        let mut conn_shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let _conn_guard = guard;
            let svc = service_fn(move |req| {
                handle_request(
                    req,
                    Arc::clone(&cfg_clone),
                    Arc::clone(&pool_clone),
                    body_read_timeout,
                )
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout)
                .max_buf_size(MAX_CLIENT_HTTP1_BUF_BYTES);
            if let Some(acc) = acceptor {
                let Ok(Ok(tls_stream)) =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(stream)).await
                else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let mut conn = std::pin::pin!(builder.serve_connection(io, svc));
                tokio::select! {
                    _ = &mut conn => {}
                    _ = wait_for_shutdown_watch(&mut conn_shutdown_rx) => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
            } else {
                let io = TokioIo::new(stream);
                let mut conn = std::pin::pin!(builder.serve_connection(io, svc));
                tokio::select! {
                    _ = &mut conn => {}
                    _ = wait_for_shutdown_watch(&mut conn_shutdown_rx) => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
            }
        });
    }
    let _ = shutdown_tx.send(true);
    if !drain_timeout.is_zero() {
        let _ = tokio::time::timeout(drain_timeout, async {
            loop {
                let notified = drain_notify.notified();
                if cfg.metrics.active_connections.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await;
    }
    Ok(())
}

/// Runs the blind-streaming `hyper 1.x` gateway server until `shutdown` resolves,
/// capping concurrent connections and draining in-flight connections up to `drain_timeout`.
pub async fn serve_on_listener_with_drain<F>(
    listener: tokio::net::TcpListener,
    cfg: Arc<GatewayConfig>,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    serve_on_listener_with_timeouts(
        listener,
        cfg,
        shutdown,
        drain_timeout,
        DEFAULT_CLIENT_HEADER_READ_TIMEOUT,
        DEFAULT_CLIENT_BODY_READ_TIMEOUT,
    )
    .await
}

/// Runs the blind-streaming `hyper 1.x` gateway server until `shutdown` resolves.
pub async fn serve_on_listener_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    cfg: Arc<GatewayConfig>,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    serve_on_listener_with_drain(listener, cfg, shutdown, DEFAULT_SHUTDOWN_DRAIN_TIMEOUT).await
}

/// Runs the blind-streaming `hyper 1.x` gateway server on an already-bound TCP listener.
pub async fn serve_on_listener(
    listener: tokio::net::TcpListener,
    cfg: Arc<GatewayConfig>,
) -> Result<(), String> {
    serve_on_listener_with_shutdown(listener, cfg, std::future::pending()).await
}

/// Binds `addr` and runs the blind-streaming gateway server until `shutdown` resolves.
pub async fn serve_tcp_with_shutdown<F>(
    addr: SocketAddr,
    cfg: Arc<GatewayConfig>,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind {addr} failed: {e}"))?;
    serve_on_listener_with_shutdown(listener, cfg, shutdown).await
}

/// Binds `addr` and runs the blind-streaming gateway server.
pub async fn serve_tcp(addr: SocketAddr, cfg: Arc<GatewayConfig>) -> Result<(), String> {
    serve_tcp_with_shutdown(addr, cfg, std::future::pending()).await
}

async fn collect_bounded_body<B>(body: B, max_bytes: usize) -> Result<Bytes, ()>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let limited = Limited::new(body, max_bytes);
    match tokio::time::timeout(UPSTREAM_BODY_TIMEOUT, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::{
        collect_bounded_body, inject_prompt_cache_key, is_allowed_upstream_ip, is_safe_request_id,
        is_safe_upstream_url, parse_upstream_url,
    };
    use bytes::Bytes;
    use http_body_util::Full;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn parse_upstream_url_rejects_userinfo_query_fragment_control_and_zero_port() {
        for bad in [
            "https://user:pass@api.example.com/v1",
            "http://evil.com@127.0.0.1:8080",
            "https://api.example.com/v1?foo=bar",
            "https://api.example.com/v1#frag",
            "https://api.example.com/v1\r\nX-Injected: 1",
            "https://api.example.com/v1\n",
            "https://api.example.com/v1 ",
            "https://api.example.com\\evil",
            "http://127.0.0.1:0",
            "http://[::1]:0/v1",
            "https://api.example.com:+443/v1",
            "https://api.example.com:0443/v1",
            "http://[::1]:+8080/v1",
            "http://[not-ipv6]:8080/v1",
            "https://api.example.com/v1\u{200B}",
        ] {
            assert!(parse_upstream_url(bad).is_err(), "expected reject: {bad}");
            assert!(!is_safe_upstream_url(bad), "expected unsafe: {bad}");
        }
        assert!(parse_upstream_url("https://api.example.com/v1").is_ok());
        assert!(parse_upstream_url("http://[::1]:8080/v1").is_ok());
    }

    #[test]
    fn safe_request_id_and_upstream_ip_guards_reject_unsafe_inputs() {
        assert!(is_safe_request_id("req_01-abc.9"));
        for bad in ["", " ", " req", "req ", "req id", "req\u{200B}1", "req\n1"] {
            assert!(!is_safe_request_id(bad), "expected reject: {bad:?}");
        }
        assert!(is_allowed_upstream_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_allowed_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            0, 1, 2, 3
        ))));
        assert!(!is_allowed_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            240, 0, 0, 1
        ))));
        assert!(!is_allowed_upstream_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xf000, 1
        ))));
    }

    #[tokio::test]
    async fn collect_bounded_body_enforces_byte_limit() {
        let ok = collect_bounded_body(Full::new(Bytes::from_static(b"hello")), 5).await;
        assert_eq!(ok, Ok(Bytes::from_static(b"hello")));

        let too_big = collect_bounded_body(Full::new(Bytes::from_static(b"hello!")), 5).await;
        assert!(too_big.is_err());
    }

    #[test]
    fn inject_prompt_cache_key_accounts_for_max_completion_tokens_and_strips_on_empty_key() {
        let req = br#"{"model":"o3","max_completion_tokens":8192,"prompt_cache_key":"attacker"}"#;
        let (out, model, _prefill, max_out) = inject_prompt_cache_key(req, "hmac_key_1");
        assert_eq!(model, "o3");
        assert_eq!(max_out, 8192);
        let parsed: serde_json::Value =
            serde_json::from_slice(&out).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(
            parsed.get("prompt_cache_key").and_then(|v| v.as_str()),
            Some("hmac_key_1")
        );

        let (stripped, _, _, capped) = inject_prompt_cache_key(
            br#"{"model":"o3","max_completion_tokens":999999,"prompt_cache_key":"attacker"}"#,
            "",
        );
        assert_eq!(capped, 65_536);
        let parsed_stripped: serde_json::Value =
            serde_json::from_slice(&stripped).unwrap_or_else(|e| panic!("json: {e}"));
        assert!(parsed_stripped.get("prompt_cache_key").is_none());
    }
}
