//! Zero-PII Prometheus Exposition Format `0.0.4` metrics for `srx-gateway`.

use crate::billing::{MeteredLedger, PackLedger};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// Histogram upper bounds in milliseconds for upstream response-head latency.
pub const LATENCY_BUCKET_BOUNDS_MS: [u64; 7] = [10, 50, 100, 250, 500, 1_000, 5_000];

/// Process-local atomic counters rendered at `GET /metrics` with zero tenant PII.
#[derive(Debug, Default)]
pub struct GatewayMetrics {
    pub requests_total: AtomicU64,
    pub requests_metered_total: AtomicU64,
    pub requests_pack_total: AtomicU64,
    pub requests_sse_total: AtomicU64,
    pub requests_unauthorized_total: AtomicU64,
    pub requests_rate_limited_total: AtomicU64,
    pub requests_tpm_limited_total: AtomicU64,
    pub requests_model_denied_total: AtomicU64,
    pub requests_upstream_errors_total: AtomicU64,
    pub upstream_failovers_total: AtomicU64,
    pub passive_quarantines_total: AtomicU64,
    pub config_reloads_total: AtomicU64,
    pub config_reloads_failed_total: AtomicU64,
    pub active_connections: AtomicU64,
    pub upstream_latency_buckets: [AtomicU64; 7],
    pub upstream_latency_ms_sum: AtomicU64,
    pub upstream_latency_ms_count: AtomicU64,
    pub upstream_pool_hits_total: AtomicU64,
    pub upstream_pool_misses_total: AtomicU64,
    pub metered_billed_micros_total: AtomicU64,
    pub pack_weighted_micros_total: AtomicU64,
    pub sse_disconnect_settlements_total: AtomicU64,
    pub billing_snapshots_saved_total: AtomicU64,
    pub billing_snapshots_failed_total: AtomicU64,
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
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
}

fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() || is_invisible_or_bidi(c) => {}
            c => out.push(c),
        }
    }
    out
}

impl GatewayMetrics {
    /// Increments a counter by `1` using relaxed saturating arithmetic.
    pub fn inc(&self, counter: &AtomicU64) {
        self.add(counter, 1);
    }

    /// Adds `delta` to a counter using relaxed saturating arithmetic so counters never wrap.
    pub fn add(&self, counter: &AtomicU64, delta: u64) {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(delta);
            match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Records one upstream response-head latency observation in milliseconds.
    pub fn observe_upstream_latency_ms(&self, elapsed_ms: u64) {
        self.add(&self.upstream_latency_ms_sum, elapsed_ms);
        self.inc(&self.upstream_latency_ms_count);
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            if elapsed_ms <= bound {
                self.inc(&self.upstream_latency_buckets[idx]);
            }
        }
    }

    /// Renders all counters and live ledger gauges in Prometheus `0.0.4` text format.
    pub fn render_prometheus(
        &self,
        upstream_provider: &str,
        quarantined: bool,
        metered: &MeteredLedger,
        pack: &PackLedger,
    ) -> String {
        self.render_prometheus_multi(&[(upstream_provider, quarantined)], metered, pack)
    }

    /// Renders all counters, ledger gauges, and per-provider quarantine gauges in Prometheus `0.0.4` format.
    pub fn render_prometheus_multi(
        &self,
        providers: &[(&str, bool)],
        metered: &MeteredLedger,
        pack: &PackLedger,
    ) -> String {
        let (metered_tenants, metered_balance, metered_reserved) = metered.snapshot_stats();
        let (_pack_tenants, pack_active_streams) = pack.snapshot_stats();
        let mut out = String::with_capacity(1920);

        let write_counter = |buf: &mut String, name: &str, help: &str, val: u64| {
            let _ = writeln!(buf, "# HELP {name} {help}");
            let _ = writeln!(buf, "# TYPE {name} counter");
            let _ = writeln!(buf, "{name} {val}");
        };

        write_counter(
            &mut out,
            "srx_gateway_requests_total",
            "Total authenticated or unauthenticated API requests received.",
            self.requests_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_metered_total",
            "Total admitted metered inference requests.",
            self.requests_metered_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_pack_total",
            "Total admitted pack inference requests.",
            self.requests_pack_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_sse_total",
            "Total streaming text/event-stream responses started.",
            self.requests_sse_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_unauthorized_total",
            "Total requests rejected with HTTP 401.",
            self.requests_unauthorized_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_rate_limited_total",
            "Total requests denied by balance, bulk-wave, or rolling quota limits.",
            self.requests_rate_limited_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_tpm_limited_total",
            "Total requests denied by per-tenant sliding TPM limits.",
            self.requests_tpm_limited_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_model_denied_total",
            "Total requests rejected with HTTP 403 by tenant model allowlist.",
            self.requests_model_denied_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_requests_upstream_errors_total",
            "Total upstream or quarantine errors returning HTTP 502 or 503.",
            self.requests_upstream_errors_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_upstream_failovers_total",
            "Total requests routed to a healthy fallback upstream after primary quarantine or transport failure.",
            self.upstream_failovers_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_passive_quarantines_total",
            "Total upstream hosts passively quarantined after consecutive transport failures.",
            self.passive_quarantines_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_config_reloads_total",
            "Total successful live policy reloads.",
            self.config_reloads_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_config_reloads_failed_total",
            "Total rejected live policy reload attempts.",
            self.config_reloads_failed_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_upstream_pool_hits_total",
            "Total upstream requests served over a reused keep-alive connection.",
            self.upstream_pool_hits_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_upstream_pool_misses_total",
            "Total upstream requests that dialed a fresh TCP/TLS connection.",
            self.upstream_pool_misses_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_metered_billed_micros_total",
            "Cumulative metered USD micros settled.",
            self.metered_billed_micros_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_pack_weighted_micros_total",
            "Cumulative pack weighted wholesale USD micros recorded.",
            self.pack_weighted_micros_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_sse_disconnect_settlements_total",
            "Total SSE streams settled after disconnect or upstream error.",
            self.sse_disconnect_settlements_total
                .load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_billing_snapshots_saved_total",
            "Total billing ledger snapshots written atomically to disk.",
            self.billing_snapshots_saved_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "srx_gateway_billing_snapshots_failed_total",
            "Total billing ledger snapshot persistence failures.",
            self.billing_snapshots_failed_total.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP srx_gateway_upstream_quarantined Whether the upstream provider is quarantined by canary probes."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_upstream_quarantined gauge");
        let mut deduped_providers: Vec<(String, bool)> = Vec::with_capacity(providers.len());
        for &(raw_provider, is_quarantined) in providers {
            let provider = escape_label_value(raw_provider);
            if let Some((_, q)) = deduped_providers.iter_mut().find(|(p, _)| *p == provider) {
                *q |= is_quarantined;
            } else {
                deduped_providers.push((provider, is_quarantined));
            }
        }
        for (provider, is_quarantined) in deduped_providers {
            let _ = writeln!(
                out,
                "srx_gateway_upstream_quarantined{{provider=\"{provider}\"}} {}",
                u8::from(is_quarantined)
            );
        }
        let _ = writeln!(
            out,
            "# HELP srx_gateway_metered_tenants Number of metered tenant accounts tracked."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_metered_tenants gauge");
        let _ = writeln!(out, "srx_gateway_metered_tenants {metered_tenants}");
        let _ = writeln!(
            out,
            "# HELP srx_gateway_metered_balance_micros Total metered prepaid balance in USD micros."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_metered_balance_micros gauge");
        let _ = writeln!(out, "srx_gateway_metered_balance_micros {metered_balance}");
        let _ = writeln!(
            out,
            "# HELP srx_gateway_metered_reserved_micros Total metered in-flight reserved USD micros."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_metered_reserved_micros gauge");
        let _ = writeln!(
            out,
            "srx_gateway_metered_reserved_micros {metered_reserved}"
        );
        let _ = writeln!(
            out,
            "# HELP srx_gateway_pack_active_streams Number of active concurrent pack streams."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_pack_active_streams gauge");
        let _ = writeln!(out, "srx_gateway_pack_active_streams {pack_active_streams}");
        let _ = writeln!(
            out,
            "# HELP srx_gateway_upstream_latency_ms Upstream response-head latency in milliseconds."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_upstream_latency_ms histogram");
        let mut prev_bucket = 0u64;
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            let val = self.upstream_latency_buckets[idx]
                .load(Ordering::Relaxed)
                .max(prev_bucket);
            prev_bucket = val;
            let _ = writeln!(
                out,
                "srx_gateway_upstream_latency_ms_bucket{{le=\"{bound}\"}} {val}"
            );
        }
        let latency_count = self
            .upstream_latency_ms_count
            .load(Ordering::Relaxed)
            .max(prev_bucket);
        let _ = writeln!(
            out,
            "srx_gateway_upstream_latency_ms_bucket{{le=\"+Inf\"}} {latency_count}"
        );
        let _ = writeln!(
            out,
            "srx_gateway_upstream_latency_ms_sum {}",
            self.upstream_latency_ms_sum.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "srx_gateway_upstream_latency_ms_count {latency_count}");
        let _ = writeln!(
            out,
            "# HELP srx_gateway_active_connections Number of active client HTTP connections."
        );
        let _ = writeln!(out, "# TYPE srx_gateway_active_connections gauge");
        let _ = writeln!(
            out,
            "srx_gateway_active_connections {}",
            self.active_connections.load(Ordering::Relaxed)
        );

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_label_value_strips_cr_controls_and_bidi_while_preserving_prometheus_escapes() {
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
        assert_eq!(escape_label_value("prov\r\nfake 1"), "prov\\nfake 1");
        assert_eq!(escape_label_value("prov\x00\x7f\u{202E}evil"), "provevil");
        assert_eq!(
            escape_label_value("prov\u{200B}\u{FEFF}\u{E0061}ok"),
            "provok"
        );
        assert_eq!(
            escape_label_value("prov\u{2028}\u{2029}\u{206A}\u{3164}ok"),
            "provok"
        );
    }

    #[test]
    fn counters_saturate_at_u64_max_instead_of_wrapping() {
        let metrics = GatewayMetrics::default();
        metrics
            .metered_billed_micros_total
            .store(u64::MAX - 5, Ordering::Relaxed);
        metrics.add(&metrics.metered_billed_micros_total, 20);
        assert_eq!(
            metrics.metered_billed_micros_total.load(Ordering::Relaxed),
            u64::MAX
        );
        metrics.inc(&metrics.metered_billed_micros_total);
        assert_eq!(
            metrics.metered_billed_micros_total.load(Ordering::Relaxed),
            u64::MAX
        );
    }

    #[test]
    fn render_prometheus_multi_dedups_providers_fail_closed_and_keeps_histogram_monotonic() {
        let metrics = GatewayMetrics::default();
        // Simulate a concurrent scrape observing non-monotonic relaxed counters.
        metrics.upstream_latency_buckets[0].store(5, Ordering::Relaxed);
        metrics.upstream_latency_buckets[1].store(3, Ordering::Relaxed);
        metrics
            .upstream_latency_ms_count
            .store(4, Ordering::Relaxed);

        let metered = MeteredLedger::new();
        let pack = PackLedger::new(crate::billing::PackCaps::default());
        let rendered = metrics.render_prometheus_multi(
            &[
                ("together", false),
                ("together\u{202E}", true),
                ("fireworks", false),
                ("together", false),
            ],
            &metered,
            &pack,
        );

        let together_lines: Vec<&str> = rendered
            .lines()
            .filter(|l| l.starts_with("srx_gateway_upstream_quarantined{provider=\"together\"}"))
            .collect();
        assert_eq!(
            together_lines,
            vec!["srx_gateway_upstream_quarantined{provider=\"together\"} 1"]
        );
        assert!(rendered.contains("srx_gateway_upstream_quarantined{provider=\"fireworks\"} 0\n"));
        assert!(rendered.contains("srx_gateway_upstream_latency_ms_bucket{le=\"10\"} 5\n"));
        assert!(rendered.contains("srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 5\n"));
        assert!(rendered.contains("srx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 5\n"));
        assert!(rendered.contains("srx_gateway_upstream_latency_ms_count 5\n"));
    }
}
