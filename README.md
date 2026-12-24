# Sharbh Gateway (`srx-gateway`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (self-hostable `Apache-2.0` scaffold; hosted SaaS gated post-`v0.1.0` GA)
* **Standard:** ASD-STE100 Issue 9

## Overview

`SharbhDev/gateway` builds `srx-gateway`, a stateless pure-Rust (`Apache-2.0`) inference router designed for Sharbh (`ADR-0014`).
It provides two non-colliding billing modes:

* **`metered`:** Prepaid pay-as-you-go with atomic pre-flight worst-case reservations, `Idempotency-Key` deduplication, and bill-on-disconnect settlement.
* **`pack`:** Quota-capped monthly open-weight tier denominated in `wholesale_usd_micros` (`0.1x` cached input, `1.0x` interactive, `0.35x` batch), `<= 2` concurrent streams, bulk fan-out blocking, and `75%–95%` `amber` backpressure.

## Security and Privacy Posture

* **Blind streaming:** Retains zero prompt or completion bodies across proxy paths and logs.
* **Tenant isolation:** Authenticates `Authorization: Bearer srx_gw_*` with constant-time SHA-256 verification, rejects cookies, derives per-tenant HMAC-SHA256 `prompt_cache_key` values, and shards upstream API keys by risk tier.
* **Route attestations:** Signs canonical RFC 8785 JCS route receipts with Ed25519 in `x-srx-route-attestation`.
* **Quantization canaries:** Runs deterministic temperature-0 JSON probes and quarantines degraded upstream hosts.
* **Hosted gate:** Hosted multi-tenant `api.sharbh.dev` and `console.sharbh.dev` wait until after Sharbh `v0.1.0` GA.

## Canonical `X-Srx-*` Response Headers

* `x-srx-upstream-provider`
* `x-srx-sticky-hit`
* `x-srx-zdr-assurance`
* `x-srx-cost-micros`
* `x-srx-quota-remaining-micros`
* `x-srx-quota-reset-at`
* `x-srx-quota-state` (`green`, `amber`, `red`)
* `x-srx-limit-kind` (`burst`, `rolling_5h`, `rolling_7d`, `rolling_30d`)
* `x-srx-route-attestation`

## Quick Start (Self-Hosted)

Store no raw secrets inside the JSON config file.
Resolve the Ed25519 signing seed from a `0600` file (`signing_key_path`) or env var (`signing_key_hex_env`).
Resolve the HMAC secret, tenant tokens, and upstream key shards strictly from environment variables.

```json
{
  "listen": "127.0.0.1:8787",
  "upstream_base_url": "https://router.huggingface.co",
  "upstream_provider": "hf-inference",
  "signing_key_id": "gw-prod-1",
  "signing_key_path": "/etc/srx-gateway/signing.key",
  "hmac_secret_env": "SRX_GW_HMAC_SECRET",
  "in_price_per_mtok_micros": 300000,
  "out_price_per_mtok_micros": 1200000,
  "upstream_shards": {
    "vetted": "SRX_GW_UPSTREAM_VETTED",
    "standard": "SRX_GW_UPSTREAM_STANDARD"
  },
  "tenants": [
    {
      "tenant_id": "team-core",
      "key_sha256": "<64-char-lowercase-hex-sha256-of-srx_gw_token>",
      "mode": "metered",
      "risk_tier": "vetted",
      "zdr_contract_id": "dpa-2026-01",
      "initial_credit_micros": 5000000
    }
  ]
}
```

Generate a `0600` CSPRNG Ed25519 signing seed without printing the secret:

```text
srx-gateway keygen --out ./signing.key
```

Mint a `0600` CSPRNG `srx_gw_*` tenant Bearer token and print only its `key_sha256` digest:

```text
srx-gateway tenant-keygen --out ./tenant-a.token
```

Validate a config file and all required environment secrets without binding a port:

```text
srx-gateway check --config ./gateway.json
```

Print the Ed25519 public key for pinning in Sharbh `UserGlobal` `trusted_gateway_keys`:

```text
srx-gateway pubkey --config ./gateway.json
```

Start the self-hosted server:

```text
srx-gateway serve --config ./gateway.json
```

Run one configured temperature-0 canary probe and print its JSON verdict:

```text
srx-gateway canary-once --config ./gateway.json
```

Optional `"billing_state_path"` in `gateway.json` saves `metered` balances and active 30-day `pack` usage events atomically with mode `0600`.
One background writer saves the snapshot off the request path on the Tokio blocking pool and coalesces bursts into one write of the latest state.
A failed write increments `srx_gateway_billing_snapshots_failed_total`; the next billed request schedules a new write.
On restart, `srx-gateway` loads persisted balances and skips `initial_credit_micros` for restored `metered` tenants.

Optional `"tls_cert_path"` and `"tls_key_path"` enable native `tokio-rustls` TLS termination.
Set both paths together and protect the private key file with mode `0600` or stricter on Unix.
See [deploy/README.md](deploy/README.md) for hardened container and `systemd` deployment templates.

Optional `"canary"` block in `gateway.json` enables periodic background probing during `serve` (`interval_secs` floor `10`, automatic quarantine on degraded/corrupted/unreachable responses and recovery on healthy responses).

Optional `"fallback_upstreams"` list (`[{"provider":"secondary","base_url":"https://...","upstream_shards":{"vetted":"SRX_GW_FALLBACK_VETTED"}}]`) enables automatic canary-aware failover when the primary upstream is quarantined.
Each fallback target may define its own `"upstream_shards"` environment variable map for isolated provider credentials.
Each fallback target may define `"model_map"` to rewrite model names during failover and canary probes.
Failover responses sign the served model name in `x-srx-route-attestation`.
Failover responses set `x-srx-sticky-hit: false`, sign the active provider in `x-srx-route-attestation`, mark `/readyz` as `"degraded":true`, and increment `srx_gateway_upstream_failovers_total`.
Pre-response transport failures and retryable HTTP `502`, `503`, `504`, or `529` responses retry the next healthy fallback in the same request.
An inference request that gets no response head within 30 seconds returns `504 Gateway Timeout`, is not sent again, and does not count as a host failure.
Three consecutive failures passively quarantine a host for 60 seconds and increment `srx_gateway_passive_quarantines_total`.
Passive cooldown enters half-open state automatically after 60 seconds, while canary quarantines require a healthy canary probe.
Both `spawn_canary_scheduler` and `srx-gateway canary-once` probe the primary and every fallback target.

Optional `"max_rpm"` and `"max_tpm"` on each tenant entry enforce sliding 60-second burst limits before charge or slot acquisition.
All `429 Too Many Requests` responses emit RFC 9110 `Retry-After`, `x-srx-limit-kind`, `x-srx-quota-state: red`, and `x-srx-quota-reset-at`.
Config loading accepts only `https://` or loopback `http://` URLs for primary and fallback upstreams.
Dial-time IP checks block IMDS, link-local, unspecified, multicast, broadcast, and IPv4-mapped equivalents.

Optional `"model_prices"` overrides default input and output USD micros per million tokens for named models.
Optional `"allowed_models"` on each tenant entry restricts access by exact model name and returns `403 Forbidden` (`srx_gateway_requests_model_denied_total`) before billing or RPM consumption.
Send `SIGHUP` on Unix to reload tenant keys, `allowed_models`, and `model_prices` with zero downtime (`srx_gateway_config_reloads_total` and `srx_gateway_config_reloads_failed_total`).
Invalid reload files fail closed and keep the active policy unchanged.
Existing metered balances stay intact on reload; new metered tenants receive `initial_credit_micros`.

## Routes and Shutdown

* `GET /healthz`: Liveness probe returning `{"status":"ok","quarantined":<bool>}`.
* `GET /readyz`: Readiness probe returning `200 OK` when healthy and `503 Service Unavailable` when canary-quarantined.
* `GET /metrics`: Zero-PII Prometheus `0.0.4` text endpoint reporting request counters, billed micros, active `pack` streams, quarantine gauges for the primary and all fallbacks, reload counters, and snapshot stats.
* `GET /v1/models`: Authenticated proxy to upstream model listings (rejects cookies, enforces quarantine, filters `data` by tenant `allowed_models`, echoes `x-request-id`, sets `x-content-type-options: nosniff` and `cache-control: no-store`, and returns `x-srx-upstream-provider` and `x-srx-zdr-assurance`).
* `POST /v1/chat/completions` and `POST /v1/responses`: Blind-streaming inference endpoints with zero-buffering `text/event-stream` SSE passthrough, live `pack` stream slot holding, automatic mid-stream `metered` bill-on-disconnect settlement, `usage` + `cached_tokens` billing, signed `x-srx-route-attestation`, and optional `x-srx-work-class: off_peak_batch` (`0.35x` weight in `pack` mode; cached input weighted at `0.1x`).
* `POST /v1/embeddings`: Authenticated OpenAI-compatible embeddings proxy without `prompt_cache_key` mutation, with prompt-token billing, active failover, and signed `x-srx-route-attestation`.
* Wrong HTTP methods return `405 Method Not Allowed` with an `Allow` header.
* `srx-gateway serve` stops cleanly on `SIGINT` and `SIGTERM`, closes idle keep-alive sockets immediately, drains active requests for up to 5 seconds, flushes the billing snapshot off the Tokio workers, and aborts background tasks.
* `srx-gateway serve` enforces 15-second header and 30-second body (`408 Request Timeout`) Slowloris timeouts, caps client HTTP/1.1 buffers at `64 KiB`, bounds non-SSE upstream reads to 120 seconds, and caps concurrent connections at `1024`.
* `srx-gateway serve` caches a shared `rustls` root store, pools HTTP/1.1 keep-alive upstream sockets (`<= 16` per origin, 45-second TTL, auto-redial on stale EOF, SSE reuse only after clean EOF), and runs `SIGHUP` reloads off the Tokio workers.
* `GET /metrics` exposes `srx_gateway_active_connections`, `srx_gateway_requests_tpm_limited_total`, `srx_gateway_upstream_latency_ms` histogram (`_bucket`, `_sum`, `_count`), and `srx_gateway_upstream_pool_{hits,misses}_total`.

Run the verification suite:

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
