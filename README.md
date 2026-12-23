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

Run the gateway locally on loopback:

```text
cargo run -- --listen 127.0.0.1:8787
```

Run the verification suite:

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
