# Security Policy

## Supported Versions

Sharbh Gateway is at version `0.0.1`. Security reports apply to `0.0.1` and `main`.

| Version | Supported |
| :--- | :--- |
| `main` (`0.0.1`) | Yes |

## Report a Vulnerability

Do not open a public issue for a security vulnerability. Use one of these private channels:

* **GitHub Security Advisories:** Submit a private report at `https://github.com/SharbhDev/gateway/security/advisories/new`.
* **Maintainer email:** Send details to `sarvex.jatasra@gmail.com` with subject `[SECURITY] Sharbh Gateway`.

Include these details in your report:

* Affected file, module, or HTTP boundary.
* Steps that reproduce the issue or proof of concept.
* Security impact and suggested fix, if known.

## Response Timeline

* **Acknowledgment:** Within `48 hours` of receipt.
* **Initial triage:** Within `7 days` with severity and next steps.
* **Coordinated disclosure:** Within `90 days` after a fix lands, or earlier by mutual agreement.

## Security Scope

Reports on these boundaries receive top priority:

* Blind streaming proxy zero-payload retention and header redaction.
* Pre-flight balance reservation, idempotency deduplication, and bill-on-disconnect settlement.
* `X-Srx-Route-Attestation` RFC 8785 JCS canonicalization and Ed25519 signing keys.
* `pack` concurrent-stream limits, bulk fanout denial, and `amber` backpressure state transitions.
* Clean-room `rustls` and `ring` boundary and supply-chain compliance with `deny.toml`.

## Commit Signing and Provenance

* **Maintainer SSH signing key fingerprints:** `SHA256:WwQ2rJYJd1x9u6KG1Fe/2yxGG1XXIxbY4cH+xewWaSQ` and `SHA256:WJJJhe2BpwfB08UfMJWYwkeg7WxATwK17Uess1e0F8A` (`.srx/allowed_signers`, ED25519).
* **Org CI file-signing key fingerprint:** `SHA256:vvuveqj20Vy/qoFvVnAXWcQRAJhBMaN4GwdG2GHWD3k` (`.srx/allowed_signers`, ED25519, `file` namespace only).
