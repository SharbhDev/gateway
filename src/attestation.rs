//! RFC 8785 JCS route attestation signing and verification (`X-Srx-Route-Attestation`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Domain separation prefix shared byte-for-byte with `srx-proto::gateway`.
pub const GATEWAY_ATTESTATION_DOMAIN: &[u8] = b"srx.gateway.route.v1\0";
/// Maximum serialized Base64 `x-srx-route-attestation` header size (`8 KiB`).
pub const MAX_ROUTE_ATTESTATION_HEADER_BYTES: usize = 8 * 1024;

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Canonical route attestation payload serialized under RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteAttestationPayload {
    pub request_id: String,
    pub upstream_provider: String,
    pub model_id: String,
    pub zdr_contract_id: String,
    pub cache_hit_tokens: u64,
    pub cost_micros: u64,
}

impl RouteAttestationPayload {
    /// Serializes fields in strict ASCII lexicographical RFC 8785 JCS order.
    pub fn canonical_jcs_json(&self) -> String {
        let mut out = String::with_capacity(192);
        out.push('{');
        out.push_str("\"cache_hit_tokens\":");
        out.push_str(&self.cache_hit_tokens.to_string());
        out.push_str(",\"cost_micros\":");
        out.push_str(&self.cost_micros.to_string());
        out.push_str(",\"model_id\":");
        push_jcs_string(&mut out, &self.model_id);
        out.push_str(",\"request_id\":");
        push_jcs_string(&mut out, &self.request_id);
        out.push_str(",\"upstream_provider\":");
        push_jcs_string(&mut out, &self.upstream_provider);
        out.push_str(",\"zdr_contract_id\":");
        push_jcs_string(&mut out, &self.zdr_contract_id);
        out.push('}');
        out
    }
}

fn push_jcs_string(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Signed route attestation transmitted inside `x-srx-route-attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRouteAttestation {
    pub key_id: String,
    pub payload: RouteAttestationPayload,
    pub signature_b64: String,
}

/// Errors emitted while signing, encoding, or verifying route attestations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AttestationError {
    #[error("route attestation header exceeds {max} bytes (got {actual})")]
    HeaderTooLarge { actual: usize, max: usize },
    #[error("invalid attestation encoding: {detail}")]
    InvalidEncoding { detail: String },
    #[error("unsafe or empty attestation field '{field}'")]
    UnsafeField { field: String },
    #[error("attestation signing key '{key_id}' is revoked")]
    KeyRevoked { key_id: String },
    #[error("unknown attestation signing key '{key_id}'")]
    UnknownKey { key_id: String },
    #[error("attestation Ed25519 signature verification failed")]
    SignatureInvalid,
    #[error("attestation request_id mismatch: expected '{expected}', got '{actual}'")]
    RequestIdMismatch { expected: String, actual: String },
}

fn is_unsafe_text(value: &str) -> bool {
    value.trim().is_empty()
        || value.trim() != value
        || value.chars().any(|c| {
            c == '\0'
                || c.is_control()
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
        })
}

/// Returns domain-separated RFC 8785 JCS signing bytes.
pub fn route_attestation_signing_bytes(payload: &RouteAttestationPayload) -> Vec<u8> {
    let jcs = payload.canonical_jcs_json();
    let mut out = Vec::with_capacity(GATEWAY_ATTESTATION_DOMAIN.len() + jcs.len());
    out.extend_from_slice(GATEWAY_ATTESTATION_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    out
}

/// Signs a [`RouteAttestationPayload`] with Ed25519.
pub fn sign_route_attestation(
    payload: &RouteAttestationPayload,
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<SignedRouteAttestation, AttestationError> {
    validate_payload(key_id, payload)?;
    let msg = route_attestation_signing_bytes(payload);
    let sig = signing_key.sign(&msg);
    Ok(SignedRouteAttestation {
        key_id: key_id.to_owned(),
        payload: payload.clone(),
        signature_b64: encode_base64(&sig.to_bytes()),
    })
}

/// Encodes a [`SignedRouteAttestation`] into a Base64 HTTP header value (`<= 8 KiB`).
pub fn encode_route_attestation_header(
    att: &SignedRouteAttestation,
) -> Result<String, AttestationError> {
    validate_payload(&att.key_id, &att.payload)?;
    let sig_bytes = decode_base64_bounded(&att.signature_b64, 64)?;
    if sig_bytes.len() != 64 || sig_bytes.iter().all(|&b| b == 0) {
        return Err(AttestationError::SignatureInvalid);
    }
    let json = serde_json::to_vec(att).map_err(|e| AttestationError::InvalidEncoding {
        detail: e.to_string(),
    })?;
    let b64 = encode_base64(&json);
    if b64.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES {
        return Err(AttestationError::HeaderTooLarge {
            actual: b64.len(),
            max: MAX_ROUTE_ATTESTATION_HEADER_BYTES,
        });
    }
    Ok(b64)
}

/// Verifies a Base64 `x-srx-route-attestation` header value against trusted Ed25519 keys.
pub fn verify_route_attestation_header(
    header_val: &str,
    trusted_keys: &BTreeMap<String, String>,
    revoked_keys: &BTreeSet<String>,
    expected_request_id: Option<&str>,
) -> Result<SignedRouteAttestation, AttestationError> {
    if header_val.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES {
        return Err(AttestationError::HeaderTooLarge {
            actual: header_val.len(),
            max: MAX_ROUTE_ATTESTATION_HEADER_BYTES,
        });
    }
    let json = decode_base64_bounded(header_val, MAX_ROUTE_ATTESTATION_HEADER_BYTES)?;
    let att: SignedRouteAttestation =
        serde_json::from_slice(&json).map_err(|e| AttestationError::InvalidEncoding {
            detail: e.to_string(),
        })?;
    validate_payload(&att.key_id, &att.payload)?;
    if revoked_keys.contains(&att.key_id) {
        return Err(AttestationError::KeyRevoked {
            key_id: att.key_id.clone(),
        });
    }
    let Some(pk_hex) = trusted_keys.get(&att.key_id) else {
        return Err(AttestationError::UnknownKey {
            key_id: att.key_id.clone(),
        });
    };
    let pk_bytes = decode_hex_32(pk_hex)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| AttestationError::SignatureInvalid)?;
    if vk.is_weak() {
        return Err(AttestationError::SignatureInvalid);
    }
    let sig_bytes = decode_base64_bounded(&att.signature_b64, 64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AttestationError::SignatureInvalid)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = route_attestation_signing_bytes(&att.payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| AttestationError::SignatureInvalid)?;
    if let Some(exp) = expected_request_id
        && att.payload.request_id != exp
    {
        return Err(AttestationError::RequestIdMismatch {
            expected: exp.to_owned(),
            actual: att.payload.request_id.clone(),
        });
    }
    Ok(att)
}

fn validate_payload(
    key_id: &str,
    payload: &RouteAttestationPayload,
) -> Result<(), AttestationError> {
    for (field, val) in [
        ("key_id", key_id),
        ("request_id", payload.request_id.as_str()),
        ("upstream_provider", payload.upstream_provider.as_str()),
        ("model_id", payload.model_id.as_str()),
        ("zdr_contract_id", payload.zdr_contract_id.as_str()),
    ] {
        if is_unsafe_text(val) {
            return Err(AttestationError::UnsafeField {
                field: field.to_owned(),
            });
        }
    }
    Ok(())
}

/// Encodes raw bytes into standard RFC 4648 Base64.
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHA[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHA[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, AttestationError> {
    let raw = input.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(AttestationError::InvalidEncoding {
            detail: "invalid base64 length".to_owned(),
        });
    }
    if raw.len() > max_bytes.div_ceil(3).saturating_mul(4) {
        return Err(AttestationError::HeaderTooLarge {
            actual: raw.len(),
            max: max_bytes,
        });
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let mut iter = raw.as_chunks::<4>().0.iter().peekable();
    while let Some(q) = iter.next() {
        let is_last = iter.peek().is_none();
        let v0 = b64_val(q[0]).ok_or_else(|| AttestationError::InvalidEncoding {
            detail: "bad base64 char".to_owned(),
        })?;
        let v1 = b64_val(q[1]).ok_or_else(|| AttestationError::InvalidEncoding {
            detail: "bad base64 char".to_owned(),
        })?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' || (v1 & 0x0f) != 0 {
                return Err(AttestationError::InvalidEncoding {
                    detail: "bad base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            let v2 = b64_val(q[2]).ok_or_else(|| AttestationError::InvalidEncoding {
                detail: "bad base64 char".to_owned(),
            })?;
            if !is_last || (v2 & 0x03) != 0 {
                return Err(AttestationError::InvalidEncoding {
                    detail: "bad base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_val(q[2]).ok_or_else(|| AttestationError::InvalidEncoding {
                detail: "bad base64 char".to_owned(),
            })?;
            let v3 = b64_val(q[3]).ok_or_else(|| AttestationError::InvalidEncoding {
                detail: "bad base64 char".to_owned(),
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    if out.len() > max_bytes {
        return Err(AttestationError::HeaderTooLarge {
            actual: out.len(),
            max: max_bytes,
        });
    }
    Ok(out)
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], AttestationError> {
    if hex.len() != 64 {
        return Err(AttestationError::InvalidEncoding {
            detail: "expected 64-hex Ed25519 public key".to_owned(),
        });
    }
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(ch: u8) -> Result<u8, AttestationError> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        _ => Err(AttestationError::InvalidEncoding {
            detail: "expected lowercase hex digit".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> RouteAttestationPayload {
        RouteAttestationPayload {
            request_id: "req-1".to_owned(),
            upstream_provider: "together".to_owned(),
            model_id: "deepseek-v3".to_owned(),
            zdr_contract_id: "dpa-2026".to_owned(),
            cache_hit_tokens: 10,
            cost_micros: 25,
        }
    }

    #[test]
    fn rejects_invisible_format_tag_and_padded_fields() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        for bad in ["req\u{200B}1", "req\u{E0041}1", " req-1", "req-1 ", "   "] {
            let mut payload = sample_payload();
            payload.request_id = bad.to_owned();
            assert!(matches!(
                sign_route_attestation(&payload, "k1", &sk),
                Err(AttestationError::UnsafeField { field }) if field == "request_id"
            ));
            let forged = SignedRouteAttestation {
                key_id: "k1".to_owned(),
                payload,
                signature_b64: encode_base64(&[0u8; 64]),
            };
            assert!(matches!(
                encode_route_attestation_header(&forged),
                Err(AttestationError::UnsafeField { field }) if field == "request_id"
            ));
        }
    }

    #[test]
    fn rejects_weak_ed25519_verifying_key() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let payload = sample_payload();
        let att = match sign_route_attestation(&payload, "weak", &sk) {
            Ok(a) => a,
            Err(e) => panic!("sign failed: {e}"),
        };
        let header = match encode_route_attestation_header(&att) {
            Ok(h) => h,
            Err(e) => panic!("encode failed: {e}"),
        };
        // Compressed Edwards identity point (order 1, weak key).
        let weak_pk_hex = "0100000000000000000000000000000000000000000000000000000000000000";
        let mut keys = BTreeMap::new();
        keys.insert("weak".to_owned(), weak_pk_hex.to_owned());
        let res = verify_route_attestation_header(&header, &keys, &BTreeSet::new(), Some("req-1"));
        assert_eq!(res, Err(AttestationError::SignatureInvalid));
    }

    #[test]
    fn encode_rejects_malformed_short_all_zero_signature_and_hangul_filler() {
        let mut bad_payload = sample_payload();
        bad_payload.request_id = "req\u{3164}1".to_owned();
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        assert!(matches!(
            sign_route_attestation(&bad_payload, "k1", &sk),
            Err(AttestationError::UnsafeField { field }) if field == "request_id"
        ));

        for bad_sig in [
            "not-base64!!!".to_owned(),
            encode_base64(&[1u8; 32]),
            encode_base64(&[0u8; 64]),
        ] {
            let forged = SignedRouteAttestation {
                key_id: "k1".to_owned(),
                payload: sample_payload(),
                signature_b64: bad_sig,
            };
            assert!(encode_route_attestation_header(&forged).is_err());
        }
    }
}
