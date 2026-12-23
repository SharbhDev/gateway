use ed25519_dalek::SigningKey;
use gateway::attestation::{
    RouteAttestationPayload, encode_route_attestation_header, sign_route_attestation,
    verify_route_attestation_header,
};
use gateway::billing::{
    BillingError, GatewayMode, MeteredLedger, PackCaps, PackLedger, PackWorkClass,
    QuotaBackpressureState, estimate_worst_case_micros, weighted_pack_micros,
};
use gateway::canary::{
    CanaryProbeSpec, CanaryProbeVerdict, HostHealthRegistry, evaluate_canary_response,
};
use gateway::config::{GatewayConfigError, load_gateway_config_with_env, verifying_key_hex};
use gateway::privacy::{RiskTier, TenantRegistry, UpstreamKeyShards, derive_prompt_cache_key};
use gateway::server::{GatewayConfig, serve_on_listener};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

fn key_hex(sk: &SigningKey) -> String {
    sk.verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn jcs_golden_vector_matches_sharbh_proto() {
    let payload = RouteAttestationPayload {
        request_id: "req_0194".to_owned(),
        upstream_provider: "together".to_owned(),
        model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
        zdr_contract_id: "dpa-2026-01".to_owned(),
        cache_hit_tokens: 4096,
        cost_micros: 1850,
    };
    let expected = r#"{"cache_hit_tokens":4096,"cost_micros":1850,"model_id":"deepseek-ai/DeepSeek-V3","request_id":"req_0194","upstream_provider":"together","zdr_contract_id":"dpa-2026-01"}"#;
    assert_eq!(payload.canonical_jcs_json(), expected);

    let sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let att = sign_route_attestation(&payload, "gw-1", &sk)
        .unwrap_or_else(|e| panic!("sign failed: {e}"));
    let hdr = encode_route_attestation_header(&att).unwrap_or_else(|e| panic!("encode: {e}"));
    let mut keys = BTreeMap::new();
    keys.insert("gw-1".to_owned(), key_hex(&sk));
    let verified = verify_route_attestation_header(&hdr, &keys, &BTreeSet::new(), Some("req_0194"))
        .unwrap_or_else(|e| panic!("verify failed: {e}"));
    assert_eq!(verified.payload, payload);
}

#[test]
fn metered_and_pack_ledgers_enforce_bounds_and_amber_state() {
    // Metered: pre-flight reservation, idempotency dedupe, 402, bill-on-disconnect settlement.
    let metered = MeteredLedger::new();
    metered
        .credit("t1", 10_000)
        .unwrap_or_else(|e| panic!("{e}"));
    let worst = estimate_worst_case_micros(2_000, 1_000_000, 1_000, 4_000_000);
    assert_eq!(worst, 6_000);
    let rem = metered
        .reserve("t1", "idem-1", worst)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rem, 4_000);
    assert!(matches!(
        metered.reserve("t1", "idem-1", 100),
        Err(BillingError::DuplicateIdempotencyKey { .. })
    ));
    assert!(matches!(
        metered.reserve("t1", "idem-2", 5_000),
        Err(BillingError::InsufficientBalance { .. })
    ));
    // Mid-stream disconnect settles partial consumed cost (2_500) and refunds unused 3_500.
    let (charged, after) = metered
        .settle("idem-1", 2_500)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(charged, 2_500);
    assert_eq!(after, 7_500);

    // Pack: 0.1x/1.0x/0.35x weights, bulk denial, <=2 streams, 75%-95% amber.
    assert_eq!(weighted_pack_micros(10_000, PackWorkClass::CacheHit), 1_000);
    assert_eq!(
        weighted_pack_micros(10_000, PackWorkClass::Interactive),
        10_000
    );
    assert_eq!(
        weighted_pack_micros(10_000, PackWorkClass::OffPeakBatch),
        3_500
    );

    let pack = PackLedger::new(PackCaps {
        burst_micros: 100_000,
        rolling_5h_micros: 10_000,
        rolling_30d_micros: 100_000,
        max_concurrent_streams: 2,
    });
    assert!(matches!(
        pack.acquire_stream("p1", true, 1_000),
        Err(BillingError::PackBulkWaveDenied)
    ));
    let (g1, st0) = pack
        .acquire_stream("p1", false, 1_000)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(st0.state, QuotaBackpressureState::Green);
    let (_g2, _) = pack
        .acquire_stream("p1", false, 1_000)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        pack.acquire_stream("p1", false, 1_000),
        Err(BillingError::PackStreamLimitExceeded { max: 2 })
    ));
    drop(g1);
    let st_amber = pack
        .record_usage("p1", 8_000, 1_001)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(st_amber.state, QuotaBackpressureState::Amber);
    assert_eq!(st_amber.remaining_micros, 2_000);
}

#[test]
fn canary_probe_quarantines_degraded_upstream_host() {
    let ok_json = r#"{"ok":true,"sum":4}"#;
    let ok_sha: String = Sha256::digest(ok_json.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let spec = CanaryProbeSpec {
        probe_id: "sum-v1".to_owned(),
        upstream_provider: "host-a".to_owned(),
        model_id: "qwen3-coder".to_owned(),
        required_json_keys: vec!["ok".to_owned(), "sum".to_owned()],
        expected_canonical_sha256: ok_sha,
    };
    let registry = HostHealthRegistry::new();
    let r_ok = evaluate_canary_response(&spec, ok_json, 100);
    assert_eq!(r_ok.verdict, CanaryProbeVerdict::Healthy);
    registry.record_probe(&r_ok);
    assert!(!registry.is_quarantined("host-a"));

    let r_bad = evaluate_canary_response(&spec, r#"{"ok":true,"sum":5}"#, 101);
    assert_eq!(r_bad.verdict, CanaryProbeVerdict::QuantizationDegraded);
    registry.record_probe(&r_bad);
    assert!(registry.is_quarantined("host-a"));

    let r_corrupt = evaluate_canary_response(&spec, "not-json", 102);
    assert_eq!(r_corrupt.verdict, CanaryProbeVerdict::FormatCorrupted);
}

#[tokio::test]
async fn live_gateway_injects_sharded_key_cache_key_and_emits_signed_headers() {
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let captured = Arc::new(Mutex::new(String::new()));
    let cap_bg = Arc::clone(&captured);
    let up_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            *cap_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                String::from_utf8_lossy(&buf[..n]).to_string();
            let body = br#"{"id":"cmpl-1","choices":[{"message":{"content":"ok"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.write_all(body).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "tenant-vetted",
        "srx_gw_vetted_secret_001",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-vetted-2026",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "up_key_vetted_shard");
    shards.insert(RiskTier::Quarantine, "up_key_quarantine_shard");
    let metered = MeteredLedger::new();
    metered
        .credit("tenant-vetted", 50_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let hmac_secret = b"tenant-hmac-secret-test".to_vec();
    let expected_cache_key =
        derive_prompt_cache_key(&hmac_secret, "tenant-vetted", "/v1/chat/completions");

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "together".to_owned(),
        signing_key_id: "gw-live-1".to_owned(),
        signing_key: sk.clone(),
        hmac_secret: Zeroizing::new(hmac_secret),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let gw_task = tokio::spawn(serve_on_listener(gw_listener, cfg));

    let mut client = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect gw: {e}"));
    let req_body = br#"{"model":"qwen3-coder","messages":[{"role":"user","content":"hi"}]}"#;
    let raw_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\n\
         Host: api.sharbh.dev\r\n\
         Authorization: Bearer srx_gw_vetted_secret_001\r\n\
         X-Request-Id: req_live_42\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        req_body.len()
    );
    client
        .write_all(raw_req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write head: {e}"));
    client
        .write_all(req_body)
        .await
        .unwrap_or_else(|e| panic!("write body: {e}"));
    let mut raw_resp = String::new();
    client
        .read_to_string(&mut raw_resp)
        .await
        .unwrap_or_else(|e| panic!("read resp: {e}"));

    let _ = up_task.await;
    gw_task.abort();

    let seen_up = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(seen_up.contains("up_key_vetted_shard"));
    assert!(!seen_up.contains("srx_gw_vetted_secret_001"));
    assert!(!seen_up.contains("up_key_quarantine_shard"));
    assert!(seen_up.contains(&expected_cache_key));

    let lower = raw_resp.to_ascii_lowercase();
    assert!(lower.starts_with("http/1.1 200 ok"));
    for hdr in [
        "x-srx-upstream-provider: together",
        "x-srx-sticky-hit: true",
        "x-srx-zdr-assurance: contractual_dpa_pinned",
        "x-srx-cost-micros:",
        "x-srx-quota-remaining-micros:",
        "x-srx-quota-reset-at:",
        "x-srx-quota-state: green",
        "x-srx-limit-kind: burst",
        "x-srx-route-attestation:",
    ] {
        assert!(
            lower.contains(hdr),
            "missing header '{hdr}' in:\n{raw_resp}"
        );
    }

    let att_val = raw_resp
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("x-srx-route-attestation") {
                Some(v.trim().to_owned())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("missing attestation header"));
    let mut trusted = BTreeMap::new();
    trusted.insert("gw-live-1".to_owned(), key_hex(&sk));
    let verified =
        verify_route_attestation_header(&att_val, &trusted, &BTreeSet::new(), Some("req_live_42"))
            .unwrap_or_else(|e| panic!("verify att: {e}"));
    assert_eq!(verified.payload.upstream_provider, "together");
    assert_eq!(verified.payload.zdr_contract_id, "dpa-vetted-2026");
}

#[tokio::test]
async fn self_host_config_loader_enforces_secrets_permissions_and_serves_live() {
    let dir = std::env::temp_dir().join(format!("srx_gw_cfg_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let seed_hex = "11".repeat(32);
    let key_path = dir.join("signing.key");
    std::fs::write(&key_path, format!("{seed_hex}\n")).unwrap_or_else(|e| panic!("write key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 644: {e}"));
    }

    let metered_token = "srx_gw_cfg_metered_001";
    let metered_sha: String = Sha256::digest(metered_token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let cfg_path = dir.join("gateway.json");
    let cfg_json = format!(
        r#"{{
  "listen": "127.0.0.1:0",
  "upstream_base_url": "http://127.0.0.1:1",
  "upstream_provider": "together",
  "signing_key_id": "gw-cfg-1",
  "signing_key_path": "{}",
  "hmac_secret_env": "TEST_HMAC",
  "in_price_per_mtok_micros": 100000,
  "out_price_per_mtok_micros": 200000,
  "upstream_shards": {{
    "vetted": "TEST_UP_VETTED",
    "standard": "TEST_UP_STANDARD"
  }},
  "tenants": [
    {{
      "tenant_id": "t-metered",
      "key_sha256": "{metered_sha}",
      "mode": "metered",
      "risk_tier": "vetted",
      "zdr_contract_id": "dpa-1",
      "initial_credit_micros": 500000
    }},
    {{
      "tenant_id": "t-pack",
      "token_env": "TEST_PACK_TOKEN",
      "mode": "pack",
      "risk_tier": "standard",
      "zdr_contract_id": "dpa-2"
    }}
  ]
}}"#,
        key_path.display()
    );
    std::fs::write(&cfg_path, &cfg_json).unwrap_or_else(|e| panic!("write cfg: {e}"));

    let env_ok = |k: &str| match k {
        "TEST_HMAC" => Some("super-secret-hmac-value-123456".to_owned()),
        "TEST_UP_VETTED" => Some("up_vetted_secret".to_owned()),
        "TEST_UP_STANDARD" => Some("up_standard_secret".to_owned()),
        "TEST_PACK_TOKEN" => Some("srx_gw_cfg_pack_002".to_owned()),
        _ => None,
    };

    // Unsafe 0o644 key permissions must fail closed on Unix.
    #[cfg(unix)]
    assert!(matches!(
        load_gateway_config_with_env(&cfg_path, env_ok),
        Err(GatewayConfigError::UnsafeKeyFilePermissions { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
    }

    // Missing HMAC env must fail closed.
    assert!(matches!(
        load_gateway_config_with_env(&cfg_path, |_| None),
        Err(GatewayConfigError::MissingSecretEnv { name }) if name == "TEST_HMAC"
    ));

    // Missing upstream shard env must fail closed.
    assert!(matches!(
        load_gateway_config_with_env(&cfg_path, |k| match k {
            "TEST_HMAC" => Some("super-secret-hmac-value-123456".to_owned()),
            _ => None,
        }),
        Err(GatewayConfigError::MissingSecretEnv { name }) if name == "TEST_UP_STANDARD" || name == "TEST_UP_VETTED"
    ));

    // Duplicate tenant_id must fail closed.
    let dup_path = dir.join("dup.json");
    let dup_json = cfg_json.replace("\"t-pack\"", "\"t-metered\"");
    std::fs::write(&dup_path, dup_json).unwrap_or_else(|e| panic!("write dup: {e}"));
    assert!(matches!(
        load_gateway_config_with_env(&dup_path, env_ok),
        Err(GatewayConfigError::DuplicateTenant { .. })
    ));

    // Valid config loads and serves an authenticated request against a mock upstream.
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"id":"ok","choices":[{"message":{"content":"hi"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let live_json = cfg_json.replace("http://127.0.0.1:1", &format!("http://{up_addr}"));
    std::fs::write(&cfg_path, live_json).unwrap_or_else(|e| panic!("write live cfg: {e}"));
    let (_listen, cfg) =
        load_gateway_config_with_env(&cfg_path, env_ok).unwrap_or_else(|e| panic!("load ok: {e}"));
    let expected_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    assert_eq!(verifying_key_hex(&cfg), key_hex(&expected_sk));
    assert_eq!(
        cfg.metered
            .available_micros("t-metered")
            .unwrap_or_else(|e| panic!("{e}")),
        500_000
    );

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    tokio::spawn(async move {
        let _ = serve_on_listener(gw_listener, Arc::new(cfg)).await;
    });

    let mut client = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect gw: {e}"));
    let req_body = r#"{"model":"deepseek-ai/DeepSeek-V3","max_tokens":16,"messages":[{"role":"user","content":"ping"}]}"#;
    let raw_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {gw_addr}\r\nAuthorization: Bearer {metered_token}\r\nIdempotency-Key: cfg-idem-1\r\nX-Request-Id: req_cfg_1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    client
        .write_all(raw_req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write req: {e}"));
    let mut raw_resp = String::new();
    let _ = client.read_to_string(&mut raw_resp).await;
    assert!(raw_resp.to_ascii_lowercase().starts_with("http/1.1 200 ok"));

    let _ = std::fs::remove_dir_all(&dir);
}
