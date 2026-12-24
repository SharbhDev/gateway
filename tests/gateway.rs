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
    CanaryProbeSpec, CanaryProbeVerdict, CanaryScheduleConfig, HostHealthRegistry,
    evaluate_canary_response,
};
use gateway::config::{
    GatewayConfigError, GatewayFileConfig, TenantFileEntry, load_gateway_config_with_env,
    load_gateway_runtime_with_env, verifying_key_hex,
};
use gateway::metrics::GatewayMetrics;
use gateway::privacy::{RiskTier, TenantRegistry, UpstreamKeyShards, derive_prompt_cache_key};
use gateway::server::{
    GatewayConfig, run_canary_probe_once, serve_on_listener, serve_on_listener_with_shutdown,
};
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
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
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
    let mut upstream_shards = BTreeMap::new();
    upstream_shards.insert(RiskTier::Vetted, "TEST_UP_VETTED".to_owned());
    upstream_shards.insert(RiskTier::Standard, "TEST_UP_STANDARD".to_owned());
    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:0".to_owned(),
        upstream_base_url: "http://127.0.0.1:1".to_owned(),
        fallback_upstreams: Vec::new(),
        upstream_provider: "together".to_owned(),
        signing_key_id: "gw-cfg-1".to_owned(),
        signing_key_path: Some(key_path.display().to_string()),
        signing_key_hex_env: None,
        hmac_secret_env: "TEST_HMAC".to_owned(),
        in_price_per_mtok_micros: 100_000,
        out_price_per_mtok_micros: 200_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![
            TenantFileEntry {
                tenant_id: "t-metered".to_owned(),
                key_sha256: Some(metered_sha),
                token_env: None,
                mode: GatewayMode::Metered,
                risk_tier: RiskTier::Vetted,
                zdr_contract_id: "dpa-1".to_owned(),
                initial_credit_micros: 500_000,
                max_rpm: None,
                max_tpm: None,
                allowed_models: Vec::new(),
            },
            TenantFileEntry {
                tenant_id: "t-pack".to_owned(),
                key_sha256: None,
                token_env: Some("TEST_PACK_TOKEN".to_owned()),
                mode: GatewayMode::Pack,
                risk_tier: RiskTier::Standard,
                zdr_contract_id: "dpa-2".to_owned(),
                initial_credit_micros: 0,
                max_rpm: None,
                max_tpm: None,
                allowed_models: Vec::new(),
            },
        ],
        upstream_shards,
        billing_state_path: None,
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    let cfg_json =
        serde_json::to_string_pretty(&file_cfg).unwrap_or_else(|e| panic!("serialize cfg: {e}"));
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
    let mut dup_cfg = file_cfg.clone();
    dup_cfg.tenants[1].tenant_id = "t-metered".to_owned();
    let dup_json =
        serde_json::to_string_pretty(&dup_cfg).unwrap_or_else(|e| panic!("serialize dup: {e}"));
    std::fs::write(&dup_path, dup_json).unwrap_or_else(|e| panic!("write dup: {e}"));
    assert!(matches!(
        load_gateway_config_with_env(&dup_path, env_ok),
        Err(GatewayConfigError::DuplicateTenant { .. })
    ));

    // Valid config loads and serves /healthz, rejects Cookie, and proxies authenticated request.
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

    let mut live_cfg = file_cfg;
    live_cfg.upstream_base_url = format!("http://{up_addr}");
    let live_json =
        serde_json::to_string_pretty(&live_cfg).unwrap_or_else(|e| panic!("serialize live: {e}"));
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

    // /healthz returns 200 OK JSON.
    let mut hc = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect hc: {e}"));
    hc.write_all(
        format!("GET /healthz HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap_or_else(|e| panic!("write hc: {e}"));
    let mut hc_resp = String::new();
    let _ = hc.read_to_string(&mut hc_resp).await;
    assert!(hc_resp.to_ascii_lowercase().starts_with("http/1.1 200 ok"));
    assert!(hc_resp.contains(r#""status":"ok""#));
    assert!(hc_resp.contains(r#""quarantined":false"#));

    // Requests with Cookie headers are rejected with 400 Bad Request.
    let mut cc = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect cc: {e}"));
    cc.write_all(
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {gw_addr}\r\nCookie: session=abc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap_or_else(|e| panic!("write cc: {e}"));
    let mut cc_resp = String::new();
    let _ = cc.read_to_string(&mut cc_resp).await;
    assert!(
        cc_resp
            .to_ascii_lowercase()
            .starts_with("http/1.1 400 bad request")
    );

    // Authenticated completion succeeds.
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

#[test]
fn cli_check_and_pubkey_subcommands_work_with_env() {
    let dir = std::env::temp_dir().join(format!("srx_gw_cli_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let seed_hex = "22".repeat(32);
    let key_path = dir.join("signing.key");
    std::fs::write(&key_path, format!("{seed_hex}\n")).unwrap_or_else(|e| panic!("write key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
    }

    let mut upstream_shards = BTreeMap::new();
    upstream_shards.insert(RiskTier::Vetted, "SRX_TEST_CLI_UP".to_owned());
    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:8799".to_owned(),
        upstream_base_url: "https://router.huggingface.co".to_owned(),
        fallback_upstreams: Vec::new(),
        upstream_provider: "hf-inference".to_owned(),
        signing_key_id: "gw-cli-1".to_owned(),
        signing_key_path: Some(key_path.display().to_string()),
        signing_key_hex_env: None,
        hmac_secret_env: "SRX_TEST_CLI_HMAC".to_owned(),
        in_price_per_mtok_micros: 100_000,
        out_price_per_mtok_micros: 200_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "cli-tenant".to_owned(),
            key_sha256: None,
            token_env: Some("SRX_TEST_CLI_TOKEN".to_owned()),
            mode: GatewayMode::Pack,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-cli".to_owned(),
            initial_credit_micros: 0,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards,
        billing_state_path: None,
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    let cfg_path = dir.join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&file_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-gateway");
    let expected_pub = key_hex(&SigningKey::from_bytes(&[0x22u8; 32]));

    let check_out = std::process::Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("SRX_TEST_CLI_HMAC", "cli-hmac-secret-at-least-16-bytes")
        .env("SRX_TEST_CLI_UP", "upstream-secret-value")
        .env("SRX_TEST_CLI_TOKEN", "srx_gw_cli_tenant_token")
        .output()
        .unwrap_or_else(|e| panic!("run check: {e}"));
    assert!(
        check_out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("gateway config ok: listen=127.0.0.1:8799 key_id=gw-cli-1"));
    assert!(check_stdout.contains(&expected_pub));

    let pub_out = std::process::Command::new(bin)
        .args(["pubkey", "--config"])
        .arg(&cfg_path)
        .env("SRX_TEST_CLI_HMAC", "cli-hmac-secret-at-least-16-bytes")
        .env("SRX_TEST_CLI_UP", "upstream-secret-value")
        .env("SRX_TEST_CLI_TOKEN", "srx_gw_cli_tenant_token")
        .output()
        .unwrap_or_else(|e| panic!("run pubkey: {e}"));
    assert!(
        pub_out.status.success(),
        "pubkey failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&pub_out.stdout).trim(),
        format!("gw-cli-1 {expected_pub}")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn live_canary_probe_quarantines_and_recovers_gateway_route() {
    let expected_json = r#"{"ok":true,"sum":4}"#;
    let expected_sha: String = Sha256::digest(expected_json.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    tokio::spawn(async move {
        for body in [
            r#"{"choices":[{"message":{"content":"{\"ok\":true,\"sum\":5}"}}]}"#,
            r#"{"choices":[{"message":{"content":"{\"ok\":true,\"sum\":4}"}}]}"#,
            r#"{"id":"ok","choices":[{"message":{"content":"recovered"}}]}"#,
        ] {
            if let Ok((mut sock, _)) = up_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-canary",
        "srx_gw_canary_secret_1",
        GatewayMode::Pack,
        RiskTier::Vetted,
        "dpa-canary",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "up_canary_key");
    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "together".to_owned(),
        signing_key_id: "gw-canary-1".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x33u8; 32]),
        hmac_secret: Zeroizing::new(b"canary-hmac-secret-123456".to_vec()),
        tenants,
        key_shards: shards,
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 100_000,
        out_price_per_mtok_micros: 200_000,
    });
    let schedule = CanaryScheduleConfig {
        enabled: true,
        interval_secs: 60,
        risk_tier: RiskTier::Vetted,
        probe_id: "json-sum-v1".to_owned(),
        model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
        prompt: "Return {\"ok\":true,\"sum\":4}".to_owned(),
        required_json_keys: vec!["ok".to_owned(), "sum".to_owned()],
        expected_canonical_sha256: expected_sha,
    };

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let gw_cfg = Arc::clone(&cfg);
    tokio::spawn(async move {
        let _ = serve_on_listener(gw_listener, gw_cfg).await;
    });

    // 1. Degraded canary quarantines host.
    let r1 = run_canary_probe_once(&cfg, &schedule).await;
    assert_eq!(r1.verdict, CanaryProbeVerdict::QuantizationDegraded);
    assert!(cfg.health.is_quarantined("together"));
    assert_eq!(
        cfg.health.last_record("together").map(|r| r.verdict),
        Some(CanaryProbeVerdict::QuantizationDegraded)
    );

    // 2. Quarantined host returns 503 on inference and quarantined=true on /healthz.
    let mut hc = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect hc: {e}"));
    hc.write_all(
        format!("GET /healthz HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap_or_else(|e| panic!("write hc: {e}"));
    let mut hc_resp = String::new();
    let _ = hc.read_to_string(&mut hc_resp).await;
    assert!(hc_resp.contains(r#""quarantined":true"#));

    let mut blocked = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect blocked: {e}"));
    blocked
        .write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: {gw_addr}\r\nAuthorization: Bearer srx_gw_canary_secret_1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap_or_else(|e| panic!("write blocked: {e}"));
    let mut blocked_resp = String::new();
    let _ = blocked.read_to_string(&mut blocked_resp).await;
    assert!(
        blocked_resp
            .to_ascii_lowercase()
            .starts_with("http/1.1 503 service unavailable")
    );

    // 3. Healthy canary recovers host and live traffic resumes with 200 OK.
    let r2 = run_canary_probe_once(&cfg, &schedule).await;
    assert_eq!(r2.verdict, CanaryProbeVerdict::Healthy);
    assert!(!cfg.health.is_quarantined("together"));

    let req_body = r#"{"model":"deepseek-ai/DeepSeek-V3","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#;
    let mut ok_sock = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect ok: {e}"));
    ok_sock
        .write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: {gw_addr}\r\nAuthorization: Bearer srx_gw_canary_secret_1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
                req_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap_or_else(|e| panic!("write ok: {e}"));
    let mut ok_resp = String::new();
    let _ = ok_sock.read_to_string(&mut ok_resp).await;
    assert!(ok_resp.to_ascii_lowercase().starts_with("http/1.1 200 ok"));
}

#[test]
fn cli_keygen_writes_0600_seed_refuses_overwrite_and_loads_in_check() {
    let dir = std::env::temp_dir().join(format!("srx_gw_keygen_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let key_path = dir.join("nested").join("signing.key");
    let bin = env!("CARGO_BIN_EXE_srx-gateway");

    let gen_out = std::process::Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap_or_else(|e| panic!("run keygen: {e}"));
    assert!(
        gen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&gen_out.stdout);
    let pubkey = stdout
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("pubkey="))
        .unwrap_or_else(|| panic!("missing pubkey in stdout: {stdout}"))
        .to_owned();
    assert_eq!(pubkey.len(), 64);

    let seed = std::fs::read_to_string(&key_path).unwrap_or_else(|e| panic!("read seed: {e}"));
    assert_eq!(seed.trim().len(), 64);
    assert!(!stdout.contains(seed.trim()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Second keygen without --force must fail.
    let dup = std::process::Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap_or_else(|e| panic!("run dup keygen: {e}"));
    assert!(!dup.status.success());

    // Generated key loads cleanly in check and pubkey.
    let mut upstream_shards = BTreeMap::new();
    upstream_shards.insert(RiskTier::Vetted, "SRX_TEST_KG_UP".to_owned());
    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:8798".to_owned(),
        upstream_base_url: "https://router.huggingface.co".to_owned(),
        fallback_upstreams: Vec::new(),
        upstream_provider: "hf-inference".to_owned(),
        signing_key_id: "gw-kg-1".to_owned(),
        signing_key_path: Some(key_path.display().to_string()),
        signing_key_hex_env: None,
        hmac_secret_env: "SRX_TEST_KG_HMAC".to_owned(),
        in_price_per_mtok_micros: 100_000,
        out_price_per_mtok_micros: 200_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "kg-tenant".to_owned(),
            key_sha256: None,
            token_env: Some("SRX_TEST_KG_TOKEN".to_owned()),
            mode: GatewayMode::Pack,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-kg".to_owned(),
            initial_credit_micros: 0,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards,
        billing_state_path: None,
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    let cfg_path = dir.join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&file_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let chk = std::process::Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("SRX_TEST_KG_HMAC", "kg-hmac-secret-at-least-16-bytes")
        .env("SRX_TEST_KG_UP", "kg-upstream-secret")
        .env("SRX_TEST_KG_TOKEN", "srx_gw_kg_tenant_token")
        .output()
        .unwrap_or_else(|e| panic!("run check: {e}"));
    assert!(chk.status.success());
    assert!(String::from_utf8_lossy(&chk.stdout).contains(&pubkey));

    let pk = std::process::Command::new(bin)
        .args(["pubkey", "--config"])
        .arg(&cfg_path)
        .env("SRX_TEST_KG_HMAC", "kg-hmac-secret-at-least-16-bytes")
        .env("SRX_TEST_KG_UP", "kg-upstream-secret")
        .env("SRX_TEST_KG_TOKEN", "srx_gw_kg_tenant_token")
        .output()
        .unwrap_or_else(|e| panic!("run pubkey: {e}"));
    assert!(pk.status.success());
    assert_eq!(
        String::from_utf8_lossy(&pk.stdout).trim(),
        format!("gw-kg-1 {pubkey}")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

async fn raw_http_request(addr: SocketAddr, req: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    stream
        .write_all(req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write req: {e}"));
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

use std::net::SocketAddr;

#[tokio::test]
async fn server_readyz_models_methods_usage_cache_billing_and_graceful_shutdown() {
    use gateway::billing::PackCaps;
    use gateway::canary::CanaryProbeRecord;
    use gateway::server::serve_on_listener_with_shutdown;

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream addr: {e}"));
    let up_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut tcp, _)) = up_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("GET /v1/models ") {
                r#"{"object":"list","data":[{"id":"demo-model"}]}"#
            } else {
                r#"{"id":"cmpl-1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":2000,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":1000}}}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-h".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-pack",
        "srx_gw_pack_tok",
        GatewayMode::Pack,
        RiskTier::Vetted,
        "dpa-h",
    );
    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "upstream-vetted-key".to_owned());

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "mock-up".to_owned(),
        signing_key_id: "gw-h".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-hmac".to_vec()),
        tenants,
        key_shards,
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });
    let health = cfg.health.clone();

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gateway: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
    ));

    // 1. /readyz returns 200 OK while healthy.
    let ready_ok = raw_http_request(
        gw_addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        ready_ok.starts_with("HTTP/1.1 200 "),
        "ready_ok: {ready_ok}"
    );
    assert!(ready_ok.contains("\"ready\":true"));

    // 2. Method enforcement returns 405 with Allow header.
    let health_post = raw_http_request(
        gw_addr,
        "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(health_post.starts_with("HTTP/1.1 405 "));
    assert!(health_post.to_ascii_lowercase().contains("allow: get"));

    let chat_get = raw_http_request(
        gw_addr,
        "GET /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(chat_get.starts_with("HTTP/1.1 405 "));
    assert!(chat_get.to_ascii_lowercase().contains("allow: post"));

    // 3. GET /v1/models enforces auth (401), cookie rejection (400), and proxies (200).
    let models_unauth = raw_http_request(
        gw_addr,
        "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(models_unauth.starts_with("HTTP/1.1 401 "));

    let models_cookie = raw_http_request(
        gw_addr,
        "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_pack_tok\r\nCookie: sid=bad\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(models_cookie.starts_with("HTTP/1.1 400 "));

    let models_ok = raw_http_request(
        gw_addr,
        "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_pack_tok\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        models_ok.starts_with("HTTP/1.1 200 "),
        "models_ok: {models_ok}"
    );
    assert!(
        models_ok
            .to_ascii_lowercase()
            .contains("x-srx-upstream-provider: mock-up")
    );
    assert!(
        models_ok
            .to_ascii_lowercase()
            .contains("x-srx-zdr-assurance: contractual_dpa_pinned")
    );
    assert!(models_ok.contains("demo-model"));

    // 4. POST /v1/chat/completions uses usage.cached_tokens + off_peak_batch weighting (100 + 700 = 800).
    let req_body = r#"{"model":"demo-model","messages":[{"role":"user","content":"hi"}]}"#;
    let chat_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_pack_tok\r\nx-srx-work-class: off_peak_batch\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    let chat_ok = raw_http_request(gw_addr, &chat_req).await;
    assert!(chat_ok.starts_with("HTTP/1.1 200 "), "chat_ok: {chat_ok}");
    assert!(
        chat_ok
            .to_ascii_lowercase()
            .contains("x-srx-cost-micros: 800"),
        "expected cost 800 in: {chat_ok}"
    );
    let att_line = chat_ok
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with("x-srx-route-attestation:")
        })
        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
        .unwrap_or_else(|| panic!("missing attestation header: {chat_ok}"));
    let verified = verify_route_attestation_header(att_line, &keys, &BTreeSet::new(), None)
        .unwrap_or_else(|e| panic!("verify att: {e}"));
    assert_eq!(verified.payload.cache_hit_tokens, 1_000);
    assert_eq!(verified.payload.cost_micros, 800);

    // 5. Quarantine flips /readyz to 503 Service Unavailable.
    health.record_probe(&CanaryProbeRecord {
        upstream_provider: "mock-up".to_owned(),
        model_id: "demo-model".to_owned(),
        probe_id: "p1".to_owned(),
        verdict: CanaryProbeVerdict::QuantizationDegraded,
        expected_sha256: "a".repeat(64),
        actual_sha256: "b".repeat(64),
        checked_utc_secs: 1_800_000_000,
    });
    let ready_bad = raw_http_request(
        gw_addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        ready_bad.starts_with("HTTP/1.1 503 "),
        "ready_bad: {ready_bad}"
    );
    assert!(ready_bad.contains("\"ready\":false"));

    // 6. Graceful shutdown exits cleanly.
    let _ = tx.send(());
    let serve_res = gw_task
        .await
        .unwrap_or_else(|e| panic!("join gateway task: {e}"));
    assert!(serve_res.is_ok(), "unexpected serve error: {serve_res:?}");
    let _ = up_srv.await;
}

async fn read_until_contains(stream: &mut tokio::net::TcpStream, needle: &str) -> String {
    let mut out = Vec::new();
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for '{needle}' in: {}",
            String::from_utf8_lossy(&out)
        );
        let n = tokio::time::timeout(remaining, stream.read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("read timeout waiting for '{needle}'"))
            .unwrap_or_else(|e| panic!("read error: {e}"));
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        let s = String::from_utf8_lossy(&out);
        if s.contains(needle) {
            return s.into_owned();
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn blind_sse_streams_incrementally_holds_pack_slot_and_bills_on_disconnect() {
    use gateway::billing::{PackCaps, estimate_worst_case_micros};
    use gateway::server::serve_on_listener_with_shutdown;

    let release_all = Arc::new(tokio::sync::Notify::new());
    let release_srv = Arc::clone(&release_all);
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock sse upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("mock sse addr: {e}"));
    let up_srv = tokio::spawn(async move {
        for idx in 0..4 {
            let Ok((mut tcp, _)) = up_listener.accept().await else {
                break;
            };
            let rel = Arc::clone(&release_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = tcp.read(&mut buf).await;
                if idx == 3 {
                    let body = r#"{"id":"after-drop","choices":[{"message":{"content":"ok"}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tcp.write_all(resp.as_bytes()).await;
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let first = "data: {\"delta\":\"hello\"}\n\n";
                let chunk1 = format!("{:x}\r\n{first}\r\n", first.len());
                let _ = tcp.write_all(head.as_bytes()).await;
                let _ = tcp.write_all(chunk1.as_bytes()).await;
                let _ = tcp.flush().await;
                rel.notified().await;
            });
        }
    });

    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-sse".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-stream",
        "srx_gw_stream_metered",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-sse",
    );
    tenants.register_key(
        "t-pack-sse",
        "srx_gw_stream_pack",
        GatewayMode::Pack,
        RiskTier::Vetted,
        "dpa-sse",
    );
    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "upstream-sse-key".to_owned());

    let metered = MeteredLedger::new();
    metered
        .credit("t-stream", 50_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metered_check = metered.clone();

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "mock-sse".to_owned(),
        signing_key_id: "gw-sse".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-sse-hmac".to_vec()),
        tenants,
        key_shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gateway: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
    ));

    // Sub-test A: Metered zero-buffering SSE + mid-stream bill-on-disconnect refund.
    let body_m =
        r#"{"model":"m-sse","max_tokens":4000,"messages":[{"role":"user","content":"hi"}]}"#;
    let worst_case =
        estimate_worst_case_micros((body_m.len() / 4) as u64 + 20, 1_000_000, 4_000, 2_000_000);
    let req_m = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_stream_metered\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_m}",
        body_m.len()
    );
    let mut cli_m = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect metered sse: {e}"));
    cli_m
        .write_all(req_m.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write metered sse: {e}"));
    let got_m = read_until_contains(&mut cli_m, "\"hello\"").await;
    assert!(got_m.starts_with("HTTP/1.1 200 "), "got_m: {got_m}");
    assert!(
        got_m
            .to_ascii_lowercase()
            .contains("content-type: text/event-stream")
    );
    let att_line = got_m
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with("x-srx-route-attestation:")
        })
        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
        .unwrap_or_else(|| panic!("missing attestation header: {got_m}"));
    assert!(verify_route_attestation_header(att_line, &keys, &BTreeSet::new(), None).is_ok());

    // Drop mid-stream before upstream finishes; wait briefly for Drop-based settlement.
    drop(cli_m);
    let mut after_m = 50_000;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        after_m = metered_check
            .available_micros("t-stream")
            .unwrap_or_else(|e| panic!("avail: {e}"));
        if after_m > 50_000 - worst_case && after_m < 50_000 {
            break;
        }
    }
    assert!(
        after_m > 50_000 - worst_case && after_m < 50_000,
        "expected bill-on-disconnect settlement strictly between {} and 50000, got {after_m}",
        50_000 - worst_case
    );

    // Sub-test B: Pack stream slots stay held while SSE streams are open and release on drop.
    let body_p = r#"{"model":"m-sse","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}"#;
    let req_p = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_stream_pack\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_p}",
        body_p.len()
    );
    let mut p1 = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect p1: {e}"));
    p1.write_all(req_p.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write p1: {e}"));
    let _ = read_until_contains(&mut p1, "\"hello\"").await;

    let mut p2 = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect p2: {e}"));
    p2.write_all(req_p.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write p2: {e}"));
    let _ = read_until_contains(&mut p2, "\"hello\"").await;

    let p3 = raw_http_request(gw_addr, &req_p).await;
    assert!(
        p3.starts_with("HTTP/1.1 429 "),
        "expected 429 while 2 SSE active, got: {p3}"
    );

    drop(p1);
    let mut p4_ok = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let p4 = raw_http_request(gw_addr, &req_p).await;
        if p4.starts_with("HTTP/1.1 200 ") {
            p4_ok = true;
            break;
        }
    }
    assert!(
        p4_ok,
        "expected pack slot release after SSE client disconnect"
    );

    drop(p2);
    release_all.notify_waiters();
    let _ = tx.send(());
    let serve_res = gw_task
        .await
        .unwrap_or_else(|e| panic!("join gateway task: {e}"));
    assert!(serve_res.is_ok());
    let _ = up_srv.await;
}

#[tokio::test]
async fn blind_sse_settles_exact_usage_and_cached_tokens_for_chat_and_responses() {
    use gateway::billing::PackCaps;
    use gateway::server::serve_on_listener_with_shutdown;

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock usage sse: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let up_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut tcp, _)) = up_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let sse_body = if req.starts_with("POST /v1/responses ") {
                "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":2000,\"output_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":1000}}}}\n\n"
            } else {
                "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"usage\":{\"prompt_tokens\":2000,\"completion_tokens\":500,\"prompt_tokens_details\":{\"cached_tokens\":1000}}}\n\ndata: [DONE]\n\n"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
                sse_body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x88u8; 32]);
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-chat-u",
        "srx_gw_chat_usage",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-u",
    );
    tenants.register_key(
        "t-pack-u",
        "srx_gw_pack_usage",
        GatewayMode::Pack,
        RiskTier::Vetted,
        "dpa-u",
    );
    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "up-u".to_owned());

    let metered = MeteredLedger::new();
    metered
        .credit("t-chat-u", 50_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metered_check = metered.clone();
    let pack = PackLedger::new(PackCaps {
        burst_micros: 100_000,
        rolling_5h_micros: 100_000,
        rolling_30d_micros: 100_000,
        max_concurrent_streams: 2,
    });
    let pack_check = pack.clone();

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "mock-u".to_owned(),
        signing_key_id: "gw-u".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-u-hmac".to_vec()),
        tenants,
        key_shards,
        metered,
        pack,
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
    ));

    // 1. Chat Completions SSE settles metered cost = 1000 + 100 + 1000 = 2100 (avail = 47900).
    let chat_body = r#"{"model":"m","max_tokens":4000,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let chat_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_chat_usage\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{chat_body}",
        chat_body.len()
    );
    let chat_resp = raw_http_request(gw_addr, &chat_req).await;
    assert!(chat_resp.starts_with("HTTP/1.1 200 "));
    assert!(chat_resp.contains("[DONE]"));
    let mut avail = 50_000;
    for _ in 0..50 {
        avail = metered_check
            .available_micros("t-chat-u")
            .unwrap_or_else(|e| panic!("avail: {e}"));
        if avail == 47_900 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        avail, 47_900,
        "expected exact metered charge of 2100 micros"
    );

    // 2. Responses API SSE with off_peak_batch settles pack cost = 100 + 700 = 800 (rem = 99200).
    let resp_body = r#"{"model":"m","max_output_tokens":4000,"stream":true,"input":"hi"}"#;
    let resp_req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_pack_usage\r\nx-srx-work-class: off_peak_batch\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let resp_out = raw_http_request(gw_addr, &resp_req).await;
    assert!(resp_out.starts_with("HTTP/1.1 200 "));
    assert!(resp_out.contains("response.completed"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut rem = 100_000;
    for _ in 0..50 {
        rem = pack_check
            .record_usage("t-pack-u", 0, now)
            .unwrap_or_else(|e| panic!("pack status: {e}"))
            .remaining_micros;
        if rem == 99_200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(rem, 99_200, "expected exact pack charge of 800 micros");

    let _ = tx.send(());
    let serve_res = gw_task.await.unwrap_or_else(|e| panic!("join gw: {e}"));
    assert!(serve_res.is_ok());
    let _ = up_srv.await;
}

#[tokio::test]
async fn prometheus_metrics_endpoint_reports_counters_gauges_and_enforces_get() {
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"id":"ok","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "secret-tenant-metered",
        "srx_gw_metrics_metered",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-m",
    );
    tenants.register_key(
        "secret-tenant-pack",
        "srx_gw_metrics_pack",
        GatewayMode::Pack,
        RiskTier::Vetted,
        "dpa-p",
    );
    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "upstream-metrics-key");
    let metered = MeteredLedger::new();
    metered
        .credit("secret-tenant-metered", 50_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "together".to_owned(),
        signing_key_id: "gw-metrics".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x55u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-metrics".to_vec()),
        tenants,
        key_shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });
    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
    ));

    // POST /metrics -> 405 Method Not Allowed with Allow: GET.
    let bad_method = raw_http_request(
        gw_addr,
        "POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(bad_method.starts_with("HTTP/1.1 405 "));
    assert!(bad_method.to_ascii_lowercase().contains("allow: get"));

    // Initial GET /metrics.
    let m0 = raw_http_request(
        gw_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(m0.starts_with("HTTP/1.1 200 "));
    assert!(m0.contains("text/plain; version=0.0.4"));
    assert!(m0.contains("srx_gateway_upstream_quarantined{provider=\"together\"} 0"));

    // 1. Unauthorized -> 401.
    let unauth = raw_http_request(
        gw_addr,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 401 "));

    // 2. Metered inference -> 200 (1000*1 + 500*2 = 2000 micros).
    let req_body = r#"{"model":"m","max_tokens":1000,"messages":[{"role":"user","content":"hi"}]}"#;
    let ok_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_metrics_metered\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    let ok_resp = raw_http_request(gw_addr, &ok_req).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 "));

    // 3. Pack bulk wave -> 403.
    let bulk_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_metrics_pack\r\nx-srx-bulk-wave: true\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    let bulk_resp = raw_http_request(gw_addr, &bulk_req).await;
    assert!(bulk_resp.starts_with("HTTP/1.1 403 "));

    let m1 = raw_http_request(
        gw_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(m1.contains("srx_gateway_requests_total 3"));
    assert!(m1.contains("srx_gateway_requests_unauthorized_total 1"));
    assert!(m1.contains("srx_gateway_requests_metered_total 1"));
    assert!(m1.contains("srx_gateway_requests_rate_limited_total 1"));
    assert!(m1.contains("srx_gateway_metered_billed_micros_total 2000"));
    assert!(m1.contains("srx_gateway_metered_balance_micros 48000"));
    assert!(!m1.contains("secret-tenant-metered"));
    assert!(!m1.contains("secret-tenant-pack"));
    assert!(!m1.contains("srx_gw_metrics_"));

    let _ = tx.send(());
    let _ = gw_task.await;
    let _ = up_srv.await;
}

#[tokio::test]
async fn billing_ledger_snapshot_persists_across_config_reload_without_double_credit() {
    let dir = std::env::temp_dir().join(format!("srx_gw_billing_persist_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let state_path = dir.join("billing-state.json");
    let cfg_path = dir.join("gateway.json");
    let key_path = dir.join("signing.key");
    std::fs::write(&key_path, format!("{}\n", "44".repeat(32)))
        .unwrap_or_else(|e| panic!("write key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod key: {e}"));
    }

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = up_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"id":"ok","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":2000,"completion_tokens":1000}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let mut upstream_shards = BTreeMap::new();
    upstream_shards.insert(RiskTier::Vetted, "PERSIST_UP_KEY".to_owned());
    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:0".to_owned(),
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "together".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-persist".to_owned(),
        signing_key_path: Some(key_path.display().to_string()),
        signing_key_hex_env: None,
        hmac_secret_env: "PERSIST_HMAC".to_owned(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps {
            burst_micros: 100_000,
            rolling_5h_micros: 100_000,
            rolling_30d_micros: 100_000,
            max_concurrent_streams: 2,
        },
        tenants: vec![
            TenantFileEntry {
                tenant_id: "p-metered".to_owned(),
                key_sha256: None,
                token_env: Some("PERSIST_METERED_TOK".to_owned()),
                mode: GatewayMode::Metered,
                risk_tier: RiskTier::Vetted,
                zdr_contract_id: "dpa-pm".to_owned(),
                initial_credit_micros: 500_000,
                max_rpm: None,
                max_tpm: None,
                allowed_models: Vec::new(),
            },
            TenantFileEntry {
                tenant_id: "p-pack".to_owned(),
                key_sha256: None,
                token_env: Some("PERSIST_PACK_TOK".to_owned()),
                mode: GatewayMode::Pack,
                risk_tier: RiskTier::Vetted,
                zdr_contract_id: "dpa-pp".to_owned(),
                initial_credit_micros: 0,
                max_rpm: None,
                max_tpm: None,
                allowed_models: Vec::new(),
            },
        ],
        upstream_shards,
        billing_state_path: Some(state_path.display().to_string()),
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&file_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let env_fn = |k: &str| match k {
        "PERSIST_HMAC" => Some("0123456789abcdef-persist-hmac".to_owned()),
        "PERSIST_UP_KEY" => Some("up_persist_secret".to_owned()),
        "PERSIST_METERED_TOK" => Some("srx_gw_persist_metered".to_owned()),
        "PERSIST_PACK_TOK" => Some("srx_gw_persist_pack".to_owned()),
        _ => None,
    };
    let (_, cfg1, _) =
        load_gateway_runtime_with_env(&cfg_path, env_fn).unwrap_or_else(|e| panic!("load1: {e}"));
    let metrics1 = Arc::clone(&cfg1.metrics);
    let metered1 = cfg1.metered.clone();
    let cfg1_arc = Arc::new(cfg1);
    let cfg1_flush = Arc::clone(&cfg1_arc);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg1_arc,
        async move {
            let _ = rx.await;
        },
    ));

    let req_body = r#"{"model":"m","max_tokens":2000,"messages":[{"role":"user","content":"hi"}]}"#;
    let m_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_persist_metered\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    assert!(
        raw_http_request(gw_addr, &m_req)
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    let p_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_persist_pack\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    assert!(
        raw_http_request(gw_addr, &p_req)
            .await
            .starts_with("HTTP/1.1 200 ")
    );

    let post_spend_avail = metered1
        .available_micros("p-metered")
        .unwrap_or_else(|e| panic!("avail1: {e}"));
    assert_eq!(post_spend_avail, 496_000);
    // Snapshot writes run on a background writer and coalesce, so wait for the latest one.
    cfg1_flush.flush_billing_snapshot().await;
    assert!(
        metrics1
            .billing_snapshots_saved_total
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    assert!(state_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&state_path)
            .unwrap_or_else(|e| panic!("stat state: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = tx.send(());
    let _ = gw_task.await;
    let _ = up_srv.await;

    // Reload from same config + snapshot (simulates full process restart).
    let (_, cfg2, _) =
        load_gateway_runtime_with_env(&cfg_path, env_fn).unwrap_or_else(|e| panic!("load2: {e}"));
    let reloaded_avail = cfg2
        .metered
        .available_micros("p-metered")
        .unwrap_or_else(|e| panic!("avail2: {e}"));
    assert_eq!(
        reloaded_avail, 496_000,
        "must restore exact post-spend balance without re-crediting initial_credit_micros"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let reloaded_pack_rem = cfg2
        .pack
        .record_usage("p-pack", 0, now)
        .unwrap_or_else(|e| panic!("pack2: {e}"))
        .remaining_micros;
    assert_eq!(reloaded_pack_rem, 96_000);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_leave_final_billing_snapshot_equal_to_ledger_and_reload_it() {
    const REQUESTS: usize = 24;
    let dir =
        std::env::temp_dir().join(format!("srx_gw_billing_concurrent_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let state_path = dir.join("billing-state.json");
    let cfg_path = dir.join("gateway.json");
    let key_path = dir.join("signing.key");
    std::fs::write(&key_path, format!("{}\n", "45".repeat(32)))
        .unwrap_or_else(|e| panic!("write key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod key: {e}"));
    }

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = up_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"id":"ok","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut upstream_shards = BTreeMap::new();
    upstream_shards.insert(RiskTier::Vetted, "CONC_UP_KEY".to_owned());
    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:0".to_owned(),
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "together".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-conc".to_owned(),
        signing_key_path: Some(key_path.display().to_string()),
        signing_key_hex_env: None,
        hmac_secret_env: "CONC_HMAC".to_owned(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "c-metered".to_owned(),
            key_sha256: None,
            token_env: Some("CONC_METERED_TOK".to_owned()),
            mode: GatewayMode::Metered,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-cm".to_owned(),
            initial_credit_micros: 10_000_000,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards,
        billing_state_path: Some(state_path.display().to_string()),
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&file_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));
    let env_fn = |k: &str| match k {
        "CONC_HMAC" => Some("0123456789abcdef-conc-hmac".to_owned()),
        "CONC_UP_KEY" => Some("up_conc_secret".to_owned()),
        "CONC_METERED_TOK" => Some("srx_gw_conc_metered".to_owned()),
        _ => None,
    };
    let (_, cfg, _) =
        load_gateway_runtime_with_env(&cfg_path, env_fn).unwrap_or_else(|e| panic!("load1: {e}"));
    let cfg = Arc::new(cfg);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        Arc::clone(&cfg),
        async move {
            let _ = rx.await;
        },
    ));

    let req_body = r#"{"model":"m","max_tokens":200,"messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_conc_metered\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    let mut clients = Vec::new();
    for _ in 0..REQUESTS {
        let req = req.clone();
        clients.push(tokio::spawn(async move {
            raw_http_request(gw_addr, &req).await
        }));
    }
    for c in clients {
        let resp = c.await.unwrap_or_else(|e| panic!("client: {e}"));
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    }
    let _ = tx.send(());
    let _ = gw_task.await;
    up_srv.abort();
    cfg.flush_billing_snapshot().await;

    let final_balances = cfg
        .metered
        .export_balances()
        .unwrap_or_else(|e| panic!("export: {e}"));
    let expected_avail = 10_000_000 - REQUESTS as u64 * 200;
    assert_eq!(
        final_balances.get("c-metered").copied(),
        Some(expected_avail)
    );
    let on_disk = gateway::billing::load_billing_snapshot(&state_path)
        .unwrap_or_else(|e| panic!("load snapshot: {e}"))
        .unwrap_or_else(|| panic!("snapshot file missing"));
    assert_eq!(on_disk.metered_balances_micros, final_balances);

    let (_, cfg2, _) =
        load_gateway_runtime_with_env(&cfg_path, env_fn).unwrap_or_else(|e| panic!("load2: {e}"));
    assert_eq!(
        cfg2.metered
            .available_micros("c-metered")
            .unwrap_or_else(|e| panic!("avail2: {e}")),
        expected_avail
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tls_termination_serves_https_endpoints_and_enforces_0600_key_guards() {
    use rustls::pki_types::ServerName;

    let dir = std::env::temp_dir().join(format!("srx_gw_tls_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap_or_else(|e| panic!("rcgen self signed: {e}"));
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap_or_else(|e| panic!("write cert: {e}"));
    std::fs::write(&key_path, cert.key_pair.serialize_pem())
        .unwrap_or_else(|e| panic!("write key: {e}"));

    let sign_key_path = dir.join("signing.key");
    std::fs::write(&sign_key_path, format!("{}\n", "77".repeat(32)))
        .unwrap_or_else(|e| panic!("write sign key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sign_key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod sign key: {e}"));
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod tls key 0644: {e}"));
    }

    let mut upstream_shards = BTreeMap::new();
    upstream_shards.insert(RiskTier::Vetted, "TLS_UP_KEY".to_owned());
    let base_cfg = GatewayFileConfig {
        listen: "127.0.0.1:0".to_owned(),
        upstream_base_url: "http://127.0.0.1:1".to_owned(),
        fallback_upstreams: Vec::new(),
        upstream_provider: "together".to_owned(),
        signing_key_id: "gw-tls".to_owned(),
        signing_key_path: Some(sign_key_path.display().to_string()),
        signing_key_hex_env: None,
        hmac_secret_env: "TLS_HMAC".to_owned(),
        in_price_per_mtok_micros: 100_000,
        out_price_per_mtok_micros: 200_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "t-tls".to_owned(),
            key_sha256: None,
            token_env: Some("TLS_TOK".to_owned()),
            mode: GatewayMode::Pack,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-tls".to_owned(),
            initial_credit_micros: 0,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards,
        billing_state_path: None,
        tls_cert_path: Some(cert_path.display().to_string()),
        tls_key_path: None,
        canary: None,
    };
    let env_fn = |k: &str| match k {
        "TLS_HMAC" => Some("0123456789abcdef-tls-hmac".to_owned()),
        "TLS_UP_KEY" => Some("up_tls_key".to_owned()),
        "TLS_TOK" => Some("srx_gw_tls_secret_1".to_owned()),
        _ => None,
    };

    // 1. Partial TLS config (cert without key) fails closed.
    let cfg_path = dir.join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&base_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write partial cfg: {e}"));
    assert!(matches!(
        load_gateway_runtime_with_env(&cfg_path, env_fn),
        Err(GatewayConfigError::InvalidConfig { .. })
    ));

    // 2. Permissive 0644 TLS private key fails closed on Unix.
    let full_cfg = GatewayFileConfig {
        tls_key_path: Some(key_path.display().to_string()),
        ..base_cfg
    };
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&full_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write full cfg: {e}"));
    #[cfg(unix)]
    {
        assert!(matches!(
            load_gateway_runtime_with_env(&cfg_path, env_fn),
            Err(GatewayConfigError::UnsafeKeyFilePermissions { .. })
        ));
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod tls key 0600: {e}"));
    }

    // 3. Valid 0600 key loads cleanly and serves HTTPS /healthz, /readyz, and /metrics.
    let (_, cfg, _) =
        load_gateway_runtime_with_env(&cfg_path, env_fn).unwrap_or_else(|e| panic!("load: {e}"));
    assert!(cfg.tls_server_config.is_some());

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        Arc::new(cfg),
        async move {
            let _ = rx.await;
        },
    ));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert.cert.der().clone())
        .unwrap_or_else(|e| panic!("add root: {e}"));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("cli versions: {e}"))
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    for (path, expected_substr) in [
        ("/healthz", r#""status":"ok""#),
        ("/readyz", r#""ready":true"#),
        (
            "/metrics",
            r#"srx_gateway_upstream_quarantined{provider="together"} 0"#,
        ),
    ] {
        let tcp = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect {path}: {e}"));
        let sni = ServerName::try_from("localhost").unwrap_or_else(|e| panic!("sni: {e}"));
        let mut tls = connector
            .connect(sni, tcp)
            .await
            .unwrap_or_else(|e| panic!("tls handshake {path}: {e}"));
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write {path}: {e}"));
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 "),
            "expected 200 over HTTPS for {path}: {resp}"
        );
        assert!(
            resp.contains(expected_substr),
            "expected {expected_substr} over HTTPS for {path}: {resp}"
        );
    }

    let _ = tx.send(());
    let serve_res = gw_task.await.unwrap_or_else(|e| panic!("join gw: {e}"));
    assert!(serve_res.is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_tenant_keygen_writes_0600_token_hides_secret_and_authenticates() {
    let dir = std::env::temp_dir().join(format!("srx-gw-tenant-keygen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let token_path = dir.join("tokens").join("tenant-a.token");
    let bin = env!("CARGO_BIN_EXE_srx-gateway");

    let out = std::process::Command::new(bin)
        .args(["tenant-keygen", "--out"])
        .arg(&token_path)
        .output()
        .unwrap_or_else(|e| panic!("run tenant-keygen: {e}"));
    assert!(
        out.status.success(),
        "tenant-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let hash_hex = stdout
        .split("key_sha256=")
        .nth(1)
        .unwrap_or_else(|| panic!("missing key_sha256 in {stdout}"))
        .trim();
    assert_eq!(hash_hex.len(), 64);

    let token = std::fs::read_to_string(&token_path)
        .unwrap_or_else(|e| panic!("read token: {e}"))
        .trim()
        .to_owned();
    assert!(token.starts_with("srx_gw_"));
    assert_eq!(token.len(), 71);
    assert!(!stdout.contains(&token), "raw token leaked to stdout");
    assert!(!stderr.contains(&token), "raw token leaked to stderr");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_path)
            .unwrap_or_else(|e| panic!("stat token: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let mut digest = [0u8; 32];
    for i in 0..32 {
        digest[i] = u8::from_str_radix(&hash_hex[i * 2..i * 2 + 2], 16)
            .unwrap_or_else(|e| panic!("decode hex: {e}"));
    }
    let mut registry = TenantRegistry::new();
    registry.register_key_sha256(
        "tenant-a",
        digest,
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-test",
    );
    let authed = registry
        .authenticate(&token)
        .unwrap_or_else(|| panic!("tenant-keygen token failed authentication"));
    assert_eq!(authed.tenant_id, "tenant-a");

    let no_force = std::process::Command::new(bin)
        .args(["tenant-keygen", "--out"])
        .arg(&token_path)
        .output()
        .unwrap_or_else(|e| panic!("run tenant-keygen no-force: {e}"));
    assert!(!no_force.status.success());

    let with_force = std::process::Command::new(bin)
        .args(["tenant-keygen", "--out"])
        .arg(&token_path)
        .arg("--force")
        .output()
        .unwrap_or_else(|e| panic!("run tenant-keygen force: {e}"));
    assert!(with_force.status.success());
    let rotated = std::fs::read_to_string(&token_path)
        .unwrap_or_else(|e| panic!("read rotated token: {e}"))
        .trim()
        .to_owned();
    assert_ne!(rotated, token);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gateway_fails_over_to_healthy_secondary_when_primary_is_quarantined_and_attests_provider()
{
    use gateway::billing::PackCaps;
    use gateway::server::{UpstreamTarget, serve_on_listener_with_shutdown};

    let spawn_mock = |label: &'static str| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind {label}: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr {label}: {e}"));
        let handle = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = tcp.read(&mut buf).await;
                let body = format!(
                    r#"{{"id":"{label}","choices":[{{"message":{{"content":"{label}-ok"}}}}],"usage":{{"prompt_tokens":100,"completion_tokens":50}}}}"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            }
        });
        (addr, handle)
    };

    let (primary_addr, primary_task) = spawn_mock("primary").await;
    let (secondary_addr, secondary_task) = spawn_mock("secondary").await;

    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-fo".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-fo",
        "srx_gw_failover_token",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-fo",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-fo-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-fo", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{primary_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: vec![UpstreamTarget {
            provider: "secondary".to_owned(),
            base_url: format!("http://{secondary_addr}"),
            key_shards: None,
            model_map: BTreeMap::new(),
        }],
        signing_key_id: "gw-fo".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-failover".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });
    let health = cfg.health.clone();

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };

    let post_chat = |req_id: &str| {
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_failover_token\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let get_path =
        |p: &str| format!("GET {p} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");

    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };

    // 1. Primary healthy -> primary-ok, sticky-hit true, attestation matches primary.
    let r1 = send_raw(post_chat("req-fo-1")).await;
    assert!(r1.starts_with("HTTP/1.1 200 "), "{r1}");
    assert!(r1.contains("primary-ok"), "{r1}");
    assert_eq!(header_val(&r1, "x-srx-upstream-provider"), "primary");
    assert_eq!(header_val(&r1, "x-srx-sticky-hit"), "true");
    let revoked = BTreeSet::new();
    let att1 = verify_route_attestation_header(
        &header_val(&r1, "x-srx-route-attestation"),
        &keys,
        &revoked,
        Some("req-fo-1"),
    )
    .unwrap_or_else(|e| panic!("verify att1: {e}"));
    assert_eq!(att1.payload.upstream_provider, "primary");

    // 2. Quarantine primary -> /readyz reports degraded secondary, request fails over.
    health.record_probe(&gateway::canary::CanaryProbeRecord {
        probe_id: "p1".to_owned(),
        upstream_provider: "primary".to_owned(),
        model_id: "m".to_owned(),
        actual_sha256: "bad".to_owned(),
        expected_sha256: "good".to_owned(),
        checked_utc_secs: 1_800_000_000,
        verdict: gateway::canary::CanaryProbeVerdict::QuantizationDegraded,
    });
    let ready_deg = send_raw(get_path("/readyz")).await;
    assert!(ready_deg.starts_with("HTTP/1.1 200 "), "{ready_deg}");
    assert!(ready_deg.contains("\"degraded\":true"), "{ready_deg}");
    assert!(
        ready_deg.contains("\"upstream_provider\":\"secondary\""),
        "{ready_deg}"
    );

    let r2 = send_raw(post_chat("req-fo-2")).await;
    assert!(r2.starts_with("HTTP/1.1 200 "), "{r2}");
    assert!(r2.contains("secondary-ok"), "{r2}");
    assert_eq!(header_val(&r2, "x-srx-upstream-provider"), "secondary");
    assert_eq!(header_val(&r2, "x-srx-sticky-hit"), "false");
    let att2 = verify_route_attestation_header(
        &header_val(&r2, "x-srx-route-attestation"),
        &keys,
        &revoked,
        Some("req-fo-2"),
    )
    .unwrap_or_else(|e| panic!("verify att2: {e}"));
    assert_eq!(att2.payload.upstream_provider, "secondary");

    let metrics = send_raw(get_path("/metrics")).await;
    assert!(
        metrics.contains("srx_gateway_upstream_failovers_total 1"),
        "{metrics}"
    );

    // 3. Quarantine secondary too -> /readyz and chat return 503.
    health.record_probe(&gateway::canary::CanaryProbeRecord {
        probe_id: "p2".to_owned(),
        upstream_provider: "secondary".to_owned(),
        model_id: "m".to_owned(),
        actual_sha256: "bad".to_owned(),
        expected_sha256: "good".to_owned(),
        checked_utc_secs: 1_800_000_001,
        verdict: gateway::canary::CanaryProbeVerdict::QuantizationDegraded,
    });
    let ready_down = send_raw(get_path("/readyz")).await;
    assert!(ready_down.starts_with("HTTP/1.1 503 "), "{ready_down}");
    let r3 = send_raw(post_chat("req-fo-3")).await;
    assert!(r3.starts_with("HTTP/1.1 503 "), "{r3}");

    let _ = tx.send(());
    let _ = gw_task.await;
    primary_task.abort();
    secondary_task.abort();
}

#[tokio::test]
async fn multi_upstream_canary_probes_all_targets_and_recovers_primary() {
    use gateway::billing::{BurstRpmLimiter, PackCaps};
    use gateway::canary::{CanaryProbeVerdict, CanaryScheduleConfig};
    use gateway::server::{UpstreamTarget, run_canary_probes_all};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, Ordering};

    let canonical_json = r#"{"ok":true,"status":"pass"}"#;
    let expected_sha: String = Sha256::digest(canonical_json.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let primary_healthy = Arc::new(AtomicBool::new(false));
    let p_flag = Arc::clone(&primary_healthy);

    let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind primary: {e}"));
    let primary_addr = primary_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("primary addr: {e}"));
    let primary_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = primary_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let content = if p_flag.load(Ordering::SeqCst) {
                canonical_json
            } else {
                r#"{"ok":false,"status":"degraded"}"#
            };
            let escaped = content.replace('"', "\\\"");
            let body = format!(r#"{{"choices":[{{"message":{{"content":"{escaped}"}}}}]}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let secondary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind secondary: {e}"));
    let secondary_addr = secondary_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("secondary addr: {e}"));
    let secondary_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = secondary_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let escaped = canonical_json.replace('"', "\\\"");
            let body = format!(r#"{{"choices":[{{"message":{{"content":"{escaped}"}}}}]}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "canary-key".to_owned());
    let cfg = GatewayConfig {
        upstream_base_url: format!("http://{primary_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: vec![UpstreamTarget {
            provider: "secondary".to_owned(),
            base_url: format!("http://{secondary_addr}"),
            key_shards: None,
            model_map: BTreeMap::new(),
        }],
        signing_key_id: "gw-mc".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x51u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-canary".to_vec()),
        tenants: TenantRegistry::new(),
        key_shards,
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    };
    let sched = CanaryScheduleConfig {
        enabled: true,
        interval_secs: 60,
        risk_tier: RiskTier::Vetted,
        probe_id: "mc-1".to_owned(),
        model_id: "m".to_owned(),
        prompt: "ping".to_owned(),
        required_json_keys: vec!["ok".to_owned(), "status".to_owned()],
        expected_canonical_sha256: expected_sha,
    };

    // 1. Primary degraded, secondary healthy -> selects secondary with sticky_hit=false.
    let recs1 = run_canary_probes_all(&cfg, &sched).await;
    assert_eq!(recs1.len(), 2);
    assert_eq!(recs1[0].upstream_provider, "primary");
    assert_eq!(recs1[0].verdict, CanaryProbeVerdict::QuantizationDegraded);
    assert_eq!(recs1[1].upstream_provider, "secondary");
    assert_eq!(recs1[1].verdict, CanaryProbeVerdict::Healthy);
    assert_eq!(
        cfg.select_healthy_upstream().map(|(p, _, s)| (p, s)),
        Some(("secondary", false))
    );

    // 2. Primary recovers -> selects primary with sticky_hit=true.
    primary_healthy.store(true, Ordering::SeqCst);
    let recs2 = run_canary_probes_all(&cfg, &sched).await;
    assert!(
        recs2
            .iter()
            .all(|r| r.verdict == CanaryProbeVerdict::Healthy)
    );
    assert_eq!(
        cfg.select_healthy_upstream().map(|(p, _, s)| (p, s)),
        Some(("primary", true))
    );

    primary_task.abort();
    secondary_task.abort();
}

#[tokio::test]
async fn tenant_burst_rpm_limiter_enforces_429_with_retry_after_without_charging_balance() {
    use gateway::billing::{BurstRpmLimiter, PackCaps};
    use gateway::server::serve_on_listener_with_shutdown;

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"id":"rpm","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-rpm",
        "srx_gw_rpm_test_token",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-rpm",
    );
    tenants.set_tenant_max_rpm("t-rpm", Some(2));
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-rpm-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-rpm", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metered_check = metered.clone();

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-rpm".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x52u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-rpm".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let post_chat = |req_id: &str| {
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_rpm_test_token\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };

    let r1 = send_raw(post_chat("rpm-1")).await;
    assert!(r1.starts_with("HTTP/1.1 200 "), "{r1}");
    let r2 = send_raw(post_chat("rpm-2")).await;
    assert!(r2.starts_with("HTTP/1.1 200 "), "{r2}");
    let (_, bal_after_2, _) = metered_check.snapshot_stats();

    let r3 = send_raw(post_chat("rpm-3")).await;
    assert!(r3.starts_with("HTTP/1.1 429 "), "{r3}");
    let lower = r3.to_ascii_lowercase();
    assert!(lower.contains("\r\nretry-after: "), "{r3}");
    assert!(lower.contains("x-srx-limit-kind: burst"), "{r3}");
    assert!(lower.contains("x-srx-quota-state: red"), "{r3}");
    assert!(lower.contains("x-srx-quota-reset-at: "), "{r3}");
    let (_, bal_after_3, _) = metered_check.snapshot_stats();
    assert_eq!(bal_after_3, bal_after_2);

    let metrics = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(
        metrics.contains("srx_gateway_requests_rate_limited_total 1"),
        "{metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[tokio::test]
async fn active_failover_retries_on_dead_primary_and_trips_passive_circuit_breaker() {
    use gateway::billing::{BurstRpmLimiter, PackCaps};
    use gateway::server::{UpstreamTarget, serve_on_listener_with_shutdown};

    // Bind and drop immediately so TCP connect fails with connection refused.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind dead primary: {e}"));
    let dead_primary_addr = dead_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("dead primary addr: {e}"));
    drop(dead_listener);

    let secondary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind secondary: {e}"));
    let secondary_addr = secondary_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("secondary addr: {e}"));
    let secondary_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = secondary_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"id":"sec","choices":[{"message":{"content":"secondary-active-ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x53u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-af".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-af",
        "srx_gw_active_failover_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-af",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-af-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-af", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{dead_primary_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: vec![UpstreamTarget {
            provider: "secondary".to_owned(),
            base_url: format!("http://{secondary_addr}"),
            key_shards: None,
            model_map: BTreeMap::new(),
        }],
        signing_key_id: "gw-af".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-active".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });
    let health = cfg.health.clone();

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let post_chat = |req_id: &str| {
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_active_failover_tok\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };
    let revoked = BTreeSet::new();

    for (idx, req_id) in ["active-1", "active-2", "active-3"].iter().enumerate() {
        let resp = send_raw(post_chat(req_id)).await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{req_id}: {resp}");
        assert!(resp.contains("secondary-active-ok"), "{req_id}: {resp}");
        assert_eq!(header_val(&resp, "x-srx-upstream-provider"), "secondary");
        assert_eq!(header_val(&resp, "x-srx-sticky-hit"), "false");
        let att = verify_route_attestation_header(
            &header_val(&resp, "x-srx-route-attestation"),
            &keys,
            &revoked,
            Some(req_id),
        )
        .unwrap_or_else(|e| panic!("verify {req_id} att: {e}"));
        assert_eq!(att.payload.upstream_provider, "secondary");

        let expected_failures = u32::try_from(idx + 1).unwrap_or(0);
        assert_eq!(health.consecutive_failures("primary"), expected_failures);
        if expected_failures < gateway::canary::PASSIVE_FAILURE_THRESHOLD {
            assert!(!health.is_quarantined("primary"));
        } else {
            assert!(health.is_quarantined("primary"));
        }
    }

    let ready_deg =
        send_raw("GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned())
            .await;
    assert!(ready_deg.starts_with("HTTP/1.1 200 "), "{ready_deg}");
    assert!(ready_deg.contains("\"degraded\":true"), "{ready_deg}");
    assert!(
        ready_deg.contains("\"upstream_provider\":\"secondary\""),
        "{ready_deg}"
    );

    let metrics3 = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(
        metrics3.contains("srx_gateway_upstream_failovers_total 3"),
        "{metrics3}"
    );
    assert!(
        metrics3.contains("srx_gateway_passive_quarantines_total 1"),
        "{metrics3}"
    );

    let r4 = send_raw(post_chat("active-4")).await;
    assert!(r4.starts_with("HTTP/1.1 200 "), "{r4}");
    let metrics4 = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(
        metrics4.contains("srx_gateway_upstream_failovers_total 4"),
        "{metrics4}"
    );
    assert!(
        metrics4.contains("srx_gateway_passive_quarantines_total 1"),
        "{metrics4}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    secondary_task.abort();
}

#[tokio::test]
async fn embeddings_endpoint_proxies_without_cache_key_bills_and_signs_attestation() {
    use gateway::billing::{BurstRpmLimiter, PackCaps};
    use gateway::server::serve_on_listener_with_shutdown;
    use std::sync::Mutex;

    let captured = Arc::new(Mutex::new(String::new()));
    let captured_srv = Arc::clone(&captured);
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind emb upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("emb addr: {e}"));
    let up_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            if let Ok(mut guard) = captured_srv.lock() {
                *guard = String::from_utf8_lossy(&buf[..n]).into_owned();
            }
            let body = r#"{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2]}],"model":"text-embed-3","usage":{"prompt_tokens":1000,"total_tokens":1000}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x54u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-emb".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-emb",
        "srx_gw_emb_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-emb",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-emb-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-emb", 100_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metered_check = metered.clone();

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-emb".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-emb".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };

    let emb_get = send_raw(
        "GET /v1/embeddings HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(emb_get.starts_with("HTTP/1.1 405 "), "{emb_get}");
    assert!(emb_get.to_ascii_lowercase().contains("allow: post"));

    let sample_input = "hello sharbh ".repeat(120);
    let emb_body = serde_json::json!({
        "model": "text-embed-3",
        "input": sample_input,
    })
    .to_string();
    let emb_req = format!(
        "POST /v1/embeddings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_emb_tok\r\nContent-Type: application/json\r\nX-Request-Id: emb-1\r\nIdempotency-Key: emb-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{emb_body}",
        emb_body.len()
    );
    let resp = send_raw(emb_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    assert_eq!(header_val(&resp, "x-srx-cost-micros"), "1000");

    let upstream_req = captured.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(
        upstream_req.starts_with("POST /v1/embeddings "),
        "{upstream_req}"
    );
    assert!(
        !upstream_req.contains("\"prompt_cache_key\""),
        "embeddings must not include prompt_cache_key: {upstream_req}"
    );

    let att = verify_route_attestation_header(
        &header_val(&resp, "x-srx-route-attestation"),
        &keys,
        &BTreeSet::new(),
        Some("emb-1"),
    )
    .unwrap_or_else(|e| panic!("verify emb att: {e}"));
    assert_eq!(att.payload.request_id, "emb-1");
    assert_eq!(att.payload.model_id, "text-embed-3");
    assert_eq!(att.payload.upstream_provider, "primary");
    assert_eq!(att.payload.cost_micros, 1_000);
    assert_eq!(att.payload.cache_hit_tokens, 0);

    let (_, remaining_bal, _) = metered_check.snapshot_stats();
    assert_eq!(remaining_bal, 99_000);

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[test]
fn passive_circuit_breaker_recovers_after_cooldown_and_re_trips_on_failure() {
    use gateway::canary::{CanaryProbeRecord, CanaryProbeVerdict, HostHealthRegistry};

    let health = HostHealthRegistry::new();
    assert!(!health.record_connect_failure_at("p", 1_000, 60));
    assert_eq!(health.consecutive_failures("p"), 1);
    assert!(!health.is_quarantined_at("p", 1_000));

    assert!(!health.record_connect_failure_at("p", 1_000, 60));
    assert_eq!(health.consecutive_failures("p"), 2);
    assert!(!health.is_quarantined_at("p", 1_000));

    // Third failure opens passive cooldown until 1060.
    assert!(health.record_connect_failure_at("p", 1_000, 60));
    assert!(health.is_quarantined_at("p", 1_059));
    // Half-open after cooldown expires.
    assert!(!health.is_quarantined_at("p", 1_060));

    // Failure in half-open state re-quarantines until 1120.
    assert!(health.record_connect_failure_at("p", 1_060, 60));
    assert!(health.is_quarantined_at("p", 1_119));
    assert!(!health.is_quarantined_at("p", 1_120));

    // Success clears both failure count and passive cooldown.
    health.record_connect_success("p");
    assert_eq!(health.consecutive_failures("p"), 0);
    assert!(!health.is_quarantined_at("p", 1_061));

    // Canary quarantine never expires automatically with time.
    health.record_probe(&CanaryProbeRecord {
        upstream_provider: "p".to_owned(),
        model_id: "m".to_owned(),
        probe_id: "q1".to_owned(),
        verdict: CanaryProbeVerdict::QuantizationDegraded,
        expected_sha256: "a".repeat(64),
        actual_sha256: "b".repeat(64),
        checked_utc_secs: 1_000,
    });
    assert!(health.is_quarantined_at("p", 999_999));
    health.record_probe(&CanaryProbeRecord {
        upstream_provider: "p".to_owned(),
        model_id: "m".to_owned(),
        probe_id: "q2".to_owned(),
        verdict: CanaryProbeVerdict::Healthy,
        expected_sha256: "a".repeat(64),
        actual_sha256: "a".repeat(64),
        checked_utc_secs: 1_001,
    });
    assert!(!health.is_quarantined_at("p", 1_001));
}

#[tokio::test]
async fn http_503_active_failover_uses_fallback_key_shard_and_trips_passive_breaker() {
    use gateway::billing::PackCaps;
    use gateway::config::{
        FallbackUpstreamFileEntry, GatewayFileConfig, TenantFileEntry,
        load_gateway_runtime_with_env,
    };
    use gateway::server::serve_on_listener_with_shutdown;
    use std::sync::Mutex;

    let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind primary: {e}"));
    let primary_addr = primary_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("primary addr: {e}"));
    let primary_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = primary_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"error":"overloaded"}"#;
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let captured_sec = Arc::new(Mutex::new(String::new()));
    let captured_sec_srv = Arc::clone(&captured_sec);
    let secondary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind secondary: {e}"));
    let secondary_addr = secondary_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("secondary addr: {e}"));
    let secondary_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = secondary_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            if let Ok(mut g) = captured_sec_srv.lock() {
                *g = String::from_utf8_lossy(&buf[..n]).into_owned();
            }
            let body = r#"{"id":"sec503","choices":[{"message":{"content":"secondary-503-ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let dir = std::env::temp_dir().join(format!("srx_gw_wave_g_503_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let mut primary_shards = BTreeMap::new();
    primary_shards.insert(RiskTier::Vetted, "SRX_TEST_503_PRI_KEY".to_owned());
    let mut secondary_shards = BTreeMap::new();
    secondary_shards.insert(RiskTier::Vetted, "SRX_TEST_503_SEC_KEY".to_owned());

    let sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let seed_hex: String = sk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let mut keys = BTreeMap::new();
    keys.insert("gw-503".to_owned(), key_hex(&sk));

    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:0".to_owned(),
        upstream_base_url: format!("http://{primary_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: vec![FallbackUpstreamFileEntry {
            provider: "secondary".to_owned(),
            base_url: format!("http://{secondary_addr}"),
            upstream_shards: secondary_shards,
            model_map: BTreeMap::new(),
        }],
        signing_key_id: "gw-503".to_owned(),
        signing_key_path: None,
        signing_key_hex_env: Some("SRX_TEST_503_SIGN".to_owned()),
        hmac_secret_env: "SRX_TEST_503_HMAC".to_owned(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "t-503".to_owned(),
            key_sha256: None,
            token_env: Some("SRX_TEST_503_TENANT".to_owned()),
            mode: GatewayMode::Metered,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-503".to_owned(),
            initial_credit_micros: 1_000_000,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards: primary_shards,
        billing_state_path: None,
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    let cfg_path = dir.join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&file_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let (_listen, cfg, _) = load_gateway_runtime_with_env(&cfg_path, |name| match name {
        "SRX_TEST_503_SIGN" => Some(seed_hex.clone()),
        "SRX_TEST_503_HMAC" => Some("0123456789abcdef-hmac-503".to_owned()),
        "SRX_TEST_503_PRI_KEY" => Some("primary-secret-key".to_owned()),
        "SRX_TEST_503_SEC_KEY" => Some("secondary-secret-key".to_owned()),
        "SRX_TEST_503_TENANT" => Some("srx_gw_503_tenant_token".to_owned()),
        _ => None,
    })
    .unwrap_or_else(|e| panic!("load config: {e}"));
    let health = cfg.health.clone();
    let cfg = Arc::new(cfg);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let post_chat = |req_id: &str| {
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_503_tenant_token\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };

    for req_id in ["fo503-1", "fo503-2", "fo503-3"] {
        let resp = send_raw(post_chat(req_id)).await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{req_id}: {resp}");
        assert!(resp.contains("secondary-503-ok"), "{req_id}: {resp}");
        assert_eq!(header_val(&resp, "x-srx-upstream-provider"), "secondary");
        assert_eq!(header_val(&resp, "x-srx-sticky-hit"), "false");
        let att = verify_route_attestation_header(
            &header_val(&resp, "x-srx-route-attestation"),
            &keys,
            &BTreeSet::new(),
            Some(req_id),
        )
        .unwrap_or_else(|e| panic!("verify {req_id} att: {e}"));
        assert_eq!(att.payload.upstream_provider, "secondary");
    }

    let sec_req = captured_sec
        .lock()
        .map(|g| g.to_ascii_lowercase())
        .unwrap_or_default();
    assert!(
        sec_req.contains("authorization: bearer secondary-secret-key"),
        "{sec_req}"
    );
    assert!(!sec_req.contains("primary-secret-key"), "{sec_req}");
    assert!(health.is_quarantined("primary"));

    let metrics = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(
        metrics.contains("srx_gateway_passive_quarantines_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("srx_gateway_upstream_failovers_total 3"),
        "{metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    primary_task.abort();
    secondary_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn per_model_pricing_and_tenant_model_allowlist_enforce_403_and_exact_billing() {
    use gateway::billing::{BurstRpmLimiter, ModelPrice, ModelPriceTable, PackCaps};
    use gateway::server::serve_on_listener_with_shutdown;

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"id":"mp-1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-mp".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-mp",
        "srx_gw_mp_tenant_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-mp",
    );
    tenants.set_tenant_max_rpm("t-mp", Some(1));
    tenants.set_tenant_allowed_models("t-mp", vec!["fast-small".to_owned()]);

    let model_prices = ModelPriceTable::new();
    model_prices.insert(
        "fast-small",
        ModelPrice {
            in_price_per_mtok_micros: 100_000,
            out_price_per_mtok_micros: 200_000,
        },
    );
    model_prices.insert(
        "frontier-big",
        ModelPrice {
            in_price_per_mtok_micros: 5_000_000,
            out_price_per_mtok_micros: 10_000_000,
        },
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-mp-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-mp", 100_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metered_check = metered.clone();

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-mp".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-mp".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices,
        in_price_per_mtok_micros: 9_000_000,
        out_price_per_mtok_micros: 9_000_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let post_model = |req_id: &str, model: &str| {
        let body =
            format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#);
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_mp_tenant_tok\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };

    // Disallowed model returns 403 without touching balance or RPM slot.
    let denied = send_raw(post_model("mp-deny", "frontier-big")).await;
    assert!(denied.starts_with("HTTP/1.1 403 "), "{denied}");
    assert_eq!(metered_check.snapshot_stats().1, 100_000);

    // Allowed model succeeds using overridden price (1000*100k/1M + 500*200k/1M = 200).
    let ok = send_raw(post_model("mp-allow", "fast-small")).await;
    assert!(ok.starts_with("HTTP/1.1 200 "), "{ok}");
    assert_eq!(header_val(&ok, "x-srx-cost-micros"), "200");
    let att = verify_route_attestation_header(
        &header_val(&ok, "x-srx-route-attestation"),
        &keys,
        &BTreeSet::new(),
        Some("mp-allow"),
    )
    .unwrap_or_else(|e| panic!("verify mp att: {e}"));
    assert_eq!(att.payload.model_id, "fast-small");
    assert_eq!(att.payload.cost_micros, 200);
    assert_eq!(metered_check.snapshot_stats().1, 99_800);

    let metrics = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(
        metrics.contains("srx_gateway_requests_model_denied_total 1"),
        "{metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[tokio::test]
async fn live_policy_reload_rotates_tenant_keys_updates_prices_and_rejects_invalid_config() {
    use gateway::billing::{ModelPrice, PackCaps};
    use gateway::config::{
        GatewayFileConfig, TenantFileEntry, load_gateway_runtime_with_env,
        reload_live_policy_with_env,
    };
    use gateway::server::serve_on_listener_with_shutdown;
    use sha2::{Digest, Sha256};

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"id":"rl-1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let dir = std::env::temp_dir().join(format!("srx_gw_wave_h_reload_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = dir.join("gateway.json");

    let sha256_hex = |s: &str| -> String {
        Sha256::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let sk = SigningKey::from_bytes(&[0x63u8; 32]);
    let seed_hex: String = sk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let env_lookup = |name: &str| match name {
        "SRX_TEST_RL_SIGN" => Some(seed_hex.clone()),
        "SRX_TEST_RL_HMAC" => Some("0123456789abcdef-hmac-rl".to_owned()),
        "SRX_TEST_RL_UP" => Some("upstream-rl-secret".to_owned()),
        _ => None,
    };

    let make_cfg = |tok: &str, in_p: u64, out_p: u64, extra: Option<TenantFileEntry>| {
        let mut shards = BTreeMap::new();
        shards.insert(RiskTier::Vetted, "SRX_TEST_RL_UP".to_owned());
        let mut prices = BTreeMap::new();
        prices.insert(
            "fast-small".to_owned(),
            ModelPrice {
                in_price_per_mtok_micros: in_p,
                out_price_per_mtok_micros: out_p,
            },
        );
        let mut tenants = vec![TenantFileEntry {
            tenant_id: "t-rl".to_owned(),
            key_sha256: Some(sha256_hex(tok)),
            token_env: None,
            mode: GatewayMode::Metered,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-rl".to_owned(),
            initial_credit_micros: 50_000,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }];
        if let Some(t) = extra {
            tenants.push(t);
        }
        GatewayFileConfig {
            listen: "127.0.0.1:0".to_owned(),
            upstream_base_url: format!("http://{up_addr}"),
            upstream_provider: "primary".to_owned(),
            fallback_upstreams: Vec::new(),
            signing_key_id: "gw-rl".to_owned(),
            signing_key_path: None,
            signing_key_hex_env: Some("SRX_TEST_RL_SIGN".to_owned()),
            hmac_secret_env: "SRX_TEST_RL_HMAC".to_owned(),
            in_price_per_mtok_micros: 1_000_000,
            out_price_per_mtok_micros: 2_000_000,
            model_prices: prices,
            pack_caps: PackCaps::default(),
            tenants,
            upstream_shards: shards,
            billing_state_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            canary: None,
        }
    };

    let v1 = make_cfg("srx_gw_reload_v1", 1_000_000, 2_000_000, None);
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&v1).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write v1: {e}"));

    let (_listen, cfg, _) = load_gateway_runtime_with_env(&cfg_path, env_lookup)
        .unwrap_or_else(|e| panic!("load v1: {e}"));
    let metered_check = cfg.metered.clone();
    let cfg = Arc::new(cfg);
    let cfg_reload = Arc::clone(&cfg);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_raw = |req: String| async move {
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let post_chat = |tok: &str, req_id: &str| {
        let body = r#"{"model":"fast-small","messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };

    let r1 = send_raw(post_chat("srx_gw_reload_v1", "rl-req-1")).await;
    assert!(r1.starts_with("HTTP/1.1 200 "), "{r1}");
    assert_eq!(header_val(&r1, "x-srx-cost-micros"), "2000");
    assert_eq!(metered_check.available_micros("t-rl").unwrap_or(0), 48_000);
    let r_unauth = send_raw(post_chat("srx_gw_reload_v2", "rl-req-2")).await;
    assert!(r_unauth.starts_with("HTTP/1.1 401 "), "{r_unauth}");

    let extra = TenantFileEntry {
        tenant_id: "t-new".to_owned(),
        key_sha256: Some(sha256_hex("srx_gw_reload_new")),
        token_env: None,
        mode: GatewayMode::Metered,
        risk_tier: RiskTier::Vetted,
        zdr_contract_id: "dpa-new".to_owned(),
        initial_credit_micros: 25_000,
        max_rpm: None,
        max_tpm: None,
        allowed_models: Vec::new(),
    };
    let v2 = make_cfg("srx_gw_reload_v2", 2_000_000, 4_000_000, Some(extra));
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&v2).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write v2: {e}"));
    reload_live_policy_with_env(&cfg_reload, &cfg_path, env_lookup)
        .unwrap_or_else(|e| panic!("reload v2: {e}"));

    let old_denied = send_raw(post_chat("srx_gw_reload_v1", "rl-req-3")).await;
    assert!(old_denied.starts_with("HTTP/1.1 401 "), "{old_denied}");
    let v2_ok = send_raw(post_chat("srx_gw_reload_v2", "rl-req-4")).await;
    assert!(v2_ok.starts_with("HTTP/1.1 200 "), "{v2_ok}");
    assert_eq!(header_val(&v2_ok, "x-srx-cost-micros"), "4000");
    assert_eq!(metered_check.available_micros("t-rl").unwrap_or(0), 44_000);
    assert_eq!(metered_check.available_micros("t-new").unwrap_or(0), 25_000);

    // Invalid JSON fails closed without disrupting active policy.
    std::fs::write(&cfg_path, "{broken json").unwrap_or_else(|e| panic!("write bad: {e}"));
    assert!(reload_live_policy_with_env(&cfg_reload, &cfg_path, env_lookup).is_err());
    let still_ok = send_raw(post_chat("srx_gw_reload_v2", "rl-req-5")).await;
    assert!(still_ok.starts_with("HTTP/1.1 200 "), "{still_ok}");

    let metrics = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert!(
        metrics.contains("srx_gateway_config_reloads_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("srx_gateway_config_reloads_failed_total 1"),
        "{metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn metrics_reports_quarantine_gauges_for_primary_and_all_fallbacks() {
    use gateway::billing::{BurstRpmLimiter, ModelPriceTable, PackCaps};
    use gateway::canary::{CanaryProbeRecord, CanaryProbeVerdict};
    use gateway::server::{UpstreamTarget, serve_on_listener_with_shutdown};

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: "http://127.0.0.1:9".to_owned(),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: vec![UpstreamTarget {
            provider: "secondary".to_owned(),
            base_url: "http://127.0.0.1:9".to_owned(),
            key_shards: None,
            model_map: BTreeMap::new(),
        }],
        signing_key_id: "gw-mg".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x64u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-mg".to_vec()),
        tenants: TenantRegistry::new(),
        key_shards: UpstreamKeyShards::new(),
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });
    cfg.health.record_probe(&CanaryProbeRecord {
        upstream_provider: "primary".to_owned(),
        model_id: "m".to_owned(),
        probe_id: "mg-1".to_owned(),
        verdict: CanaryProbeVerdict::QuantizationDegraded,
        expected_sha256: "a".repeat(64),
        actual_sha256: "b".repeat(64),
        checked_utc_secs: 1_800_000_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let metrics = raw_http_request(
        gw_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(metrics.starts_with("HTTP/1.1 200 "), "{metrics}");
    assert!(
        metrics.contains("srx_gateway_upstream_quarantined{provider=\"primary\"} 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("srx_gateway_upstream_quarantined{provider=\"secondary\"} 0"),
        "{metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
}

#[tokio::test]
async fn graceful_shutdown_drains_inflight_request_and_records_upstream_latency_metrics() {
    use gateway::billing::{BurstRpmLimiter, ModelPriceTable, PackCaps};
    use gateway::server::serve_on_listener_with_drain;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let _ = started_tx.send(());
            let _ = release_rx.await;
            let body = r#"{"id":"drain","choices":[{"message":{"content":"drained-ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-drain",
        "srx_gw_drain_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-drain",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-drain-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-drain", 100_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-drain".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x65u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-drain".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });
    let metrics_ref = Arc::clone(&cfg.metrics);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_drain(
        gw_listener,
        Arc::clone(&cfg),
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(3),
    ));

    let client_task = tokio::spawn(async move {
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_drain_tok\r\nContent-Type: application/json\r\nX-Request-Id: drain-1\r\nIdempotency-Key: drain-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        raw_http_request(gw_addr, &req).await
    });

    started_rx
        .await
        .unwrap_or_else(|e| panic!("wait started: {e}"));
    assert_eq!(metrics_ref.active_connections.load(Ordering::Acquire), 1);

    // Trigger shutdown while request is in-flight; server must wait to drain.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !gw_task.is_finished(),
        "gateway exited before draining active request"
    );

    let _ = release_tx.send(());
    let resp = client_task
        .await
        .unwrap_or_else(|e| panic!("join client: {e}"));
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    assert!(resp.contains("drained-ok"), "{resp}");

    let serve_res = gw_task.await.unwrap_or_else(|e| panic!("join gw: {e}"));
    assert!(serve_res.is_ok(), "unexpected serve error: {serve_res:?}");
    assert_eq!(metrics_ref.active_connections.load(Ordering::Acquire), 0);
    assert!(
        metrics_ref
            .upstream_latency_ms_count
            .load(Ordering::Relaxed)
            >= 1
    );
    assert!(metrics_ref.upstream_latency_ms_sum.load(Ordering::Relaxed) >= 20);

    let rendered = metrics_ref.render_prometheus("primary", false, &cfg.metered, &cfg.pack);
    assert!(
        rendered.contains("srx_gateway_active_connections 0"),
        "{rendered}"
    );
    assert!(
        rendered.contains("srx_gateway_upstream_latency_ms_count 1"),
        "{rendered}"
    );
    assert!(
        rendered.contains("srx_gateway_upstream_latency_ms_sum "),
        "{rendered}"
    );

    let _ = up_task.await;
}

#[tokio::test]
async fn upstream_keepalive_pool_reuses_connection_and_recovers_from_stale_eof() {
    use gateway::billing::{BurstRpmLimiter, ModelPriceTable, PackCaps};
    use gateway::server::serve_on_listener_with_shutdown;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind ka up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("ka up addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let conn_id = accepts_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let mut served = 0usize;
            loop {
                let mut buf = vec![0u8; 8192];
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                served += 1;
                let body = format!(
                    r#"{{"id":"ka-{conn_id}-{served}","choices":[{{"message":{{"content":"ka-ok"}}}}],"usage":{{"prompt_tokens":10,"completion_tokens":5}}}}"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                if tcp.write_all(resp.as_bytes()).await.is_err() {
                    break;
                }
                if conn_id == 1 && served == 2 {
                    // Force stale socket EOF after 2nd response on first TCP connection.
                    break;
                }
            }
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-ka",
        "srx_gw_ka_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-ka",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-ka-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-ka", 100_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-ka".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x66u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-ka".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });
    let health = cfg.health.clone();
    let metrics_ref = Arc::clone(&cfg.metrics);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let post_chat = |req_id: &str| {
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_ka_tok\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };

    let r1 = raw_http_request(gw_addr, &post_chat("ka-1")).await;
    assert!(r1.starts_with("HTTP/1.1 200 "), "{r1}");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        metrics_ref
            .upstream_pool_misses_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics_ref.upstream_pool_hits_total.load(Ordering::Relaxed),
        0
    );

    let r2 = raw_http_request(gw_addr, &post_chat("ka-2")).await;
    assert!(r2.starts_with("HTTP/1.1 200 "), "{r2}");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        metrics_ref
            .upstream_pool_misses_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics_ref.upstream_pool_hits_total.load(Ordering::Relaxed),
        1
    );

    // Give mock server a moment to drop TCP socket after 2nd response so pool entry is stale.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let r3 = raw_http_request(gw_addr, &post_chat("ka-3")).await;
    assert!(r3.starts_with("HTTP/1.1 200 "), "{r3}");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    assert_eq!(
        metrics_ref
            .upstream_pool_misses_total
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        metrics_ref.upstream_pool_hits_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(health.consecutive_failures("primary"), 0);

    let metrics = raw_http_request(
        gw_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics.contains("srx_gateway_upstream_pool_hits_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("srx_gateway_upstream_pool_misses_total 2"),
        "{metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[tokio::test]
async fn sse_keepalive_stream_returns_connection_on_eof_and_discards_on_early_disconnect() {
    use gateway::billing::{BurstRpmLimiter, ModelPriceTable, PackCaps};
    use gateway::server::serve_on_listener_with_shutdown;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let req_seq = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let seq_srv = Arc::clone(&req_seq);
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind sse ka up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("sse ka up addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let seq_conn = Arc::clone(&seq_srv);
            tokio::spawn(async move {
                loop {
                    let mut buf = vec![0u8; 8192];
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let id = seq_conn.fetch_add(1, Ordering::SeqCst) + 1;
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let payload =
                        "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n";
                    let chunk = format!("{:x}\r\n{payload}\r\n", payload.len());
                    if tcp.write_all(head.as_bytes()).await.is_err()
                        || tcp.write_all(chunk.as_bytes()).await.is_err()
                        || tcp.flush().await.is_err()
                    {
                        break;
                    }
                    if id == 3 {
                        // Hold 3rd stream open so client disconnects mid-stream.
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        break;
                    }
                    if tcp.write_all(b"0\r\n\r\n").await.is_err() || tcp.flush().await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-ska",
        "srx_gw_sse_ka_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-ska",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "upstream-ska-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-ska", 100_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-ska".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x67u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-ska".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });
    let metrics_ref = Arc::clone(&cfg.metrics);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let post_sse = |req_id: &str| {
        let body = r#"{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_sse_ka_tok\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };

    // Streams 1 and 2 finish cleanly and reuse the same upstream TCP socket.
    let s1 = raw_http_request(gw_addr, &post_sse("ska-1")).await;
    assert!(s1.starts_with("HTTP/1.1 200 "), "{s1}");
    let s2 = raw_http_request(gw_addr, &post_sse("ska-2")).await;
    assert!(s2.starts_with("HTTP/1.1 200 "), "{s2}");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert!(metrics_ref.upstream_pool_hits_total.load(Ordering::Relaxed) >= 1);

    // Stream 3 disconnects early -> must discard socket rather than pooling it.
    {
        let mut client = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect ska-3: {e}"));
        client
            .write_all(post_sse("ska-3").as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write ska-3: {e}"));
        let _ = read_until_contains(&mut client, "\"usage\"").await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    // Stream 4 must dial a fresh connection because stream 3 was discarded.
    let s4 = raw_http_request(gw_addr, &post_sse("ska-4")).await;
    assert!(s4.starts_with("HTTP/1.1 200 "), "{s4}");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[tokio::test]
async fn fallback_model_map_rewrites_model_on_failover_and_echoes_request_id_and_nosniff() {
    use gateway::billing::PackCaps;
    use gateway::config::{
        FallbackUpstreamFileEntry, GatewayFileConfig, TenantFileEntry,
        load_gateway_runtime_with_env,
    };
    use gateway::server::serve_on_listener_with_shutdown;
    use std::sync::Mutex;

    let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind primary: {e}"));
    let primary_addr = primary_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("primary addr: {e}"));
    let primary_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = primary_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"error":"overloaded"}"#;
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let captured_fb = Arc::new(Mutex::new(String::new()));
    let captured_fb_srv = Arc::clone(&captured_fb);
    let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind fallback: {e}"));
    let fb_addr = fb_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("fallback addr: {e}"));
    let fb_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = fb_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            if let Ok(mut g) = captured_fb_srv.lock() {
                *g = String::from_utf8_lossy(&buf[..n]).into_owned();
            }
            let body = r#"{"id":"fb-map","choices":[{"message":{"content":"mapped-ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let dir = std::env::temp_dir().join(format!("srx_gw_wave_l_map_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let sk = SigningKey::from_bytes(&[0x68u8; 32]);
    let seed_hex: String = sk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let mut keys = BTreeMap::new();
    keys.insert("gw-map".to_owned(), key_hex(&sk));

    let mut primary_shards = BTreeMap::new();
    primary_shards.insert(RiskTier::Vetted, "SRX_TEST_MAP_PRI".to_owned());
    let mut model_map = BTreeMap::new();
    model_map.insert(
        "deepseek-ai/DeepSeek-V3".to_owned(),
        "accounts/fireworks/models/deepseek-v3".to_owned(),
    );

    let file_cfg = GatewayFileConfig {
        listen: "127.0.0.1:0".to_owned(),
        upstream_base_url: format!("http://{primary_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: vec![FallbackUpstreamFileEntry {
            provider: "fireworks".to_owned(),
            base_url: format!("http://{fb_addr}"),
            upstream_shards: BTreeMap::new(),
            model_map,
        }],
        signing_key_id: "gw-map".to_owned(),
        signing_key_path: None,
        signing_key_hex_env: Some("SRX_TEST_MAP_SIGN".to_owned()),
        hmac_secret_env: "SRX_TEST_MAP_HMAC".to_owned(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "t-map".to_owned(),
            key_sha256: None,
            token_env: Some("SRX_TEST_MAP_TOK".to_owned()),
            mode: GatewayMode::Metered,
            risk_tier: RiskTier::Vetted,
            zdr_contract_id: "dpa-map".to_owned(),
            initial_credit_micros: 100_000,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards: primary_shards,
        billing_state_path: None,
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    let cfg_path = dir.join("gateway.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&file_cfg).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let (_listen, cfg, _) = load_gateway_runtime_with_env(&cfg_path, |name| match name {
        "SRX_TEST_MAP_SIGN" => Some(seed_hex.clone()),
        "SRX_TEST_MAP_HMAC" => Some("0123456789abcdef-map".to_owned()),
        "SRX_TEST_MAP_PRI" => Some("map-upstream-key".to_owned()),
        "SRX_TEST_MAP_TOK" => Some("srx_gw_map_tenant_tok".to_owned()),
        _ => None,
    })
    .unwrap_or_else(|e| panic!("load map cfg: {e}"));
    let cfg = Arc::new(cfg);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let body = r#"{"model":"deepseek-ai/DeepSeek-V3","messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_map_tenant_tok\r\nContent-Type: application/json\r\nX-Request-Id: map-req-1\r\nIdempotency-Key: map-req-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = raw_http_request(gw_addr, &req).await;
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    let header_val = |name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case(name) {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };
    assert_eq!(header_val("x-request-id"), "map-req-1");
    assert_eq!(header_val("x-content-type-options"), "nosniff");
    assert_eq!(header_val("cache-control"), "no-store");
    assert_eq!(header_val("x-srx-upstream-provider"), "fireworks");
    assert_eq!(header_val("x-srx-sticky-hit"), "false");

    let fb_req = captured_fb.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(
        fb_req.contains("accounts/fireworks/models/deepseek-v3"),
        "{fb_req}"
    );

    let att = verify_route_attestation_header(
        &header_val("x-srx-route-attestation"),
        &keys,
        &BTreeSet::new(),
        Some("map-req-1"),
    )
    .unwrap_or_else(|e| panic!("verify map att: {e}"));
    assert_eq!(att.payload.request_id, "map-req-1");
    assert_eq!(att.payload.upstream_provider, "fireworks");
    assert_eq!(
        att.payload.model_id,
        "accounts/fireworks/models/deepseek-v3"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    primary_task.abort();
    fb_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn models_endpoint_filters_response_by_tenant_allowed_models_and_echoes_request_id() {
    use gateway::billing::{BurstRpmLimiter, ModelPriceTable, PackCaps};
    use gateway::server::serve_on_listener_with_shutdown;

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("up addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let body = r#"{"object":"list","data":[{"id":"fast-small"},{"id":"frontier-big"},{"id":"embed-tiny"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-all",
        "srx_gw_models_all_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-m1",
    );
    tenants.register_key(
        "t-limited",
        "srx_gw_models_lim_tok",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-m2",
    );
    tenants.set_tenant_allowed_models(
        "t-limited",
        vec!["fast-small".to_owned(), "embed-tiny".to_owned()],
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Vetted, "models-upstream-key".to_owned());

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "gw-mod".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x69u8; 32]),
        hmac_secret: Zeroizing::new(b"0123456789abcdef-mod".to_vec()),
        tenants,
        key_shards: shards,
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let r_all = raw_http_request(
        gw_addr,
        "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_models_all_tok\r\nX-Request-Id: mod-all-1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r_all.starts_with("HTTP/1.1 200 "), "{r_all}");
    assert!(r_all.contains("x-request-id: mod-all-1"), "{r_all}");
    assert!(r_all.contains("x-content-type-options: nosniff"), "{r_all}");
    assert!(r_all.contains("cache-control: no-store"), "{r_all}");
    assert!(r_all.contains("fast-small"), "{r_all}");
    assert!(r_all.contains("frontier-big"), "{r_all}");
    assert!(r_all.contains("embed-tiny"), "{r_all}");

    let r_lim = raw_http_request(
        gw_addr,
        "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_models_lim_tok\r\nX-Request-Id: mod-lim-1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r_lim.starts_with("HTTP/1.1 200 "), "{r_lim}");
    assert!(r_lim.contains("x-request-id: mod-lim-1"), "{r_lim}");
    assert!(r_lim.contains("fast-small"), "{r_lim}");
    assert!(r_lim.contains("embed-tiny"), "{r_lim}");
    assert!(!r_lim.contains("frontier-big"), "{r_lim}");

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[test]
fn burst_tpm_limiter_enforces_window_and_recovers() {
    use gateway::billing::BurstTpmLimiter;
    let lim = BurstTpmLimiter::new();
    assert!(lim.check_and_record("t1", 100, 60, 1_000).is_ok());
    assert!(lim.check_and_record("t1", 100, 40, 1_010).is_ok());
    let Err(reset) = lim.check_and_record("t1", 100, 10, 1_020) else {
        panic!("must reject over-budget TPM");
    };
    assert_eq!(reset, 1_060);
    // Single request larger than cap must always fail closed.
    assert!(lim.check_and_record("t1", 100, 101, 2_000).is_err());
    assert!(lim.check_and_record("t1", 0, 1, 2_000).is_err());
    // After the 60s window passes, budget frees cleanly.
    assert!(lim.check_and_record("t1", 100, 50, 1_060).is_ok());
}

#[tokio::test]
async fn tpm_limit_returns_429_and_updates_latency_histogram_and_headers() {
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream addr: {e}"));
    let up_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = up_listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let body = r#"{"id":"chatcmpl-1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "tenant-tpm",
        "srx_gw_tpm_test_token_1",
        GatewayMode::Metered,
        RiskTier::Standard,
        "dpa-tpm",
    );
    tenants.set_tenant_max_tpm("tenant-tpm", Some(120));
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Standard, "up_key_std");
    let metered = MeteredLedger::new();
    let _ = metered
        .credit("tenant-tpm", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metrics = Arc::new(GatewayMetrics::default());

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "mock".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "k-tpm".to_owned(),
        signing_key: SigningKey::from_bytes(&[19u8; 32]),
        hmac_secret: Zeroizing::new(b"secret-tpm-hmac-key-0123456789".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::clone(&metrics),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000,
        out_price_per_mtok_micros: 2_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
    ));

    // Request with max_tokens=50 passes (prefill_est + 50 <= 120).
    let req_ok_body =
        r#"{"model":"m1","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#;
    let r_ok = raw_http_request(
        gw_addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_tpm_test_token_1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_ok_body}",
            req_ok_body.len()
        ),
    )
    .await;
    assert!(r_ok.starts_with("HTTP/1.1 200 "), "{r_ok}");

    // Second request pushes estimated tokens over 120 and returns 429 with nosniff + no-store.
    let req_deny_body =
        r#"{"model":"m1","max_tokens":80,"messages":[{"role":"user","content":"hi"}]}"#;
    let r_deny = raw_http_request(
        gw_addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_tpm_test_token_1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_deny_body}",
            req_deny_body.len()
        ),
    )
    .await;
    assert!(r_deny.starts_with("HTTP/1.1 429 "), "{r_deny}");
    assert!(r_deny.contains("retry-after:"), "{r_deny}");
    assert!(r_deny.contains("x-srx-limit-kind: burst"), "{r_deny}");
    assert!(
        r_deny.contains("x-content-type-options: nosniff"),
        "{r_deny}"
    );
    assert!(r_deny.contains("cache-control: no-store"), "{r_deny}");

    let r_health = raw_http_request(
        gw_addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_health.contains("x-content-type-options: nosniff"),
        "{r_health}"
    );
    assert!(r_health.contains("cache-control: no-store"), "{r_health}");

    let r_metrics = raw_http_request(
        gw_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r_metrics.starts_with("HTTP/1.1 200 "), "{r_metrics}");
    assert!(
        r_metrics.contains("x-content-type-options: nosniff"),
        "{r_metrics}"
    );
    assert!(
        r_metrics.contains("srx_gateway_requests_tpm_limited_total 1"),
        "{r_metrics}"
    );
    assert!(
        r_metrics.contains("srx_gateway_requests_rate_limited_total 1"),
        "{r_metrics}"
    );
    assert!(
        r_metrics.contains("# TYPE srx_gateway_upstream_latency_ms histogram"),
        "{r_metrics}"
    );
    assert!(
        r_metrics.contains("srx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 1"),
        "{r_metrics}"
    );
    assert!(
        r_metrics.contains("srx_gateway_upstream_latency_ms_count 1"),
        "{r_metrics}"
    );

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[test]
fn config_rejects_unsafe_primary_url_spoofed_loopback_and_zero_max_tpm() {
    use gateway::server::is_safe_upstream_url;
    assert!(is_safe_upstream_url("https://api.openai.com/v1"));
    assert!(is_safe_upstream_url("http://127.0.0.1:8080"));
    assert!(is_safe_upstream_url("http://localhost:8080/v1"));
    assert!(is_safe_upstream_url("http://[::1]:8080/v1"));
    assert!(is_safe_upstream_url("http://[::1]/v1"));
    assert!(is_safe_upstream_url("http://LOCALHOST:8080"));
    assert!(!is_safe_upstream_url("http://[]/v1"));
    assert!(!is_safe_upstream_url("http://api.openai.com/v1"));
    assert!(!is_safe_upstream_url("http://127.0.0.1.evil.com:8080"));
    assert!(!is_safe_upstream_url("http://localhost.evil.com"));
    assert!(!is_safe_upstream_url("http://[::1].evil.com"));

    let dir = std::env::temp_dir().join(format!("srx_gw_wave_m_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = dir.join("gw.json");
    let mut shards = BTreeMap::new();
    shards.insert(RiskTier::Standard, "UP_STD".to_owned());
    let base_cfg = GatewayFileConfig {
        listen: "127.0.0.1:8799".to_owned(),
        upstream_base_url: "http://127.0.0.1.evil.com".to_owned(),
        upstream_provider: "mock".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "k1".to_owned(),
        signing_key_path: None,
        signing_key_hex_env: Some("GW_SK".to_owned()),
        hmac_secret_env: "GW_HMAC".to_owned(),
        in_price_per_mtok_micros: 100,
        out_price_per_mtok_micros: 200,
        model_prices: BTreeMap::new(),
        pack_caps: PackCaps::default(),
        tenants: vec![TenantFileEntry {
            tenant_id: "t1".to_owned(),
            key_sha256: Some("00".repeat(32)),
            token_env: None,
            mode: GatewayMode::Metered,
            risk_tier: RiskTier::Standard,
            zdr_contract_id: "dpa-1".to_owned(),
            initial_credit_micros: 1000,
            max_rpm: None,
            max_tpm: None,
            allowed_models: Vec::new(),
        }],
        upstream_shards: shards,
        billing_state_path: None,
        tls_cert_path: None,
        tls_key_path: None,
        canary: None,
    };
    let env = |k: &str| match k {
        "GW_SK" => Some("11".repeat(32)),
        "GW_HMAC" => Some("hmac-secret-0123456789abcdef".to_owned()),
        "UP_STD" => Some("upstream-key".to_owned()),
        _ => None,
    };

    let bad_bytes =
        serde_json::to_vec(&base_cfg).unwrap_or_else(|e| panic!("serialize bad url: {e}"));
    std::fs::write(&cfg_path, bad_bytes).unwrap_or_else(|e| panic!("write: {e}"));
    match load_gateway_config_with_env(&cfg_path, env) {
        Err(err) => assert!(matches!(err, GatewayConfigError::InvalidConfig { .. })),
        Ok(_) => panic!("must reject spoofed url"),
    }

    let mut zero_tpm_cfg = base_cfg;
    zero_tpm_cfg.upstream_base_url = "https://router.huggingface.co".to_owned();
    zero_tpm_cfg.tenants[0].max_tpm = Some(0);
    let zero_bytes =
        serde_json::to_vec(&zero_tpm_cfg).unwrap_or_else(|e| panic!("serialize zero tpm: {e}"));
    std::fs::write(&cfg_path, zero_bytes).unwrap_or_else(|e| panic!("write: {e}"));
    match load_gateway_config_with_env(&cfg_path, env) {
        Err(err) => assert!(matches!(err, GatewayConfigError::InvalidConfig { .. })),
        Ok(_) => panic!("must reject max_tpm=0"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn slowloris_header_and_body_timeouts_close_stalled_clients() {
    use gateway::server::serve_on_listener_with_timeouts;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "tenant-slow",
        "srx_gw_slowloris_tok_1",
        GatewayMode::Metered,
        RiskTier::Standard,
        "dpa-slow",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Standard, "up_key_slow");
    let metered = MeteredLedger::new();
    let _ = metered
        .credit("tenant-slow", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metrics = Arc::new(GatewayMetrics::default());

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: "https://127.0.0.1:1".to_owned(),
        upstream_provider: "mock".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "k-slow".to_owned(),
        signing_key: SigningKey::from_bytes(&[23u8; 32]),
        hmac_secret: Zeroizing::new(b"secret-slow-hmac-key-0123456789".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::clone(&metrics),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000,
        out_price_per_mtok_micros: 2_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_timeouts(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
        Duration::from_secs(2),
        Duration::from_millis(80),
        Duration::from_millis(80),
    ));

    // 1. Partial headers without terminator must be closed promptly.
    let mut hdr_sock = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect slow hdr: {e}"));
    hdr_sock
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap_or_else(|e| panic!("write partial hdr: {e}"));
    let mut buf = [0u8; 256];
    let read_res = tokio::time::timeout(Duration::from_secs(1), hdr_sock.read(&mut buf))
        .await
        .unwrap_or_else(|e| panic!("header timeout did not close socket: {e}"));
    match read_res {
        Ok(0) | Err(_) => {}
        Ok(n) => {
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(!text.contains("200 OK"), "unexpected 200: {text}");
        }
    }
    drop(hdr_sock);

    // 2. Complete headers with stalled POST body must return HTTP 408 with nosniff + no-store.
    let mut body_sock = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect slow body: {e}"));
    body_sock
        .write_all(
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_slowloris_tok_1\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"a\":",
        )
        .await
        .unwrap_or_else(|e| panic!("write partial body: {e}"));
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), body_sock.read_to_end(&mut resp))
        .await
        .unwrap_or_else(|e| panic!("body timeout did not respond: {e}"));
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 408 "), "{resp_str}");
    assert!(
        resp_str.contains("x-content-type-options: nosniff"),
        "{resp_str}"
    );
    assert!(resp_str.contains("cache-control: no-store"), "{resp_str}");
    drop(body_sock);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(metrics.active_connections.load(Ordering::Acquire), 0);

    let _ = tx.send(());
    let _ = gw_task.await;
}

#[tokio::test]
async fn graceful_shutdown_closes_idle_keepalive_connection_immediately() {
    use gateway::server::serve_on_listener_with_drain;
    use std::time::{Duration, Instant};

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: "https://127.0.0.1:1".to_owned(),
        upstream_provider: "mock".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "k-ka-sd".to_owned(),
        signing_key: SigningKey::from_bytes(&[29u8; 32]),
        hmac_secret: Zeroizing::new(b"secret-ka-sd-hmac-key-0123456789".to_vec()),
        tenants: TenantRegistry::new(),
        key_shards: UpstreamKeyShards::new(),
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000,
        out_price_per_mtok_micros: 2_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_drain(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
        Duration::from_secs(10),
    ));

    let mut sock = tokio::net::TcpStream::connect(gw_addr)
        .await
        .unwrap_or_else(|e| panic!("connect keepalive: {e}"));
    sock.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap_or_else(|e| panic!("write keepalive req: {e}"));
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
        .await
        .unwrap_or_else(|e| panic!("read timeout: {e}"))
        .unwrap_or_else(|e| panic!("read err: {e}"));
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 200 "), "{text}");

    let started = Instant::now();
    let _ = tx.send(());
    let join_res = tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .unwrap_or_else(|e| panic!("idle keepalive delayed shutdown: {e}"));
    assert!(join_res.is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shutdown took {:?}",
        started.elapsed()
    );
    drop(sock);
}

#[tokio::test]
async fn dial_time_ip_guard_blocks_imds_link_local_multicast_and_mapped_ipv6() {
    use gateway::server::is_allowed_upstream_ip;
    use std::net::IpAddr;

    for blocked in [
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "fe80::1",
        "::",
        "ff02::1",
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
    ] {
        let ip: IpAddr = blocked
            .parse()
            .unwrap_or_else(|e| panic!("parse {blocked}: {e}"));
        assert!(!is_allowed_upstream_ip(ip), "must block {blocked}");
    }
    for allowed in [
        "127.0.0.1",
        "::1",
        "10.0.0.5",
        "1.1.1.1",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = allowed
            .parse()
            .unwrap_or_else(|e| panic!("parse {allowed}: {e}"));
        assert!(is_allowed_upstream_ip(ip), "must allow {allowed}");
    }

    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "tenant-ssrf",
        "srx_gw_ssrf_guard_tok_1",
        GatewayMode::Metered,
        RiskTier::Standard,
        "dpa-ssrf",
    );
    let mut shards = UpstreamKeyShards::new();
    shards.insert(RiskTier::Standard, "up_key_ssrf");
    let metered = MeteredLedger::new();
    let _ = metered
        .credit("tenant-ssrf", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: "https://169.254.169.254".to_owned(),
        upstream_provider: "imds".to_owned(),
        fallback_upstreams: Vec::new(),
        signing_key_id: "k-ssrf".to_owned(),
        signing_key: SigningKey::from_bytes(&[31u8; 32]),
        hmac_secret: Zeroizing::new(b"secret-ssrf-hmac-key-0123456789".to_vec()),
        tenants,
        key_shards: shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: gateway::billing::BurstRpmLimiter::new(),
        tpm_limiter: gateway::billing::BurstTpmLimiter::new(),
        model_prices: gateway::billing::ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000,
        out_price_per_mtok_micros: 2_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(
        gw_listener,
        cfg,
        async move {
            let _ = rx.await;
        },
    ));

    let req_body = r#"{"model":"m1","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#;
    let resp = raw_http_request(
        gw_addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer srx_gw_ssrf_guard_tok_1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 502 "), "{resp}");
    assert!(resp.contains("disallowed IP address"), "{resp}");

    let _ = tx.send(());
    let _ = gw_task.await;
}

#[tokio::test]
async fn final_upstream_error_status_releases_reservation_and_records_no_pack_usage() {
    use gateway::billing::{BurstRpmLimiter, BurstTpmLimiter, ModelPriceTable};

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let json = |status: &str, body: &str| {
                format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            let resp = if req.contains("x-request-id: case-ok") {
                json(
                    "200 OK",
                    r#"{"id":"ok","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":50}}"#,
                )
            } else if req.contains("x-request-id: case-401") {
                json("401 Unauthorized", r#"{"error":{"message":"bad key"}}"#)
            } else if req.contains("x-request-id: case-400-usage") {
                json(
                    "400 Bad Request",
                    r#"{"error":{"message":"bad"},"usage":{"prompt_tokens":100,"completion_tokens":0}}"#,
                )
            } else if req.contains("x-request-id: case-500-html") {
                let page = format!("<html><body>{}</body></html>", "x".repeat(4000));
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                )
            } else if req.contains("x-request-id: case-503-sse") {
                let data = "data: {\"error\":\"overloaded\"}\n\n";
                format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                    data.len()
                )
            } else {
                json("503 Service Unavailable", r#"{"error":"overloaded"}"#)
            };
            let _ = tcp.write_all(resp.as_bytes()).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("gw-err".to_owned(), key_hex(&sk));
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-err-metered",
        "srx_gw_err_metered",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-err",
    );
    tenants.register_key(
        "t-err-pack",
        "srx_gw_err_pack",
        GatewayMode::Pack,
        RiskTier::Vetted,
        "dpa-err",
    );
    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "upstream-err-key".to_owned());
    let metered = MeteredLedger::new();
    metered
        .credit("t-err-metered", 1_000_000)
        .unwrap_or_else(|e| panic!("credit: {e}"));
    let metered_check = metered.clone();
    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "mock-err".to_owned(),
        signing_key_id: "gw-err".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-err-hmac".to_vec()),
        tenants,
        key_shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });
    let pack_check = Arc::clone(&cfg);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_chat = |token: &'static str, req_id: &'static str| async move {
        let body = r#"{"model":"m","max_tokens":1024,"messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };
    let header_val = |resp: &str, name: &str| -> String {
        resp.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
            })
            .unwrap_or_default()
    };
    let balance = || {
        metered_check
            .available_micros("t-err-metered")
            .unwrap_or_else(|e| panic!("avail: {e}"))
    };

    // Final error responses without an upstream `usage` object release the whole reservation.
    for (req_id, status) in [
        ("case-401", "401"),
        ("case-500-html", "500"),
        ("case-503", "503"),
        ("case-503-sse", "503"),
    ] {
        let before = balance();
        let resp = send_chat("srx_gw_err_metered", req_id).await;
        assert!(
            resp.starts_with(&format!("HTTP/1.1 {status} ")),
            "{req_id}: {resp}"
        );
        assert_eq!(balance(), before, "{req_id} charged the tenant: {resp}");
        if req_id != "case-503-sse" {
            assert_eq!(header_val(&resp, "x-srx-cost-micros"), "0", "{req_id}");
            let att = verify_route_attestation_header(
                &header_val(&resp, "x-srx-route-attestation"),
                &keys,
                &BTreeSet::new(),
                Some(req_id),
            )
            .unwrap_or_else(|e| panic!("verify {req_id} att: {e}"));
            assert_eq!(att.payload.cost_micros, 0, "{req_id}");
        }
    }

    // An explicit upstream `usage` object is still billed, also on an error status.
    let before = balance();
    let resp = send_chat("srx_gw_err_metered", "case-400-usage").await;
    assert!(resp.starts_with("HTTP/1.1 400 "), "{resp}");
    assert_eq!(before - balance(), 100, "{resp}");

    // A 2xx response keeps its usage billing.
    let before = balance();
    let resp = send_chat("srx_gw_err_metered", "case-ok").await;
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    assert_eq!(before - balance(), 200, "{resp}");

    // Pack tenants record no quota usage for final error responses, but do for a 2xx response.
    let pack_events = || {
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
        .unwrap_or(0);
        pack_check
            .pack
            .export_events(now)
            .unwrap_or_else(|e| panic!("export events: {e}"))
            .get("t-err-pack")
            .map_or(0, Vec::len)
    };
    for req_id in ["case-500-html", "case-503-sse"] {
        let resp = send_chat("srx_gw_err_pack", req_id).await;
        assert!(!resp.starts_with("HTTP/1.1 2"), "{req_id}: {resp}");
    }
    assert_eq!(pack_events(), 0);
    let resp = send_chat("srx_gw_err_pack", "case-ok").await;
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    assert_eq!(pack_events(), 1);

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}

#[tokio::test]
async fn slow_upstream_response_head_times_out_once_without_quarantining_provider() {
    use gateway::billing::{BurstRpmLimiter, BurstTpmLimiter, ModelPriceTable};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let slow_requests = Arc::new(AtomicUsize::new(0));
    let slow_srv = Arc::clone(&slow_requests);
    let slow_arrived = Arc::new(tokio::sync::Notify::new());
    let arrived_srv = Arc::clone(&slow_arrived);
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream addr: {e}"));
    let up_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = up_listener.accept().await {
            let slow = Arc::clone(&slow_srv);
            let arrived = Arc::clone(&arrived_srv);
            tokio::spawn(async move {
                loop {
                    let mut buf = vec![0u8; 8192];
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    if req.contains("x-request-id: slow-") {
                        // A long non-streaming completion: no response head before the timeout.
                        slow.fetch_add(1, Ordering::SeqCst);
                        arrived.notify_one();
                        std::future::pending::<()>().await;
                    }
                    let body = r#"{"id":"fast","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    if tcp.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let sk = SigningKey::from_bytes(&[0x3cu8; 32]);
    let mut tenants = TenantRegistry::new();
    tenants.register_key(
        "t-slow",
        "srx_gw_slow_tenant",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-slow",
    );
    tenants.register_key(
        "t-other",
        "srx_gw_other_tenant",
        GatewayMode::Metered,
        RiskTier::Vetted,
        "dpa-slow",
    );
    let mut key_shards = UpstreamKeyShards::new();
    key_shards.insert(RiskTier::Vetted, "upstream-slow-key".to_owned());
    let metered = MeteredLedger::new();
    for tenant in ["t-slow", "t-other"] {
        metered
            .credit(tenant, 1_000_000)
            .unwrap_or_else(|e| panic!("credit: {e}"));
    }
    let health = HostHealthRegistry::new();
    let health_check = health.clone();
    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: format!("http://{up_addr}"),
        upstream_provider: "primary".to_owned(),
        signing_key_id: "gw-slow".to_owned(),
        signing_key: sk,
        hmac_secret: Zeroizing::new(b"0123456789abcdef-slow-hmac".to_vec()),
        tenants,
        key_shards,
        metered,
        pack: PackLedger::new(PackCaps::default()),
        health,
        metrics: Arc::new(GatewayMetrics::default()),
        billing_state_path: None,
        tls_server_config: None,
        rpm_limiter: BurstRpmLimiter::new(),
        tpm_limiter: BurstTpmLimiter::new(),
        fallback_upstreams: Vec::new(),
        model_prices: ModelPriceTable::new(),
        in_price_per_mtok_micros: 1_000_000,
        out_price_per_mtok_micros: 2_000_000,
    });

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_on_listener_with_shutdown(gw_listener, cfg, async {
        let _ = rx.await;
    }));

    let send_chat = |token: &'static str, req_id: &'static str| async move {
        let body = r#"{"model":"m","stream":false,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nIdempotency-Key: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .unwrap_or_else(|e| panic!("connect gw: {e}"));
        s.write_all(req.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write gw: {e}"));
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp
    };

    // Given: a pooled keep-alive connection to the provider.
    let warm = send_chat("srx_gw_other_tenant", "warm-1").await;
    assert!(warm.starts_with("HTTP/1.1 200 "), "{warm}");

    // When: one tenant sends three completions that outlast the response-head timeout.
    for req_id in ["slow-1", "slow-2", "slow-3"] {
        let pending = tokio::spawn(send_chat("srx_gw_slow_tenant", req_id));
        slow_arrived.notified().await;
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(31)).await;
        tokio::time::resume();
        let resp = pending
            .await
            .unwrap_or_else(|e| panic!("{req_id} task: {e}"));
        assert!(resp.starts_with("HTTP/1.1 504 "), "{req_id}: {resp}");
    }

    // Then: each slow request reached the provider once, and the provider still serves others.
    assert_eq!(slow_requests.load(Ordering::SeqCst), 3);
    assert!(!health_check.is_quarantined("primary"));
    let after = send_chat("srx_gw_other_tenant", "after-1").await;
    assert!(after.starts_with("HTTP/1.1 200 "), "{after}");

    let _ = tx.send(());
    let _ = gw_task.await;
    up_task.abort();
}
