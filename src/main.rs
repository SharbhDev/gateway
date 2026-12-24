#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI entrypoint for `srx-gateway` (`SharbhDev/gateway`).

use gateway::canary::CanaryProbeVerdict;
#[cfg(unix)]
use gateway::config::reload_live_policy;
use gateway::config::{
    generate_signing_key_file, generate_tenant_token_file, load_gateway_config,
    load_gateway_runtime, verifying_key_hex,
};
use gateway::server::{
    run_canary_probe_once, run_canary_probes_all, serve_tcp_with_shutdown, spawn_canary_scheduler,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

fn print_help() {
    println!("srx-gateway {}", env!("CARGO_PKG_VERSION"));
    println!("Usage:");
    println!("  srx-gateway serve --config <path>");
    println!("  srx-gateway check --config <path>");
    println!("  srx-gateway pubkey --config <path>");
    println!("  srx-gateway canary-once --config <path>");
    println!("  srx-gateway keygen --out <path> [--force]");
    println!("  srx-gateway tenant-keygen --out <path> [--force]");
}

fn parse_config_arg(args: &mut impl Iterator<Item = String>) -> Result<PathBuf, String> {
    let mut config_path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--config requires a path".to_owned())?;
                config_path = Some(PathBuf::from(raw));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    config_path.ok_or_else(|| "--config is required".to_owned())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_help();
        return ExitCode::SUCCESS;
    };
    match cmd.as_str() {
        "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "serve" => {
            let path = match parse_config_arg(&mut args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (listen, cfg, canary) = match load_gateway_runtime(&path) {
                Ok(triple) => triple,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let key_id = cfg.signing_key_id.clone();
            let pubkey = verifying_key_hex(&cfg);
            let cfg_arc = Arc::new(cfg);
            let canary_handle = if let Some(sched) = canary
                && sched.enabled
            {
                Some(spawn_canary_scheduler(Arc::clone(&cfg_arc), sched))
            } else {
                None
            };
            #[cfg(unix)]
            let reload_handle = {
                let cfg_reload = Arc::clone(&cfg_arc);
                let reload_path = path.clone();
                tokio::spawn(async move {
                    if let Ok(mut hup) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                    {
                        while hup.recv().await.is_some() {
                            let cfg_job = Arc::clone(&cfg_reload);
                            let path_job = reload_path.clone();
                            match tokio::task::spawn_blocking(move || {
                                reload_live_policy(&cfg_job, &path_job)
                            })
                            .await
                            {
                                Ok(Ok(())) => eprintln!("srx-gateway policy reloaded from SIGHUP"),
                                Ok(Err(err)) => {
                                    eprintln!("error: SIGHUP policy reload failed: {err}")
                                }
                                Err(err) => {
                                    eprintln!("error: SIGHUP reload task join failed: {err}")
                                }
                            }
                        }
                    }
                })
            };
            let tls_mode = if cfg_arc.tls_server_config.is_some() {
                "enabled"
            } else {
                "disabled"
            };
            println!(
                "srx-gateway listening on {listen} key_id={key_id} pubkey={pubkey} tls={tls_mode}"
            );
            let serve_res =
                serve_tcp_with_shutdown(listen, Arc::clone(&cfg_arc), shutdown_signal()).await;
            cfg_arc.flush_billing_snapshot().await;
            #[cfg(unix)]
            reload_handle.abort();
            if let Some(handle) = canary_handle {
                handle.abort();
            }
            if let Err(err) = serve_res {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "check" => {
            let path = match parse_config_arg(&mut args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (listen, cfg) = match load_gateway_config(&path) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let tls_mode = if cfg.tls_server_config.is_some() {
                "enabled"
            } else {
                "disabled"
            };
            println!(
                "gateway config ok: listen={listen} key_id={} pubkey={} tls={tls_mode}",
                cfg.signing_key_id,
                verifying_key_hex(&cfg)
            );
            ExitCode::SUCCESS
        }
        "pubkey" => {
            let path = match parse_config_arg(&mut args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (_, cfg) = match load_gateway_config(&path) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!("{} {}", cfg.signing_key_id, verifying_key_hex(&cfg));
            ExitCode::SUCCESS
        }
        "canary-once" => {
            let path = match parse_config_arg(&mut args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (_, cfg, canary) = match load_gateway_runtime(&path) {
                Ok(triple) => triple,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(sched) = canary else {
                eprintln!("error: config does not define a 'canary' block");
                return ExitCode::FAILURE;
            };
            if cfg.fallback_upstreams.is_empty() {
                let record = run_canary_probe_once(&cfg, &sched).await;
                match serde_json::to_string_pretty(&record) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("error: serialize canary record: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                if record.verdict == CanaryProbeVerdict::Healthy {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            } else {
                let records = run_canary_probes_all(&cfg, &sched).await;
                match serde_json::to_string_pretty(&records) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("error: serialize canary records: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                if records
                    .iter()
                    .all(|r| r.verdict == CanaryProbeVerdict::Healthy)
                {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
        }
        "keygen" => {
            let mut out_path: Option<PathBuf> = None;
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--out" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --out requires a path");
                            return ExitCode::FAILURE;
                        };
                        out_path = Some(PathBuf::from(raw));
                    }
                    "--force" => force = true,
                    other => {
                        eprintln!("error: unknown argument '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let Some(out) = out_path else {
                eprintln!("error: --out is required");
                return ExitCode::FAILURE;
            };
            match generate_signing_key_file(&out, force) {
                Ok(pubkey) => {
                    println!("generated signing key at {} pubkey={pubkey}", out.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "tenant-keygen" => {
            let mut out_path: Option<PathBuf> = None;
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--out" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --out requires a path");
                            return ExitCode::FAILURE;
                        };
                        out_path = Some(PathBuf::from(raw));
                    }
                    "--force" => force = true,
                    other => {
                        eprintln!("error: unknown argument '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let Some(out) = out_path else {
                eprintln!("error: --out is required");
                return ExitCode::FAILURE;
            };
            match generate_tenant_token_file(&out, force) {
                Ok(key_sha256) => {
                    println!(
                        "generated tenant token at {} (0600) key_sha256={key_sha256}",
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("error: unknown command '{other}'");
            ExitCode::FAILURE
        }
    }
}
