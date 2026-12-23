#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI entrypoint for `srx-gateway` (`SharbhDev/gateway`).

use ed25519_dalek::SigningKey;
use gateway::billing::{MeteredLedger, PackCaps, PackLedger};
use gateway::canary::HostHealthRegistry;
use gateway::privacy::{TenantRegistry, UpstreamKeyShards};
use gateway::server::{GatewayConfig, serve_tcp};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use zeroize::Zeroizing;

fn print_help() {
    println!("srx-gateway {}", env!("CARGO_PKG_VERSION"));
    println!("Usage: srx-gateway [--listen ADDR] [--upstream URL] [--provider NAME]");
    println!("Default listen: 127.0.0.1:8787");
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut listen: SocketAddr = match "127.0.0.1:8787".parse() {
        Ok(a) => a,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut upstream = "https://router.huggingface.co".to_owned();
    let mut provider = "hf-inference".to_owned();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--listen" => {
                let Some(raw) = args.next() else {
                    eprintln!("error: --listen requires an address");
                    return ExitCode::FAILURE;
                };
                listen = match raw.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("error: invalid --listen address '{raw}': {e}");
                        return ExitCode::FAILURE;
                    }
                };
            }
            "--upstream" => {
                let Some(raw) = args.next() else {
                    eprintln!("error: --upstream requires a URL");
                    return ExitCode::FAILURE;
                };
                upstream = raw;
            }
            "--provider" => {
                let Some(raw) = args.next() else {
                    eprintln!("error: --provider requires a name");
                    return ExitCode::FAILURE;
                };
                provider = raw;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let cfg = Arc::new(GatewayConfig {
        upstream_base_url: upstream,
        upstream_provider: provider,
        signing_key_id: "gw-ephemeral-1".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x42u8; 32]),
        hmac_secret: Zeroizing::new(b"replace-via-env-in-production".to_vec()),
        tenants: TenantRegistry::new(),
        key_shards: UpstreamKeyShards::new(),
        metered: MeteredLedger::new(),
        pack: PackLedger::new(PackCaps::default()),
        health: HostHealthRegistry::new(),
        in_price_per_mtok_micros: 300_000,
        out_price_per_mtok_micros: 1_200_000,
    });

    if let Err(err) = serve_tcp(listen, cfg).await {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
