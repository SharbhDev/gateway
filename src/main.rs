#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI entrypoint for `srx-gateway` (`SharbhDev/gateway`).

use gateway::config::{load_gateway_config, verifying_key_hex};
use gateway::server::serve_tcp;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

fn print_help() {
    println!("srx-gateway {}", env!("CARGO_PKG_VERSION"));
    println!("Usage:");
    println!("  srx-gateway serve --config <path>");
    println!("  srx-gateway check --config <path>");
    println!("  srx-gateway pubkey --config <path>");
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
            let (listen, cfg) = match load_gateway_config(&path) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let key_id = cfg.signing_key_id.clone();
            let pubkey = verifying_key_hex(&cfg);
            println!("srx-gateway listening on {listen} key_id={key_id} pubkey={pubkey}");
            if let Err(err) = serve_tcp(listen, Arc::new(cfg)).await {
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
            println!(
                "gateway config ok: listen={listen} key_id={} pubkey={}",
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
        other => {
            eprintln!("error: unknown command '{other}'");
            ExitCode::FAILURE
        }
    }
}
