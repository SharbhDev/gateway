#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust `Apache-2.0` blind-streaming inference router for Sharbh (`ADR-0014`).

pub mod attestation;
pub mod billing;
pub mod billing_writer;
pub mod canary;
pub mod config;
pub mod metrics;
pub mod privacy;
pub mod server;
