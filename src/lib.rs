#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust `MIT` blind-streaming inference router for Sharbh (`ADR-0014`).

pub mod attestation;
pub mod billing;
pub mod canary;
pub mod privacy;
pub mod server;
