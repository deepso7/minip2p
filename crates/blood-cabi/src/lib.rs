//! C ABI over the std [`Endpoint`](minip2p::Endpoint) for the Blood binding.
//!
//! A Linux validation spike: QUIC on loopback and one protocol, `/echo/1`.
//! The contract is `bindings/blood/ABI.md`. `abi` holds the exported
//! symbols and all of the crate's unsafe code; `host` holds the handle
//! table, panic containment and drive logic, in safe Rust.

#[cfg(target_os = "linux")]
mod abi;
#[cfg(target_os = "linux")]
mod batch;
#[cfg(target_os = "linux")]
mod host;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests;
