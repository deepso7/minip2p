//! C ABI over the std [`Endpoint`](minip2p::Endpoint) for the Blood binding.
//!
//! Linux and macOS only, and experimental: one QUIC listener and one protocol for each
//! endpoint.
//! The contract is `bindings/blood/ABI.md`. `abi` holds the exported
//! symbols and all of the crate's unsafe code; `host` holds the handle
//! table, panic containment and drive logic, in safe Rust.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod abi;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod batch;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod host;
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tests;
