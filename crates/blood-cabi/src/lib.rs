//! C ABI over the std [`Endpoint`](minip2p::Endpoint) for the Blood binding.
//!
//! A validation spike for Linux and macOS: QUIC on loopback and one protocol, `/echo/1`.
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
