//! C ABI over the std [`Endpoint`](minip2p::Endpoint) for the Blood binding.
//!
//! Linux and macOS only, and experimental.
//! The contract is `bindings/blood/ABI.md`. `abi` holds the exported
//! symbols and all of the crate's unsafe code; `host` holds the handle
//! table, panic containment and drive logic, in safe Rust. `lane` is what
//! the feature modules plug their settings, operations and events into.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod abi;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod batch;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod discovery;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod driver_error;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod host;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lane;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod nat;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod portable;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pubsub;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod relay_server;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod transport;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod wire;

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tests;
