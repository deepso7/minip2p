# minip2p-circuit

`minip2p-circuit` turns an already-negotiated relay bridge stream into a regular minip2p `Transport` connection. It is fully Sans-I/O: the upgrade runs in a [`minip2p-secure-mux`](../secure-mux) session driven over the bridge, while the wrapped transport remains responsible for actual I/O. This crate contributes the bridge plumbing on top of that session: circuit identifiers, bridge lifecycle, and arbitration against direct connections.

The wrapper assigns circuit connections IDs in the `CIRCUIT` namespace, leaving wrapped transport IDs unchanged. Callers adopt HOP/STOP bridge streams with `CircuitTransport::adopt_bridge` and then use the ordinary `Transport` API.

The circuit consumes its bridge's bytes as its own session takes them and acknowledges them on the bridge at once; end-to-end receive credit is the circuit's own Yamux session's to give, so a reader on a circuit stream that never acknowledges stalls the far sender exactly as it would over TCP (ADR 0012). A circuit that ends while its streams still hold delivered, unacknowledged bytes stays an unsettled connection: `ack_stream` and `reset_stream` still settle those streams after `Closed`, and `CircuitTransport::circuit_slots` counts it, alongside active circuits, until they do. Hosts admit new circuits against that count (the NAT agent's `max_circuits`).

## Limits

`CircuitTransport::with_limits` takes `CircuitLimits` (the circuits' `YamuxConfig` and post-quantum policy) and rejects limits that break Yamux's invariants, or a post-quantum policy it cannot enforce, with `InvalidLimit`; `CircuitTransport::new` and `new_os` use `CircuitLimits::default()` and cannot fail. Received data is bounded by the host's `max_circuits` slots and, per circuit, Yamux's `max_streams` active or unsettled streams with `receive_window` unacknowledged bytes each (ADR 0022). An inbound stream past the cap is reset. Local `open_stream` calls receive IDs immediately and wait FIFO beyond the cap; `StreamOpened` is emitted only when the session pulls the SYN for writing to the bridge. Waiting streams return `Full` on writes without consuming send room; FIN may queue while waiting, and cancelling a queued open sends nothing to the peer. The pending-open queue is unbounded and local-caller-only, so a remote peer cannot enqueue it for DoS. These are also the semantics of the binding's `limits.circuit.maxStreams`. An `unsent_prefix` longer than one Noise message is `AdoptError::PrefixTooLong`.

`CircuitLimits::pq_kex` and `CircuitLimits::pq_auth` choose each relayed circuit's end-to-end Noise handshake, in both directions (see `minip2p-secure-mux`'s README). With this crate's `pq` feature (off by default; `minip2p-rs` enables it) the default `PqKexPolicy::Prefer` offers the hybrid post-quantum `/minip2p/noise-mlkem768-hfs/1.0.0` before `/noise`: one extra round trip when the far end only speaks `/noise`, none for the responder. `Classical` offers only `/noise` and `Require` only the hybrid protocol; `PqAuthPolicy::Require` refuses a far end with a classical identity before `Connected`. These govern relayed circuits only: the wrapped transport's own direct connections pass through unchanged, under that transport's policy. So circuits relayed over a browser's WebTransport connection negotiate `XXhfs` even though WebTransport's own `?type=noise` handshake stays classical. `with_limits` reports an unenforceable pair as `InvalidLimit { field: "pq_kex" | "pq_auth", .. }`, including `Require` in a build without `pq`.

A full bridge is backpressure, not a fault (ADR 0012). When the wrapped transport answers a bridge write with `Full`, the circuit keeps that one unsent tail and stops pulling from its session until the bridge's `StreamWritable`; stream writes on the circuit then fill its Yamux send caps and return `TransportError::Full` themselves. Closing a circuit whose bridge is Full reports `Closed` at once but keeps the bridge: it sends the held tail and the session's `GoAway` on the bridge's `StreamWritable`, then half-closes the bridge, and `has_pending_writes` stays `true` until it has. Only a failed session or bridge resets it.

Fresh Noise key material (the X25519 secrets and a 64-byte ML-KEM seed per circuit) comes from a [`minip2p_core::platform::EntropySource`](../core/README.md#platform-contracts) — the one entropy seam every minip2p transport draws from, so a single adapter over a board's RNG serves a `CircuitTransport` and a `TcpTransport` at once. Default features add `CircuitTransport::new_os`, which uses `minip2p_core::platform::StdEntropy`. Disable default features for `no_std + alloc` and pass an `EntropySource` explicitly.

A custom source must fill the whole output with cryptographically unpredictable bytes. If its backend fails, return an `EntropyError` rather than substitute predictable bytes:

```rust,ignore
use minip2p_core::platform::{EntropyError, EntropySource};

struct PlatformEntropy;

impl EntropySource for PlatformEntropy {
    fn fill_bytes(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        platform_rng_fill(output)
            .map_err(|_| EntropyError::failed("platform RNG unavailable"))
    }
}
```
