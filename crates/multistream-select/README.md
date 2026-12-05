# minip2p-multistream-select

Sans-IO state machine for the `/multistream/1.0.0` protocol negotiation. `no_std` + `alloc` compatible.

This crate implements the [multistream-select](https://github.com/multiformats/multistream-select) handshake used by libp2p to agree on a protocol for a newly opened stream.

## Features

- Varint-length-prefixed wire format (spec-compliant framing).
- Dialer and listener roles, and a dialer with ordered fallbacks (`MultistreamSelect::dialer_with_fallback`).
- One round trip per negotiation: the dialer sends its header and proposal in one write, as go-libp2p and rust-libp2p do, and still requires the listener's header before its answer.
- Incremental `on_data` handling for chunked/partial input. Bytes received before `start` are buffered and answered once it runs, so nothing goes out ahead of this side's header (up to 4 KiB; more fails the negotiation).
- `MultistreamOutput` events for outbound data, negotiation result, and errors.
- Typed `MultistreamError` with actionable context.
- Zero-copy decoding where possible.

## Wire format

Each message is framed as:

```
<uvarint: length of payload + newline> <payload> <\n>
```

## Usage

Negotiate a protocol between a dialer and listener:

```rust
use minip2p_multistream_select::{MultistreamOutput, MultistreamSelect, MULTISTREAM_PROTOCOL_ID};

// Dialer side
let mut dialer = MultistreamSelect::dialer("/ipfs/ping/1.0.0");
dialer.start(); // queues the multistream header and the proposal, in one write

// Listener side
let mut listener = MultistreamSelect::listener(["/ipfs/ping/1.0.0".to_string()]);
listener.start(); // queues multistream header

// Feed received bytes into each side:
// dialer.on_data(&bytes_from_listener);
// listener.on_data(&bytes_from_dialer);
//
// After every input, drain outputs until `None` and check for MultistreamOutput::Negotiated { protocol }
// to know when negotiation succeeds, or MultistreamOutput::NotAvailable
// if the listener does not support the requested protocol.
// while let Some(output) = dialer.poll_output() {
//     handle(output);
// }
```

A dialer that prefers one protocol and can live with others proposes them in order:

```rust
use minip2p_multistream_select::MultistreamSelect;

let mut dialer = MultistreamSelect::dialer_with_fallback(
    "/minip2p/noise-mlkem768-hfs/1.0.0",
    ["/noise".to_string()],
);
dialer.start(); // header and the first proposal, in one write
// On `na`, the dialer queues `/noise` as OutboundData instead of reporting
// NotAvailable; NotAvailable comes only once every candidate is refused.
```

The first proposal costs no extra round trip; each fallback costs one, so put the protocol most listeners speak first unless the preferred one is worth it. Negotiation ends at the first `Negotiated`: nothing is proposed after a protocol is selected, whatever later happens to it.

## no_std

Disable default features:

```toml
[dependencies]
minip2p-multistream-select = { path = "crates/multistream-select", default-features = false }
```

## Scope

This crate negotiates one protocol per stream. It does not implement `ls`. A dialer built with `dialer` ends at `na`; one built with `dialer_with_fallback` proposes its next candidate on the same stream, and ends at `na` only once none is left. A listener stays open after `na` for the dialer's next proposal, up to 16 rejected proposals per stream (`MultistreamSelect::listener_with_max_rejected` sets another limit); the next one fails the negotiation. The spec sets no limit; this one bounds the work a peer can cause before a protocol is agreed. Unlike rust-libp2p's `V1Lazy`, it does not send application data before the protocol is confirmed. Concrete transport integration (feeding stream bytes in, sending outbound data out) is the caller's responsibility.
