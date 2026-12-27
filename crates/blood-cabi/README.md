# minip2p-blood-cabi

C ABI over `minip2p::Endpoint` for the experimental [Blood binding](../../bindings/blood/ABI.md). Not published. Linux and macOS only: on other platforms the library exports nothing.

It is experimental. There are three ways to open an endpoint:

- `mp_open`: QUIC on loopback, a fresh key and the protocol `/echo/1`.
- `mp_open_with`: one QUIC address, key and protocol from the caller.
- `mp_open_config`: a list of settings, for several addresses and protocols, TCP, WebTransport, limits, Gossipsub, discovery, mDNS, relays, hole punching and the relay server. With an interface address such as `10.0.0.1/24` among them, the endpoint is portable: it has no sockets, and the caller moves its IP packets and sets its clock.

The caller owns the event loop. It waits on the endpoint's epoll or kqueue descriptor (`mp_fd`) with a timeout (`mp_deadline_ms`), and takes events in packed batches (`mp_poll_batch`). A portable endpoint has no descriptor. `mp_call` runs the operations that have no function of their own. `bindings/blood/ABI.md` is the contract.

- Handles are never-reused keys into a table of at most 64 endpoints, so a stale handle is an error and not a dangling pointer.
- A panic never crosses the boundary: it becomes an error code and leaves that handle good only for `mp_close`.
- Calls are safe from any thread, one at a time per handle. A portable endpoint works only on the thread that opened it, and ends with it.
- Each feature is one module, which plugs its settings, operations and events into `src/lane.rs`.
- All unsafe code is in `src/abi.rs`: the exported symbols and the conversion of caller pointers to slices. `scripts/check-invariants.ts` checks its exact count.

```bash
cargo build --release -p minip2p-blood-cabi # target/release/libminip2p_blood_cabi.a
```
