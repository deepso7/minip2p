# minip2p-blood-cabi

C ABI over the std `minip2p::Endpoint` for the experimental [Blood binding](../../bindings/blood/ABI.md). Not published. Linux and macOS only: on other platforms the library exports nothing.

It is experimental. An endpoint listens on one QUIC address and speaks one protocol: `mp_open` uses loopback, a fresh key and `/echo/1`, and `mp_open_with` takes all three from the caller. The caller owns the event loop. It waits on the endpoint's epoll or kqueue descriptor (`mp_fd`) with a timeout (`mp_deadline_ms`), and takes events in packed batches (`mp_poll_batch`). `bindings/blood/ABI.md` is the contract.

- Handles are never-reused keys into a table of at most 64 endpoints, so a stale handle is an error and not a dangling pointer.
- A panic never crosses the boundary: it becomes an error code and leaves that handle good only for `mp_close`.
- All unsafe code is in `src/abi.rs`: the exported symbols and the conversion of caller pointers to slices. `scripts/check-invariants.ts` checks its exact count.

```bash
cargo build --release -p minip2p-blood-cabi # target/release/libminip2p_blood_cabi.a
```
