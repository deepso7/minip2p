# minip2p-pq-aws-lc-interop

Interop checks for `minip2p-quic`'s pure-Rust `X25519MLKEM768` (RFC 10024) key exchange against independent implementations. It is a separate Cargo package, excluded from the workspace like `fuzz/`, so `aws-lc-rs` never reaches the workspace's `Cargo.lock`.

- `tests/aws_lc.rs`: rustls with the AWS-LC provider. In-memory TLS 1.3 in both directions (both ends must agree on the group and on exporter output), and real QUIC both ways between a `QuicTransport` with `PqKexPolicy::Require` and a quinn-proto peer offering only AWS-LC's `X25519MLKEM768`.
- `tests/quic_go.rs` with `go/`: quic-go v0.64.1 (Go `crypto/tls`, `CurvePreferences` limited to `X25519MLKEM768`) dialing a `Require` WebTransport listener over `h3`, and a `Require` dialer reaching a quic-go `libp2p` listener. Both report the group Go negotiated. They are ignored by default because they need Go 1.26+ and fetch the quic-go module on first run.

```sh
cargo test --manifest-path interop/pq-aws-lc/Cargo.toml
cargo test --manifest-path interop/pq-aws-lc/Cargo.toml --test quic_go -- --ignored
```
