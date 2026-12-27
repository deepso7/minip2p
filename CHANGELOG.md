# Changelog

Breaking changes and their migrations. Release notes for each tag are generated on GitHub.

## Unreleased

### mDNS on Linux finds every peer on the link

Peers on the same link were often never discovered, because newer Linux kernels could deliver their packets to the wrong interface's socket. Each interface now has its own socket that only gets that interface's packets. minip2p also no longer takes unicast packets for UDP port 5353 away from other mDNS programs on the host, such as Avahi. Nothing needs to change in your code.

With `MdnsConfig::enable_ipv6`, which is off by default, Linux nodes now send IPv6 mDNS packets from their link-local address, and every node accepts such packets. v0.18 nodes ignore them, so on a link with only IPv6 a v0.18 node won't discover a newer Linux node. Upgrade both sides. Discovery over IPv4 works between the two versions.

### One failing interface no longer stops mDNS on the others

An interface that is down but still has an address used to stop mDNS everywhere until it came up. Now the other interfaces keep working, and discovery restarts on the failing one when it works again. Retries start after `MDNS_FAILURE_RETRY` (100 ms) and slow down to `interface_refresh_ms`. Each interface also has its own query schedule now, so an answer on one no longer slows the search on another.

`MdnsFailed` is now reported for each failing interface, so you can get several before one `MdnsRecovered`, which means that nothing is failing any more. An interface whose mDNS sockets can't be opened no longer makes `bind` fail with `BindError::MdnsSocket`; it is an `MdnsFailed` that is retried. The TypeScript and Blood events change in the same way.

If you implement `MdnsIo`, name the interface in `MdnsError::Io` for a failed `send` or `receive`, or the failure still stops them all. After a `receive` error the driver calls `receive` again in the same tick. The new `setup_errors` method has a default. If you drive `MdnsAgent` yourself, `next_deadline` is now `None` while it has no interfaces, so keep a timer of your own for looking for them.

### Choose the network interfaces mDNS uses

mDNS runs on every network interface, whatever addresses you listen on. To limit it, set the new `MdnsConfig::interfaces` to local IP addresses, such as `Some(vec!["192.168.1.5".parse()?])`. mDNS then sends and listens only on interfaces that hold one of them. That also covers goodbyes and interfaces that appear later. The Blood `MdnsConfig` has the same field, as a list of strings. An empty list, or an address that can't belong to one interface, is an error when the endpoint opens.

mDNS never falls back to another interface. If no interface has a selected address, you get an `MdnsFailed` with the new `MdnsError::SelectedAddressUnavailable`, and mDNS starts there when the address is back. So if DHCP gives the machine a different address, mDNS is silent on that interface until the selected address returns.

`None` is the default and works as before. If you build `MdnsConfig` without `..Default::default()`, add `interfaces: None`. A `match` on every `MdnsError` or `MdnsConfigError` needs the new variants. The TypeScript SDKs don't have this setting.

### Blood endpoints with TCP, Gossipsub, discovery, relays, hole punching or no sockets

`Endpoint.open_config(Config)` in the Blood binding opens an endpoint with any number of listen addresses and protocols, over QUIC, WebTransport and TCP, and with limits for each. `Config` also turns on Gossipsub, signed discovery beacons, mDNS, relays with hole punching, AutoNAT, and a relay server that can join a mesh. Read the new events with `Batch.all_events()`; `Batch.events()` skips them. When settings can't work, `ConfigError` says why.

`Endpoint` also gains `connect_any`, `connect_peer`, `cancel_connect`, `ping`, `send_queued`, `add_protocol`, and lookups of peers and connections. Typed events say why a dial, connection or stream ended. `close_within` waits for the peers to be told, where `close` doesn't. `Config` takes post-quantum identities and policies.

`PortableEndpoint` runs TCP over IP packets and a clock that the caller moves, for simulations and userspace networks. It works only on the thread that opened it, and needs `provide { minip2p.PortableNative, minip2p.Native }`.

`Endpoint.open()` and `Endpoint.open_with()` work as before. Nothing existing changes.

### `NatEvent::InboundDirectUpgrade` when the circuit closes before the punch arrives

The peer that dials through a relay closes the circuit once its hole punch lands. When that close reached the other peer before the punched connection did, that peer never reported `NatEvent::InboundDirectUpgrade`. In Rust it now does, if the punched connection is the peer's next one and arrives within the punch's time limit. The event follows a `ConnectionClosed` for the circuit and a `ConnectionEstablished` for the punched connection instead of one `ConnectionReplaced`, so `old_conn_id` may name a connection already reported closed. Nothing needs to change unless your code expects that id to be open.

The TypeScript SDKs emit `inboundDirectUpgrade` in this case too, but can still leave it out when the circuit opens and closes before your code receives any of its events, since your code never saw that connection.

### Blood binding and `AsRawFd` on macOS

The Blood package now also runs on macOS 15 or later on Apple silicon, from the same version tag as Linux. Its Linux library moved from `lib/` to `lib/linux-x86_64/`; `blood pkg add` needs no change. `Endpoint` and `minip2p_transport::SharedPoll` implement `AsRawFd` on macOS too, where the descriptor is a kqueue.

### Install the experimental Blood binding as a package

Releases now also publish the [Blood](https://github.com/anomalyco/blood) binding, with its native library prebuilt, as a version tag in [deepso7/minip2p-blood](https://github.com/deepso7/minip2p-blood). Add it with `blood pkg add github:deepso7/minip2p-blood@v0.17.0 --name minip2p --allow-ffi`. It supports Linux x86-64 with glibc only, and endpoints can only listen on loopback and speak `/echo/1`. Nothing existing changes.

### Blood endpoints with their own identity, address and protocol

`Endpoint.open_with(seed, listen, protocol)` in the Blood binding takes a lasting Ed25519 seed, a QUIC listen address and a protocol, so Blood programs can connect machines and keep their peer id across restarts. `peer_id` names the verified peer of a connection, `finish` ends one direction of a stream, `reset` and `disconnect` give up a stream or a connection, and `has_pending` tells whether anything is still being sent. Nothing existing changes.

### Send borrowed bytes without copying what is not accepted

`Endpoint::try_send_slice(stream, &[u8])` is `try_send_stream` for borrowed bytes: it returns how many the stream accepted, and over QUIC copies only those. `Transport::send_slice` and `SwarmCore::send_slice` carry it down. The transport method has a default that copies into `send_stream`, so existing transports keep working; one that wraps another transport should forward it. Nothing existing changes.

### Drive a std endpoint from another event loop

On Linux, `Endpoint` and `minip2p_transport::SharedPoll` implement `AsRawFd`: the descriptor is the endpoint's one epoll set, readable while input waits to be collected. With the new `Endpoint::poll_timeout()`, which says how long the host may sleep before the next `poll()`, a foreign event loop can drive an endpoint without blocking in `wait`. Nothing existing changes.

### A close mid-transfer is no longer held back

A QUIC connection that closed while stream data was still queued (by `close`, a dropped endpoint, or a peer's protocol error) could send no `CONNECTION_CLOSE`: quinn-proto 0.11 holds it back behind a full congestion window or the pacer ([quinn#2785](https://github.com/quinn-rs/quinn/issues/2785)). The peer then waited out its idle timeout (30 s by default). `minip2p-quic` now lifts both limits when a connection closes, whichever `CongestionController` it runs. The close itself stays best effort: UDP can still lose it.

### One endpoint-wide post-quantum policy, hybrid keys in the bindings and the relay CLI

`EndpointBuilder::pq_kex_policy(PqKexPolicy)` and `pq_auth_policy(PqAuthPolicy)` set the post-quantum policy for every transport an endpoint runs (QUIC, TCP, relayed circuits, the relay-mesh backbone) and for Gossipsub. The defaults (`Prefer`, `Prefer`) keep full libp2p interop. `(Require, Require)` makes every peer prove a live post-quantum identity before it connects and every Gossipsub author be post-quantum (a classical author's message is dropped even when a hybrid peer forwards it); a std endpoint without an explicit `identity` then generates a hybrid one. Every combination the transports could not enforce fails the build before any socket binds or mDNS socket opens: `PqAuthPolicy::Require` without `PqKexPolicy::Require`, a `Require` without the `pq` feature, or `PqAuthPolicy::Require` with an explicit Ed25519 identity (the new `EndpointOptionsError::PqPolicy` / `PortableBuildError::PqPolicy`), a `/webtransport` listen address (`EndpointOptionsError::PqAuthWebTransport`), Gossipsub's `allow_unsigned` (`BindError::Gossipsub`), or a classical relay-mesh backbone identity (`EndpointOptionsError::RelayMeshClassicalIdentity`). `PqKexPolicy::Require` alone still serves `/webtransport`, to browsers that negotiate `X25519MLKEM768`.

- **`TcpConfig` and `CircuitLimits` policy fields now follow the endpoint's**, field by field: left at `Prefer` they inherit the endpoint's value, and any other value must equal it, or the build fails with `InvalidLimit` naming the field (`TcpConfig::pq_kex`, `CircuitLimits::pq_auth`, …). Move a per-transport `Require` or `Classical` to `EndpointBuilder::pq_kex_policy` / `pq_auth_policy`. `GossipsubConfig::require_pq_auth` follows `pq_auth_policy` the same way: setting it to `true` when endpoint authentication is `Prefer` is a build error (under `Require` an explicit `true` is accepted); use `pq_auth_policy(PqAuthPolicy::Require)`.
- **`PortableEndpointBuilder::build` and `build_with_circuits` refuse any non-`Prefer` policy** (`PortableBuildError::PqPolicyUnenforceable`): the endpoint cannot prove a caller-supplied transport enforces `Require` or `Classical`, and a `CircuitTransport` passes its inner transport's direct connections through unchanged. The smoltcp builder, which builds its transports itself, accepts them. `minip2p-rs` re-exports `PqPolicyError`.
- **Binding secret keys are canonical libp2p `PrivateKey` protobufs.** `generateSecretKey` / `generate_secret_key` return a 68-byte Ed25519 protobuf, the new `generateHybridSecretKey` / `generate_hybrid_secret_key` a 70-byte hybrid one, and every constructor and `peerIdFromSecretKey` take that form; a bare 32-byte seed is now `InvalidKey` (wrap a seed you already hold with `minip2p_ffi_core::secret_key_from_seed`, or as `[0x08, 0x01, 0x12, 0x20, ...seed]`). `EndpointConfig` gains `pq_kex_policy` / `pq_auth_policy` (`pqKexPolicy: "prefer" | "require" | "classical"`, `pqAuthPolicy: "prefer" | "require"` in TypeScript, absent meaning `"prefer"`), mirrored by the new `PqKexPolicy` / `PqAuthPolicy` UniFFI enums. `@minip2p/web` accepts `"prefer"` only, refusing `"require"` and `"classical"`: the browser can neither force nor attest its WebTransport key exchange or certificates. Struct literals of `EndpointConfig` need the two new fields.
- **Example and relay key files hold the canonical protobuf in hex**: 136 characters for Ed25519, 140 for hybrid, plus a newline (0600). Existing 64-character Ed25519 seed files still load as the same identity (`service install --import-key` installs them in the new form); new files are always written in it. `minip2p_example_common::load_keypair` takes a third argument, `hybrid`, and returns a `Keypair`; an existing key of the other type is refused, never replaced.
- **`minip2p-relay` gains `--pq-kex-policy`, `--pq-auth-policy` and `--hybrid-identity`** (`pq_kex_policy`, `pq_auth_policy` and `hybrid_identity` in `relay.toml`, written there by the same `service install` flags), for both the public and backbone keys. `service install` now checks the policy, `[webtransport]`, and the type of an imported key and of any `identity.key` or `mesh.key` already installed before it creates the service user or touches a file.

### Hybrid post-quantum Noise (`XXhfs`) on TCP and relayed circuits

With the `pq` feature, `minip2p-secure-mux` adds `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` (`noise_hfs_spec` rev 1, pure-Rust ML-KEM-768), negotiated as `/minip2p/noise-mlkem768-hfs/1.0.0` (`noise::NOISE_PQ_PROTOCOL_ID`). It keeps XX's three messages: 1,216 bytes, then 1,200 bytes plus the payload, then 64 plus the payload (about 6.6 KB and 5.5 KB between composite identities). On it, identity signatures cover the handshake hash and a role label (`"minip2p-noise-hfs-v1:responder:"` / `"...:initiator:"`), so a payload replayed from another session or reflected from the other role fails; classical `/noise` is unchanged. TCP connections and relayed circuits offer it first by default (`PqKexPolicy::Prefer`), so **a `Prefer` TCP or circuit dialer pays one extra round trip (`na`, then `/noise`) against a peer that only speaks `/noise`**, which includes every other libp2p implementation; responders pay none, and `PqKexPolicy::Classical` offers only `/noise`. A selected `XXhfs` handshake that fails never falls back to `/noise`. WebTransport's `?type=noise` handshake stays classical XX, while circuits relayed over it negotiate `XXhfs`. `pq` stays off by default on `minip2p-secure-mux`, `minip2p-tcp` and `minip2p-circuit` (`minip2p-rs`'s `pq` enables all three); builds without it pull in no ML-KEM.

- **`SecureMuxSession::new` returns `Result<Self, SessionConfigError>`** and `SessionConfig` gains `kem_seed: Zeroizing<[u8; 64]>`, `pq_kex: PqKexPolicy` and `pq_auth: PqAuthPolicy`. Draw the seed from the same entropy source as the X25519 secrets for sessions that can negotiate `XXhfs` (`pq_kex != PqKexPolicy::Classical` with the `pq` feature; classical-only sessions ignore it); use `PqKexPolicy::default()` and `PqAuthPolicy::default()` to keep today's behavior (plus `XXhfs` in `pq` builds). `new` refuses a pair `minip2p_core::validate_pq_policy` rejects. `minip2p-secure-mux` re-exports `PqKexPolicy`, `PqAuthPolicy` and `Zeroizing`.
- **`NoiseSession::new` returns `Result<Self, NoiseError>`** and `NoiseConfig` gains `variant: NoiseVariant` (`Xx`, or `XxHfsMlKem768` with `pq`), `kem_seed` (ignored by `Xx`) and `pq_auth`; `new` validates `pq_auth` against the variant, identity and build via `minip2p_core::validate_pq_policy`. `NoiseError` gains `InvalidKemKey`, `ClassicalRemoteIdentity` and `PqPolicy`, and `NoiseRole::peer` is new. Exhaustive matches on `NoiseError` need the new arms.
- **`TcpConfig` and `CircuitLimits` gain `pq_kex` and `pq_auth`** (`Prefer`, `Prefer` by default; `CircuitLimits`' govern relayed circuits only). `TcpTransport::with_config` and `CircuitTransport::with_limits` refuse a pair they cannot enforce with `InvalidLimit { field: "pq_kex" | "pq_auth", .. }`, including `Require` without the crate's `pq` feature; `TcpTransport::new`, `CircuitTransport::new` and `new_os` stay infallible. `minip2p_transport::InvalidLimit` implements `From<PqPolicyError>`, and `AdoptError` gains `SessionConfig`. Struct literals of `TcpConfig` or `CircuitLimits` need `..Default::default()` or the new fields.
- **The std and smoltcp endpoint builders preflight** a user-supplied `tcp_config` / `circuit_limits` policy against the identity before binding any socket or opening any mDNS socket, failing with `InvalidLimit` naming `TcpConfig::pq_kex`, `CircuitLimits::pq_auth` and so on. `minip2p-rs` re-exports `PqKexPolicy`, `PqAuthPolicy` and, with `pq`, `HybridKeypair`.
- **`MultistreamSelect::dialer_with_fallback(first, fallbacks)`** proposes `first` with the header and each fallback after an `na`, reporting `NotAvailable` only once every candidate is refused.

### ML-DSA-65 TLS certificates and `pq_auth` on QUIC

With the `pq` feature, a QUIC node with a composite identity also serves a libp2p TLS certificate whose own key is a throwaway ML-DSA-65 key (RFC 9881), to any peer that lists the `mldsa65` signature scheme (`0x0905`), which every `pq` build now lists first; everyone else still gets the ECDSA P-256 certificate. Ed25519 nodes still serve only P-256 (0 extra RTTs with classical peers and full external libp2p interop), while in `pq` builds they advertise `mldsa65` first so hybrid `Prefer` peers present ML-DSA-65 certificates. The live CertificateVerify on an ML-DSA-65 certificate is a single, pure ML-DSA-65 signature by that throwaway key, while the key's binding to the peer identity stays the RFC 10073 composite signature in the libp2p extension. The new `QuicNodeConfig::pq_auth` (`PqAuthPolicy::Prefer` by default, re-exported from `minip2p-quic`) set to `Require` serves and accepts only ML-DSA-65 certificates carrying composite identities; `QuicTransport::bind` refuses it before binding a socket without `PqKexPolicy::Require`, the `minip2p-quic/pq` feature or a composite identity (`QuicBindError::PqPolicy`), or with a `/webtransport` address (`QuicBindError::InvalidAddress`). Two hybrid nodes send about 14 KB more each way and take one more round trip to connect. With `pq`, QUIC buffers 64 KiB of out-of-order CRYPTO data, and a node with a composite identity starts CUBIC and NewReno at a 36,000-byte initial congestion window (keeping BBR's larger 240,000-byte default): quinn-proto otherwise deadlocks until the idle timeout when the head of that node's large first flight is lost.

- **`minip2p_tls::verify_libp2p_certificate` returns `VerifiedCertificate { peer_id, cert_is_pq, identity_is_pq }`** instead of a `PeerId`: read `.peer_id`. It also requires the outer `signatureAlgorithm` to equal the TBSCertificate's `signature` field in full (parameters included), and with `pq` accepts RFC 9881 ML-DSA-65 certificates in exactly one shape (absent parameters, octet-aligned 1,952-byte key and 3,309-byte signature); without `pq` they are `TlsError::UnsupportedSignatureAlgorithm`.
- **New in `minip2p-tls` with `pq`:** `generate_mldsa65_certificate_with_rng` (and the `std` wrapper `generate_mldsa65_certificate`), returning the certificate and its key's FIPS 204 seed in a `Zeroizing` buffer, and `verify_mldsa65_signature` for an `mldsa65` CertificateVerify. `minip2p-tls/pq` now also enables `ml-dsa`, and `minip2p-quic/pq` enables `minip2p-identity/pq` and `minip2p-tls/pq`.

### Hybrid post-quantum host identities (RFC 10073 `ML-DSA-65 + Ed25519`)

With the `pq` feature, `minip2p-identity` adds `Keypair::HybridEd25519MlDsa65(HybridKeypair)`, an RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite key (pure-Rust `ml-dsa`): 1,984-byte public keys and 3,373-byte signatures, each ML-DSA-65 first, both components signing the domain-separated `M'`, and a signature verifying only when both halves do. Its `KeyType::HybridEd25519MlDsa65` is the private-use value `0x5051`, which decodes in every build and fails verification as an unsupported key type without `pq`. Its peer ID hashes the key (SHA-256), so it is not inline. `pq` is off by default on `minip2p-identity`, `minip2p-tls`, `minip2p-secure-mux`, `minip2p-pubsub`, `minip2p-relay-server` and `minip2p-webtransport`, and forwarded by the `pq` feature that `minip2p-rs`, `minip2p-ffi-core`, `minip2p-web` and the examples enable by default; builds without it pull in no ML-DSA.

- **New `Keypair` API:** `Keypair::generate_hybrid()` (`std` + `pq`), `HybridKeypair::from_seed_bytes([u8; 64])` / `generate()` / `generate_with_rng`, and `Keypair::sign_with_rng` for hedged ML-DSA signing (`Keypair::sign` stays deterministic). `Keypair::is_pq` and `PublicKey::is_pq` are `true` for composite keys, and `PublicKey::expected_signature_len` is `Some(3373)`.
- **Canonical private-key encoding:** `Keypair::to_protobuf_bytes()` emits a libp2p `PrivateKey` protobuf (Ed25519: the standard 64-byte `seed || public_key`, 68 bytes in all; composite: the 64-byte `ml_dsa_65_seed || ed25519_seed`, 70 bytes) and `Keypair::from_protobuf_bytes` decodes one strictly (an Ed25519 key's public half must match its seed; a bare 32-byte Ed25519 seed is also accepted), failing with the new `SecretKeyError`. Raw 32-byte seed files and binding secrets are unchanged for now.
- **`VerifyError` is `#[non_exhaustive]`** and gains `InvalidPublicKeyLength { expected, actual }`.
- **Gossipsub:** a publisher whose peer ID does not inline its key sends it in field 6 `key`, and the 64 KiB RPC limit counts it (a composite publisher's message carries about 5.4 KB more). `RawMessage::verify` takes a second argument, `require_pq_auth`, set from the new `GossipsubConfig::require_pq_auth` (default `false`): when set, unsigned messages are refused and the original author's key must be post-quantum, whoever forwarded the message (the new `MessageVerifyError::ClassicalAuthor`). `GossipsubConfig::validate` rejects it combined with `allow_unsigned`. Pass `false` to keep today's behavior: `message.verify(allow_unsigned)` becomes `message.verify(allow_unsigned, false)`.
- **TLS and WebTransport:** libp2p TLS certificates (still ECDSA P-256) can carry a composite host key. A composite host's WebTransport certificate keys derive from `SHA-256("minip2p-webtransport-ikm" || ml_dsa_65_seed || ed25519_seed)`; Ed25519 certhashes are byte-for-byte unchanged.

### Host identities are a `Keypair`

Every layer now carries the host identity as `minip2p_identity::Keypair` (re-exported by `minip2p`), a `#[non_exhaustive]` enum over key types whose only variant today is `Keypair::Ed25519`, so later key types need no API change. Wire formats, signatures, peer IDs, WebTransport certificates and the 32-byte secret files and binding secrets are unchanged.

- **Constructors that take an identity accept `impl Into<Keypair>`**, so an `Ed25519Keypair` still works as is: `EndpointBuilder::identity`, `RelayMeshConfig::new`, `QuicNodeConfig::new`, `TcpTransport::new`/`with_config`, `CircuitTransport::new`/`with_limits`/`new_os`, `WebTransportClient::new`/`with_limits` and `GossipsubAgent::new`.
- **Functions and fields that borrow or store one take `Keypair`**: `PortableEndpointBuilder::new(&Keypair, ..)`, `SwarmBuilder::new(&Keypair)`, `minip2p_tls::generate_certificate*` and `webtransport_certificate`, `SessionConfig::identity`, `NoiseConfig::identity`, `RelayMeshConfig::identity`, `minip2p_web::Host::new`'s transport factory (`FnOnce(&Keypair)`) and `minip2p_ffi_core::keypair_from_bytes`. Wrap an `Ed25519Keypair` with `Keypair::from(key)` or `key.into()`.
- **`Keypair::sign` returns `Result<Vec<u8>, SignError>`** and is deterministic. Signing callers propagate it: `RawMessage::build_signed` returns `Result<RawMessage, SignError>` and a failed publish is the new `PublishError::Signing`; `sign_member_proof` returns `Result<Vec<u8>, SignError>` and `MeshConfig::new` returns `Result<MeshConfig, SignError>` (the std builder reports it as the new `BindError::Signing`); Noise reports `NoiseError::SigningFailed` and certificate generation `TlsError::CertificateGeneration`. Exhaustive matches on `PublishError` or `NoiseError` need the new arm.
- **Signatures are variable-length.** `PublicKey::verify` takes `signature: &[u8]` (a wrong length is `VerifyError::InvalidSignatureLength`), and `PublicKey::expected_signature_len` gives the length a key's verifier accepts. `MeshConfig::proof` is a `Vec<u8>`, `MEMBER_PROOF_LEN` and `MemberReader::finish_proof` are gone (`MemberReader::proof(expected_len)` takes the public key's signature length; read the proof with `finish`), and gossipsub checks a signature's length against its author's key after resolving the key, so a message with both a wrong-length signature and a mismatched key now reports the key mismatch.
- **`KeyType` is `#[non_exhaustive]`**: matches outside `minip2p-identity` need a wildcard arm. New helpers: `PublicKey::is_pq`, `Keypair::is_pq` (both `false` for Ed25519) and `PeerId::is_inline_public_key`.

### Hybrid post-quantum key exchange on QUIC

QUIC and WebTransport TLS now offer `X25519MLKEM768` (RFC 10024, pure-Rust ML-KEM-768 with `ring`'s X25519) first and fall back to X25519 for classical peers, with no extra round trip. It comes from a new `pq` feature: off by default on `minip2p-quic`, on by default on `minip2p-rs`, `minip2p-ffi-core`, `minip2p-web` and the examples. `QuicNodeConfig::pq_kex` (`PqKexPolicy::Prefer` by default, `Require`, `Classical`) picks the groups; `QuicTransport::bind` refuses `Require` in a build without `pq` with the new `QuicBindError::PqPolicy`, before binding any socket. A build that names its `minip2p-rs` features with `default-features = false` gets no ML-KEM unless it adds `pq`, and `minip2p-ffi-core`'s `driver` feature no longer implies `minip2p/default` (it enables `minip2p/std` and `minip2p/quic`), so `--no-default-features --features driver` is classical-only. The hybrid ClientHello spans two Initial datagrams, so a listener requiring address validation answers a hybrid dialer's first flight with one Retry per datagram.

### Listener failures are events

A TCP listener that cannot accept (out of file descriptors, say) used to fail silently, and connections already queued waited for an unrelated wake. `StdTcpProvider` now retries a failed `accept` after `ACCEPT_FAILURE_RETRY` (100 ms) and reports listener failure state as capability failure events: `TcpEvent::AcceptFailed { listener, error }` / `AcceptRecovered { listener }`, passed on as `TransportEvent::ListenerError { addr, error: Box<TransportError> }` / `ListenerRecovered { addr }`, `SwarmEvent` and `EndpointEvent::ListenerError { addr, error }` / `ListenerRecovered { addr }`, and `P2pEvent::ListenerError { addr, detail }` / `ListenerRecovered { addr }` (`listenerError` / `listenerRecovered` in the TypeScript SDK). Exhaustive matches on `TcpEvent`, `TransportEvent`, `SwarmEvent` or `EndpointEvent` need arms for them; a custom `TcpProvider` need not emit them, and a `Transport` that forwards events passes them through.

### `TransportEvent` boxes its `ConnectionEndpoint`

Every received chunk moves through `TransportEvent` as a `StreamData`, and the enum was as large as its per-connection variants. `Connected`, `IncomingConnection` and `PeerIdentityVerified` now carry `endpoint: Box<ConnectionEndpoint>`, and `PeerIdentityVerified` carries `previous_peer_id: Option<Box<PeerId>>`, so `TransportEvent` shrinks from 248 to 56 bytes on 64-bit targets. This only affects code that implements or drives a `Transport` directly: build the events with `Box::new(endpoint)` and `previous.map(Box::new)`; method calls (`endpoint.peer_id()`) auto-deref, and `*endpoint` moves the value out of an owned event (`endpoint.as_ref().clone()` copies it from a borrowed one). `SwarmEvent`, `EndpointEvent` and the binding events are unchanged.

### TCP close waits for the peer's close

A gracefully closed TCP connection now keeps its socket until the peer closes its side (at most 10 s), and `has_pending_writes` stays `true` until then, so `close_within` waits for it within its deadline. Dropping the socket sooner could reset the stream and lose the tail of what was sent. A `flush` after disconnecting a TCP peer may now wait for that peer's close; over TCP, give the close a deadline rather than `Duration::ZERO` when the last bytes must arrive.

### `flush`, and close flushes first

A short-lived sender can now wait for its last bytes and FIN to leave before it closes.

- **New `Endpoint::flush(deadline) -> Result<bool, Error>` (std)** drives the endpoint until every accepted write and FIN has gone out, or the deadline passes, and returns whether it drained; **`flush() -> Result<bool, DriverError>` on a portable endpoint** drives one batch and returns the same, for the host to repeat. **`has_pending_writes()`** reports it without driving. Replace a `for _ in 0..16 { endpoint.wait(Duration::ZERO)?; }` loop before exit with `endpoint.flush(Duration::from_secs(2))?`, or just `close()`.
- **What a flush guarantees:** every byte and FIN the endpoint accepted has been handed to the transport, and every FIN on a direct QUIC or TCP stream has been sent (over QUIC, acknowledged by the peer). Bytes on a stream left open are best effort (QUIC may still hold them for congestion control), and over a relayed connection the FIN is handed to the relay without waiting for its acknowledgement. To deliver everything, close the write side before flushing.
- **Std `close_within(timeout)` (and std `close()`, and the native bindings' stop and close) flush first, within the same timeout.** Writes that used to be discarded at close now arrive, within the flush guarantee (bytes on a stream left open are best effort). Relayed connections close first, and the relay connections under them stay open until the relay acknowledges each bridge stream's FIN, so a FIN over a relay survives a lost packet; `close_within(Duration::ZERO)` runs one flush drive first. A portable `close()` does not flush and aborts what the write queue still holds: call `flush()` (polling between attempts) until it returns `true`, then `close()`.
- **`Transport` gains `has_pending_writes(&self) -> bool`**, defaulting to `false`. QUIC, TCP, WebTransport, `TransportSet` and `CircuitTransport` implement it; an out-of-tree transport that buffers writes should too. `YamuxSession::has_unsent` and `SecureMuxSession::has_unsent_writes` report what a session still holds.

### Protocol handles

Each registered application protocol now has a `ProtocolId`, a `Copy` handle numbered by the endpoint. The TypeScript SDKs and the binding events are unchanged.

- **`StreamReady` gains `protocol: ProtocolId`**, beside the unchanged `protocol_id: String`. Patterns that list its fields without `..` add `protocol` or `..`. Compare it with a handle from the new `protocol_id(&str) -> Option<ProtocolId>`; `protocol_name(id) -> Option<&str>` gives the string back.
- **`add_protocol` and `add_manual_ack_protocol` return `Result<ProtocolId, DriverError>`** instead of `Result<(), _>`; `?` and `.expect(..)` callers are unaffected.
- **`open_stream` takes `impl Into<ProtocolRef>`**: a `&str`, `&String` or `ProtocolId`. Existing calls compile unchanged.
- **`EndpointEvent` no longer implements `From<SwarmEvent>`.** It was the engine's conversion, which now names the protocol's handle.

### A portable `connect(peer_id)` dials a named relay itself

A portable endpoint (the browser's, through `@minip2p/web`) refused relay and AutoNAT server addresses that name a host (`/dns/relay.example.com/udp/443/quic-v1/webtransport/p2p/…`) with "named address … must be resolved before dialing", so `connect(peerId)` settled `NoUsableRoute` unless the app had dialed the relay first, and reservations on such a relay never started. The relay leg now hands the named address to the transport, as `connect` already did for a named candidate. Drop the pre-dial: `await endpoint.connect(RELAY); await endpoint.connect(peer)` becomes `await endpoint.connect(peer)`.

### Stream keys, safe partial writes, and an Endpoint-owned write queue

Endpoint streams are named by one `StreamKey`, a partial write can no longer be dropped by `?`, and the Endpoint holds unsent tails itself, so `StreamWriter` is gone. The TypeScript SDKs and the binding events are unchanged.

- **`StreamKey` replaces `(ConnectionId, StreamId)` on the Endpoint.** `open_stream` returns a `StreamKey` (`minip2p::StreamKey`, from `minip2p-transport`; `.conn_id()`, `.stream_id()`, `Copy`, `Ord`, `Hash`, `Display`). `send_stream`, `close_stream_write`, `reset_stream`, `abandon_stream` and `stream_consumed` take it in place of the two ids: `endpoint.send_stream(conn_id, stream_id, data)` becomes `endpoint.send_stream(stream, data)` (build one with `StreamKey::new(conn_id, stream_id)`). `EndpointEvent::StreamReady`, `StreamData`, `StreamWritable`, `StreamRemoteWriteClosed`, `StreamWriteStopped` and `StreamClosed` carry `stream: StreamKey` instead of `conn_id` and `stream_id` (they keep `peer_id`): match `StreamData { stream, data, .. }` and read `stream.conn_id()` where you need the connection. `EndpointEvent::matches_stream(peer, stream)` takes the key, and `EndpointEvent::stream()` returns the peer and key of any stream event. The swarm and transport APIs keep their separate ids.
- **`send_stream` now queues instead of returning `Full`.** It is `send_stream(stream, data) -> Result<(), SendError>`: what the stream cannot take yet waits in the Endpoint's write queue, is resent on its own, and is reported by the new `EndpointEvent::StreamWriteAccepted { peer_id, stream }` once accepted, or `StreamWriteAborted { peer_id, stream, unsent }` when the stream or its connection ends first (or it is reset). `close_stream_write` defers its FIN behind queued bytes. The queue is bounded by the new `write_budget(bytes)` on `EndpointBuilder`, `PortableEndpointBuilder` and `SmoltcpEndpointBuilder` (default `DEFAULT_WRITE_BUDGET`, 8 MiB across all streams): a payload that does not fit is refused whole and handed back in `SendError::OverBudget` (retryable) or `SendError::TooLarge`, and a write after a deferred close in `SendError::Closing`. `is_write_pending(stream)`, `is_write_closing(stream)` and `queued_write_bytes()` report what is held. Closing the endpoint reports a `StreamWriteAborted` in its `CloseReport` for every write still held. Add arms for the two new events if you match `EndpointEvent` exhaustively.
- **The bare write is `try_send_stream(stream, data) -> Result<SendOutcome, DriverError>`.** Code that matched `Err(Error::Full { unsent, .. })` from `send_stream` matches `Ok(SendOutcome::Full { unsent })` from `try_send_stream`; `SendOutcome` is `#[must_use]`, so `?` can no longer drop the tail. `StreamWritable` still follows a `Full`. While `send_stream` holds bytes for a stream, `try_send_stream` on it accepts nothing (returns the whole payload as `Full`) and its Writable is reported as `StreamWriteAccepted`, then passed on as `StreamWritable` if a `try_send_stream` there returned Full; after a `close_stream_write` deferred behind those bytes, `try_send_stream` fails with `SwarmError::WriteClosed`. Set `write_budget(0)` to use only the bare write.
- **`StreamWriter`, `WriteProgress`, `WriteAccepted` and `StreamWriteError` are removed.** Drop the writer and its `observe` calls: `writer.write(&mut endpoint, conn, stream, data)` becomes `endpoint.send_stream(stream, data)`, `writer.close_write(..)` becomes `endpoint.close_stream_write(stream)`, `writer.is_pending(..)` becomes `endpoint.is_write_pending(stream)`, `writer.forget(..)` is done by `reset_stream` / `abandon_stream`, and a `WriteAccepted` from `observe` is the `StreamWriteAccepted` event. A write while one is pending is now queued behind it instead of refused as `Busy`. The budget moves to the builder's `write_budget`.
- **ffi-core: `stream_writer`, `map_write_error` and `write_accepted_event` are replaced** by `send_whole` (the bindings' one-pending-write send), `map_send_error`, `BINDING_WRITE_BUDGET` and `stream_key(conn_id, stream_id)`; `OpenStreamResult` converts from a `StreamKey`. The P2pEvent stream is unchanged.

### One `Endpoint<P>` for std and portable hosts

The std `Endpoint` and `PortableEndpoint` are now one type, `Endpoint<P>`, generic over its platform: `Endpoint` (`Endpoint<StdPlatform>`) is unchanged for std callers apart from the renames below, and `PortableEndpoint<T, E, C>` is `Endpoint<Portable<T, E, C>>`. Every shared method is the same method on both.

- **Portable endpoints sample a `Clock` instead of taking `now` per call.** `PortableEndpointBuilder::new(&identity, entropy)` becomes `new(&identity, entropy, clock)`, and `Endpoint::portable(..)` is removed: use `PortableEndpointBuilder::new`. Methods drop their `now` argument (`poll()`, `connect(target)`, `send_stream(conn, stream, data)`, `next_deadline()`, ...). To keep supplying samples yourself, pass `ManualClock::default()` and call through `at`: `endpoint.poll(now)` becomes `endpoint.at(now).poll()`. `PortableEndpoint` and `SmoltcpEndpointBuilder` gain the clock type parameter; `SmoltcpEndpoint<D, E, C>` names the smoltcp build.
- **Portable `listen(&addr)` is `listen_on(&addr)`**; std `listen()` still reports the first bound address.
- **Portable `shutdown(now) -> ShutdownReport` is `close() -> CloseReport`**, the std report: `ShutdownReport` is removed, and the new `outcome` is `Failed` after a failed final drive, `DeadlineExpired` when connections were left tracked, else `Drained`. Dropping a portable endpoint now disconnects its peers, best effort, as a std one does.
- **Std `shutdown()` (mDNS goodbyes) is `shutdown_mdns()`**, and is on portable endpoints too.
- **`PortableEndpointStats` is `EndpointStats`**, and `stats()` is on std endpoints too, as are `discovery_now_ms` and every other formerly portable- or std-only shared getter.
- **`StreamWriter::write_at`, `close_write_at` and `observe_at` are removed**: `write`, `close_write` and `observe` take any `&mut Endpoint<P>`.
- **`RelayServerControlError`, `Error` and the stream operations are unchanged**; portable methods return `DriverError` as before (`minip2p::Error` is the same type).

### `PeerId` and `Path` are `Copy`; `ConnectionReplaced` carries both paths

- **`PeerId` and `Path` derive `Copy`**: drop `.clone()` calls on them (clippy's `clone_on_copy` flags them).
- **`SwarmEvent::ConnectionReplaced` and `EndpointEvent::ConnectionReplaced` gain `old_path: Path` and `new_path: Path`**: a relayed `old` replaced by a `Direct` or `Punched` `new` is the planned upgrade off the relay, so stop inspecting `ConnectionId::is_circuit()`. Patterns naming every field need the two new ones or `..`; code constructing the swarm event passes both (the swarm reports `Relayed` for a circuit and `Direct` otherwise; the Endpoint refines a hole punch to `Punched`).

### Relay-mesh membership is signed, not listed

The public identity now vouches for each node's backbone key, so a mesh has no allowlist and a new node joins by listing the existing ones, with no change on them. The mesh wire gains `/minip2p/relay-mesh/member/1.0.0`, so every node of a mesh must upgrade together.

- **`mesh::MeshConfig` drops `members`** and gains `public_key` and `proof`; build it with `MeshConfig::new(&public_identity, &backbone_peer_id)`, which signs the proof. `Default` is gone. `RelayServerAgent::new` refuses a `public_key` that isn't the agent's own identity (`RelayServerConfigErrorKind::NotOwnIdentity`).
- **`RelaySwarm` gains `connection_peer`**: implement it on a custom swarm by returning the peer whose current connection `conn_id` is (`SwarmCore::connection_peer`).
- **`RelayServerEvent` gains `MeshMemberUp`, `MeshMemberDown` and `MeshPeerRejected { peer_id, reason: MeshRejectionReason }`**: add arms if you match it exhaustively.
- **`EndpointEvent::RelayMeshMemberUp` and `RelayMeshMemberDown` are removed**: match `EndpointEvent::RelayServer(RelayServerEvent::MeshMemberUp { member })` and `MeshMemberDown { member }` instead. They now report members that dialed in unlisted too.
- **`RelayMeshConfig::members` lists the members to dial**, not an allowlist: a node accepts any member that proves itself, and only a node that lists the other redials a dropped link.

### The AutoNAT server treats IPv4-mapped IPv6 as IPv4

`AutoNatServer` now matches an IPv4-mapped IPv6 address (`/ip6/::ffff:a.b.c.d`) to the IPv4 address it maps, on either the observed address or a candidate, so a request a dual-stack listener used to refuse with `E_DIAL_REFUSED` is forwarded; no migration is needed.

### Portable shutdown returns a report

(Since superseded: the consuming portable call is now `close() -> CloseReport`, see above.)

`PortableEndpoint::shutdown(now)` returns a `ShutdownReport { events, errors, unfinished }` instead of `Result<Vec<EndpointEvent>, DriverError>`, so a failed disconnect or final drive no longer discards the final events: `errors` lists every disconnect and final-drive `DriverError` (mDNS goodbye failures stay `EndpointEvent::MdnsFailed` in `events`), and `unfinished` the connections still tracked when the transport is dropped. Replace `shutdown(now)?` by binding the report (`let report = endpoint.shutdown(now);`), checking `report.errors` and `report.unfinished`, then using `report.events`. In `@minip2p/web`, a close now delivers those events even after a failed shutdown, followed by `endpointClosed` carrying the real `unfinished` connections; its `outcome` is `Failed` if the shutdown hit any error, else `DeadlineExpired` (not `Drained`) when the one-pass close left connections tracked, as std `close_within(Duration::ZERO)` reports, else `Drained`.

### A listener rejects at most 16 proposals per stream

A multistream-select listener now answers at most `DEFAULT_MAX_REJECTED_PROPOSALS` (16) unsupported proposals on one stream with `na`; the 17th fails the negotiation with the new `MultistreamError::TooManyRejectedProposals`. Version fallback (a few proposals) is unaffected. Use `MultistreamSelect::listener_with_max_rejected` for another limit, and add an arm if you match `MultistreamError` exhaustively.

### The AutoNAT server validates dial-back requests

`AutoNatServer::new()` is now `AutoNatServer::new(remote_peer, observed_addr)`: pass the connection's authenticated peer and remote address (`Endpoint::connection_remote_addr`). As AutoNAT v1 requires, the server refuses a DIAL over a relayed connection or one whose observed address has no IP (`E_DIAL_REFUSED`), or naming another peer (`E_BAD_REQUEST`), and `AutoNatRequest::addrs` holds only the candidates on the IP the requester was observed on, dropping relayed candidates and those naming another peer; with none left it answers `E_DIAL_REFUSED`. It answers these itself without emitting a `Request`, and ignores any `respond_*` after its one response. `Default` for `AutoNatServer` is removed.

### Inbound negotiations have the negotiation deadline

An inbound stream the peer has not finished negotiating within `SwarmTimeouts::negotiation_ms` (30 s by default) of its arrival is now reset and reported as a `SwarmEvent::Error` of kind `Multistream` naming the stream, the same report as a broken inbound negotiation. It used to wait as long as its connection lived, so a peer could hold stream slots by opening streams it never negotiated. A host whose peers take longer than that to propose a protocol should raise `negotiation_ms` (`negotiationMs` in the bindings).

### Gossipsub ignores PRUNE backoff for topics it never joined

A received PRUNE records its backoff only for a topic we subscribe to, or to extend a live backoff for that peer and topic (such as the one `unsubscribe` records). A peer can no longer make us keep one backoff entry per topic name it invents, each for up to `max_backoff_ms`. A PRUNE for a topic we have not joined no longer delays a later `subscribe` from grafting that peer.

### TCP holds one encrypted frame above the socket (#477)

`TcpConfig::default().max_buffered_send` is now 0, down from 1 MiB: a TCP connection holds one encrypted Yamux frame for its socket at a time, so streams share a slow link in Yamux's round-robin order and pings and window updates are not queued behind up to 1 MiB of earlier writes. The kernel's send buffer still keeps the link busy. To restore the deep queue, set `max_buffered_send: 1024 * 1024` (`limits.tcp.maxBufferedSend` in the bindings).

### A relay with no advertisable address grants reservations (#504)

- **A relay bound only to `0.0.0.0` or `::`, with no announce or AutoNAT-confirmed address, grants RESERVE with an empty `addrs` list** instead of refusing it; clients build circuit addresses from the address they dialed the relay at. `RelayServerRuntimeErrorKind::NoAdvertisableAddrs` (#486) is removed; drop any arm matching it.
- **`RelayServerEvent::ReservationDenied` gains `reason: ReservationDenialReason`** (`Paused`, `OverCircuit`, `RateLimited`, `ReservationLimit`, `ResponseNotEncodable`). `status` is unchanged and equals `reason.status()`. Add `reason` (or `..`) to patterns that destructure the variant.

### The default negotiation deadline is 30 s (#505)

`SwarmTimeouts::default().negotiation_ms` (`OUTBOUND_NEGOTIATION_TIMEOUT_MS`) is now 30 s, up from 10 s, so an outbound stream whose negotiation queues behind a bulk transfer on a slow link waits instead of failing. Ping streams and the first Identify stream are not affected: `ping_ms` and `identify_ms` bound their negotiation. Every surface on the default picks it up (Endpoint, the portable and smoltcp endpoints, UniFFI, Node and web). A peer that never answers a proposal now takes 30 s to fail; one that rejects the protocol still fails at once. To keep the old bound on those streams, set `negotiation_ms: 10_000` (`negotiationMs` in the bindings).

### Ping failures are events; ping and Identify deadlines cover their negotiation (#495, #496)

- **`PingTimeout` is replaced by `PingFailed { peer_id, conn_id, cause }`** in `SwarmEvent`, `EndpointEvent` and the UniFFI `P2pEvent`, with `cause: PingFailure` (`TimedOut`, `OpenFailed`, `Rejected`, `StreamClosed`). Every accepted ping now ends in exactly one `PingRttMeasured` or `PingFailed`, unless its connection closes first; an open that failed, a refused or broken negotiation, or a stream that closed used to end it with a generic `Error` or nothing at all.
- **The ping deadline (`ping_ms`) runs from the `ping` call** and covers opening and negotiating the ping stream as well as the echo. It used to start at the send, with the stream's negotiation under the negotiation deadline.
- **The default first-Identify deadline (`IDENTIFY_TIMEOUT_MS`, `identify_ms`) is 30 s**, up from 10 s, and the negotiation deadline no longer applies to the first Identify stream or to ping streams: their own deadlines cover their negotiation.
- **TypeScript:** the `pingTimeout` event is now `pingFailed` (`{ peerId, connId, cause }`), and `ping()` rejects with the new `PingFailedError` (with `kind`, a `PingFailure`) instead of `TimeoutError`. `waitPeerReady`'s default timeout is now the connect deadline plus `timeouts.identifyMs` plus 5 s (65 s by default). `Minip2pBase`'s protected constructor takes the config (`relays`, `timeouts`) instead of the relay list.

### Stream actions on an ended stream are not errors (#494)

- **QUIC `send_stream` (with non-empty data) and `close_stream_write` on a closing connection fail with `TransportError::ConnectionClosed`**, not `StreamSendFailed` / `StreamCloseWriteFailed` with a "connection is closing" reason. `DriverError::is_stream_gone()` (`Error` in the std API) is now true for them; match on that, or on `TransportError::ConnectionClosed` when calling the transport directly, not the old variants. Writing non-empty data to or closing a write side that is already closed is still `StreamSendFailed` / `StreamCloseWriteFailed`.
- **The swarm emits no `SwarmEvent::Error` for a send, write-side close, or reset it dispatches to a stream or connection that already ended** (`StreamNotFound`, `ConnectionNotFound`, `ConnectionClosed`). The `StreamClosed` or `ConnectionClosed` that follows reports the end.

### Configurable negotiation, Identify and ping deadlines (#475)

The swarm's three protocol deadlines are now one `SwarmTimeouts { negotiation_ms, identify_ms, ping_ms }`, with the same 10 s defaults.

- **`SwarmBuilder::ping_config(PingConfig)` is gone.** Use `.timeouts(SwarmTimeouts { ping_ms, ..SwarmTimeouts::default() })`.
- **`SwarmCore::new`, `Swarm::new` and `Swarm::with_clock` take `SwarmTimeouts` instead of `PingConfig`**, and `SwarmCore::new` now returns `Result<_, SwarmError>`.
- **A zero deadline is rejected at build** with the new `SwarmError::ZeroTimeout { field }` (`BindError::Swarm` from `bind`, `PortableBuildError::Swarm` from the portable builders, `InvalidConfig { capability: Options }` in the bindings). Add an arm if you match `SwarmError` exhaustively.
- **New setters:** `timeouts(SwarmTimeouts)` on `EndpointBuilder`, `PortableEndpointBuilder` and `SmoltcpEndpointBuilder`; a `timeouts` option (`negotiationMs`, `identifyMs`, `pingMs`) in `EndpointConfig` (UniFFI, `TimeoutsOptions`), `@minip2p/node` and `@minip2p/web`. The UniFFI `EndpointConfig` record gains the `timeouts` field.
- `OUTBOUND_NEGOTIATION_TIMEOUT_MS` and `IDENTIFY_TIMEOUT_MS` remain, as the defaults. The `minip2p-rs` README has a new Deadlines table covering every deadline in the stack.

### A failed first Identify closes its connection (#470)

A connection whose first Identify exchange fails used to stay open and never become ready. Now the whole exchange (open, negotiation, and reply) has `IDENTIFY_TIMEOUT_MS` (10 s) from the connection establishing, and any failure ends it:

- **`SwarmEvent::IdentifyFailed` / `EndpointEvent::IdentifyFailed { peer_id, conn_id, cause }`** is new, with `cause: IdentifyFailure` (`TimedOut`, `OpenFailed`, `Rejected`, `ClosedEarly`, `Malformed`). It replaces the generic `OpenStreamFailed` / `UnsupportedProtocol` / `Identify` error that used to be the only signal. Add an arm if you match these enums exhaustively.
- **The connection is then closed**; its `ConnectionClosed` reason is `ConnectionCloseReason::Error` naming Identify. Identify is not retried: redial to try again. A ready connection is never closed for Identify.
- **`SwarmErrorKind::Identify` errors now carry the peer, connection, and stream.**
- **The 10 s also bounds a provisional relayed connection**: a circuit whose peer never completes Identify is closed then, even inside a longer connect deadline.
- **The bindings carry it (#491)**: ffi-core's `P2pEvent::IdentifyFailed { peer_id, conn_id, cause }`, with a UniFFI and serde `IdentifyFailure` cause, reaches UniFFI, `@minip2p/node`, `@minip2p/web` and React Native as the TS SDK's `identifyFailed` event (`{ peerId, connId, cause }`, `cause` from `IdentifyFailure`), ahead of the `connectionClosed` that follows. Add an arm if you match `P2pEvent` exhaustively.
- **`waitPeerReady` rejects with `IdentifyFailedError`** when the current connection's first Identify fails. It is a `PeerDisconnectedError`, so existing `instanceof` checks still match, and adds `connId` and `kind` (the `IdentifyFailure`).

### A failed Yamux session ends its streams with the connection close (#480)

On TCP and relayed circuits, a session failure (a keepalive timeout or a Yamux protocol error) no longer emits a `StreamClosed` for each open stream before the connection's `Closed`. The streams end with that `Closed` (`SwarmEvent::ConnectionClosed` / the Endpoint's connection close), whose `reason` (`TimedOut` for a keepalive timeout) says why, as QUIC already did. A graceful close or a remote `GoAway` still closes each stream first. If you tracked stream lifetimes only from `StreamClosed`, also end a connection's streams on its close, as you already need to for QUIC. `YamuxSession` and `SecureMuxSession` likewise emit no per-stream close after a failure.

### Relay server drives the swarm through `RelaySwarm` (#443)

`RelayServerAgent` now runs its commands on a borrowed swarm instead of emitting tokenized actions, as `NatAgent` does with `NatSwarm`. Breaking changes for direct `minip2p-relay-server` users (the `Endpoint` API is unchanged):

- **`handle_event(swarm, event, is_circuit, now)` and `handle_tick(swarm, now)`** take a `&mut impl RelaySwarm`, implemented for `SwarmCore`. A host on another swarm implements its six methods; `ack_stream` returns nothing, so absorb a stream already gone there.
- **`RelayServerAction`, `RelayServerToken`, `RelayServerSendError`, `poll_action`, `is_idle`, and the four `*_result` methods are gone.** Each command's result is applied before the call returns; a forwarding write refused as `DriverError::Full` is held until the stream's `StreamWritable`, as before.
- **`set_connection_addr` is gone.** The agent reads each new connection's remote address from `RelaySwarm::connection_remote_addr`.
- **STOP opens settle from swarm events.** Stop correlating them in the host: the agent settles each from its `StreamReady`, `StreamClosed`, or negotiation `SwarmEvent::Error` (claiming those events), and resets a STOP stream it gave up while it negotiated once it is ready. STOP readiness or acceptance exactly at the circuit's deadline now times the circuit out.

### NAT promotes relay bridges through `NatSwarm` (#442)

A bridged relay stream now goes straight to the host's circuit transport through the swarm seam instead of an action and a token round-trip. Breaking changes for direct `minip2p-nat` users (the `Endpoint` API is unchanged):

- **`NatSwarm::promote_bridge(BridgeHandoff, now_ms) -> Result<ConnectionId, PromoteError>`** is new. It defaults to resetting the bridge stream and refusing, so a host without circuits needs no change; a host that adopts bridges implements it with what it used to run for `PromoteBridge`. `BridgeHandoff` carries the fields the action did, minus the token.
- **`NatAction::PromoteBridge` and `NatAgent::promote_result` are gone.** Tails the agent held for the bridge are in `BridgeHandoff::unsent_data` when the call reaches the host.

### Endpoint builders record intent; Endpoint setup applies NAT defaults (#439)

The std, portable and smoltcp builders now only record what you configure. Endpoint setup picks every NAT default and merges the relay and AutoNAT lists, and every capability is checked at build. Breaking changes:

- **Renames and signature changes:**

  | Builder | Was | Now |
  | --- | --- | --- |
  | `PortableEndpointBuilder`, `SmoltcpEndpointBuilder` | `autonat(server)` | `autonat_server(server)` |
  | `PortableEndpointBuilder`, `SmoltcpEndpointBuilder` | `beacon_config(config)` | `discovery_config(config)` |
  | `PortableEndpointBuilder` | `connect_deadline_ms(u64)` | `connect_deadline(Duration)` |
  | `PortableEndpointBuilder` | `simultaneous_dial_window_ms(u64)` | `simultaneous_dial_window(Duration)` |
  | `SmoltcpEndpointBuilder` | (none) | `connect_deadline(Duration)`, `simultaneous_dial_window(Duration)` |
  | `EndpointBuilder` | `discovery_config(..) -> Result<Self, DiscoveryConfigError>` | `discovery_config(..) -> Self` |
  | `EndpointBuilder` | `peer_discovery_config(..) -> Result<Self, DiscoveryConfigError>` | `peer_discovery_config(..) -> Self` |
  | `EndpointBuilder` | `mdns_config(..) -> Result<Self, MdnsConfigError>` | `mdns_config(..) -> Self` |
  | `EndpointBuilder` | `relay_server_config(..) -> Result<Self, RelayServerConfigError>` | `relay_server_config(..) -> Self` |

  `Duration` is `core::time::Duration` (the same type as `std::time::Duration`). The std setters no longer validate eagerly: an invalid config fails `bind` with `BindError::Discovery`, `BindError::Mdns` or `BindError::RelayServer`, still before any socket opens. Drop the `?` / `.expect(..)` after those calls.

- **Portable and smoltcp `.relay(addr)` no longer forces relay-only.** `.relay` now means the same on every endpoint: a relay is a path raced against direct candidates, not a mode. Without `nat_config`, a portable endpoint with a relay runs the default policy with `dcutr = false`, so it now **reserves on the relay by default while reachability is not public, including while it is `Unknown`** (with or without AutoNAT servers). For the old behaviour, ask for it explicitly: `.nat_config(NatConfig { force_relay: true, reservation_policy: ReservationPolicy::Never, ..NatConfig::default() })` next to `.relay(addr)`.
- **`nat_config` is a base the list setters add to, in any order.** On portable and smoltcp, `.relay(a).nat_config(c)` used to drop `a`; now, as on std, the base keeps its policy and tuning fields as given, and its relay and AutoNAT lists come first, followed by the setters' addresses in call order, without exact repeats. A second `nat_config` call replaces the first, while `relay` and `autonat_server` add to each other. The merged config is what setup validates, so `.nat_config(NatConfig { force_relay: true, .. }).relay(a)` binds in either order.

### Endpoint setup: one place for capabilities (#432)

The std `Endpoint` and `PortableEndpoint` now validate, register and install capabilities through the same Endpoint setup, so a configuration behaves alike on both. Breaking changes:

- **Cargo features: one name per capability, the same on every platform.** `nat` and every `portable-*` name are gone:

  | Was                | Now                                |
  | ------------------ | ---------------------------------- |
  | `nat`              | `relay` (AutoNAT alone: `autonat`) |
  | `portable-autonat` | `autonat`                          |
  | `portable-relay`   | `relay`                            |
  | `portable-mdns`    | `mdns`                             |

  Features imply only what they depend on: `relay` implies `autonat`, `discovery` implies `pubsub`, and `mdns` brings the shared peer book. `mdns` and `discovery` no longer imply NAT or `std`; add `relay` (or `autonat`) to keep dialing discovered peers through the NAT connect race. `relay-server` no longer requires `std`, and the relay server runs on `PortableEndpoint` too (`PortableEndpointBuilder::relay_server`, `relay_server_config`, `PortableEndpoint::set_relay_server_accepting`). `std`, `quic`, `tcp` and `smoltcp` only choose platform adapters. With `mdns` compiled in, `PortableEndpoint` holds its carrier as a `Box<dyn MdnsIo>` and is not `Send`, now also in std builds.

- **Stricter std validation.** `EndpointBuilder::bind` runs the portable builder's NAT checks before any socket opens and reports them as `BindError::NatConfig(NatConfigError)`: an explicit NAT config with no relay and no AutoNAT server is refused (with no NAT config, discovery and mDNS turn NAT on for the peers they find), a reservation policy other than `Never` without a relay is refused, `force_relay` without a relay is refused (`NatConfigError::ForceRelayWithoutRelay`, on `PortableEndpoint` too; it used to be ignored, so connects dialed direct candidates), and relays with DCUtR on an endpoint built without `quic` are refused (set `NatConfig::dcutr = false` or `force_relay`). `PortableNatConfigError` is renamed `NatConfigError`.
- **`.autonat_server()` holds no reservation by default.** Without an explicit `nat_config` or a relay, the std endpoint's NAT config uses `ReservationPolicy::Never`, as portable `.autonat()` already did.
- **Protocols are advertised only when configured.** A capability's protocols are registered, and advertised through Identify, only when its configuration uses them: STOP and HOP-outbound with relays, DCUtR with relays on std with QUIC, AutoNAT with AutoNAT servers. A discovery- or mDNS-only std endpoint no longer advertises HOP, STOP or DCUtR.
- **Seeds come from the entropy source.** Gossipsub, mDNS and NAT jitter seeds are drawn from the endpoint's entropy source, never the clock or the keypair. A failing source fails the build: `BindError::Entropy` on std, `PortableBuildError::Entropy` on portable.
- **New error variants.** `BindError::Entropy`, `BindError::NatConfig` and `BindError::Discovery`; `PortableBuildError::RelayServer` and `PortableBuildError::RelayServerAnnounce`.
