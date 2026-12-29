# minip2p for Blood

A [Blood](https://github.com/anomalyco/blood) 0.0.26 binding for minip2p, and a program that echoes bytes between two peers over loopback QUIC. It is experimental, for Linux x86-64 and macOS on Apple silicon. `Endpoint.open()` is a loopback endpoint with a fresh key that speaks `/echo/1`; `Endpoint.open_with()` takes your own key, address and protocol. `Endpoint.open_config()` takes any number of addresses and protocols, and turns on [more features](#configured-endpoints). A `PortableEndpoint` has no sockets: the caller moves its packets.

| Path | What it is |
| --- | --- |
| `minip2p/` | The package: a linear `Endpoint`, typed errors, and a reusable event `Batch` |
| `echo/` | The consumer, its benchmark mode and the live tests |
| `dist/README.md` | The published package's README, with the guide to every feature |
| `ABI.md` | The C functions, from `crates/blood-cabi` |
| `PARITY.md` | What of the Rust API the package has, checked in CI |
| `BENCH.md` | The workload `echo bench` shares with the Rust baseline |

## Install it

Each minip2p release from 0.17.0 on publishes the package, with the Rust library prebuilt, to [deepso7/minip2p-blood](https://github.com/deepso7/minip2p-blood):

```sh
blood pkg add github:deepso7/minip2p-blood@v0.18.2 --name minip2p --allow-ffi
```

It is experimental. Releases after 0.17.0 run on Linux x86-64 with glibc and on macOS 15 or later on Apple silicon; 0.17.0 is Linux only and has only `open()`: loopback and `/echo/1`. 0.17.1 adds `open_with()`. `open_config()`, its features and `PortableEndpoint` come in the release after 0.17.1; before it, use them [from this repository](#run-it-from-this-repository). [Releasing](../../scripts/README.md#blood-package) describes how it is built and published.

## Run it from this repository

From the repository root, in bash:

```sh
bindings/blood/setup.sh
cargo build --release -p minip2p-blood-cabi
cd bindings/blood
source env.sh

mkdir -p out
blood build echo.main -o out/echo
./out/echo        # 1 MiB echo, every byte checked
./out/echo bench  # 64-byte round trips, then 64 KiB writes one way
blood test
```

After rebuilding the Rust library, build `out/echo` again: it is linked in statically.

`env.sh` looks for the library in `CARGO_TARGET_DIR` if it is set. A relative value counts from the repository root, so run `cargo build` there.

`setup.sh` supports Ubuntu 26.04 on x86-64 and macOS on Apple silicon. It downloads Blood into a new directory under `~/tmp`, installs nothing system-wide, and records the directory in `.toolchain`.

On macOS, Blood links with Apple's clang, from `xcode-select --install`. If the linker warns that the library was "built for newer 'macOS' version", rebuild it with `MACOSX_DEPLOYMENT_TARGET=11.0`.

On Ubuntu, `setup.sh` also downloads clang 21. The clang packages are pinned to `1:21.1.8-6ubuntu1`: once Ubuntu's archive drops that version, setup fails until `LLVM_VERSION` and the checksums in `setup.sh` are updated.

Clang also needs `libedit2`, `libffi8` and `libxml2-16` from the system, which a minimal Ubuntu may lack: `sudo apt-get install libedit2 libffi8 libxml2-16`. `setup.sh` runs clang and `ld.lld` each time, also when already set up, and fails if either doesn't start.

To use another toolchain directory made by `setup.sh`, set `MINIP2P_BLOOD_TOOLCHAIN` to its path before sourcing `env.sh`. It takes precedence over `.toolchain`.

## Use it

```blood
Dep { name: "minip2p", allow_ffi: true, caps: [.Net] }
```

`allow_ffi` is needed because the package links native code. In this repository the linker finds `libminip2p_blood_cabi.a` through `LIBRARY_PATH`, which `env.sh` sets; the published package includes it. The package itself uses no `std.Unsafe`, and every native function is private to it.

Nothing calls back into Blood. The caller drives each endpoint:

1. `provide { std.sys.Host, minip2p.Native }` at the root.
2. `Endpoint.open()`, then `register` it on a `std.sys.Poll` queue.
3. `poll(mut batch)` every endpoint once. If it returns `true`, handle all of `batch.events()`, then `poll` that endpoint again right away only if `timeout_ns()` is `.Some(0)`.
4. If any `poll` returned `true`, or you called `send`, `consumed` or another command since, go to 3.
5. `std.sys.Poll.wait` for at most `timeout_ns()`, then go to 3. With several endpoints on one queue, combine their timeouts with `minip2p.sooner`.

Step 3 skips the empty `poll` that would otherwise follow nearly every batch. Step 4 makes that safe: never wait straight after a batch or a command, whatever `timeout_ns()` says.

- `send` may take only part of the data. Send the rest at once, until all is taken or it returns `0`. Only `0` means that the stream is full: then wait for `Writable`. One call takes at most 256 KiB, so after a larger one `Writable` may never come. Empty data always returns `0`, and no `Writable` follows.
- `connect` and `open_stream` return ids at once. Match them against `ConnectSettled`, which answers every dial exactly once, and `StreamOpened`. `Connected` only announces new connections, so redialing a connected peer doesn't cause one.
- Call `consumed` for every byte of a `Data` event once it is handled, or the sender stalls. Bytes you drop count too, also after the stream or connection has closed: until then a closed connection keeps its slot.
- `Failed`, `StreamClosed` and `ConnClosed` name what they are about. Ignore the ones about connections you don't use: anyone can cause a failed handshake.
- A `Native` error with reason `Gone` means that one stream or connection has ended. `DriveFailed`, from `poll`, is about the whole endpoint.
- To cancel a wait from another thread, use `Poller.waker`.
- `finish` ends your writing and leaves reading open. Call it once per stream: a second call causes a `Failed` event. `reset` gives up one stream, `disconnect` one connection. Neither leaves events or credit to deal with, apart from the connection's `ConnClosed`.

### Between machines

```blood
let endpoint = minip2p.Endpoint.open_with(seed, "/ip4/192.0.2.7/udp/4001/quic-v1", "/my-app/1")?
```

- **Create the seed once** from 32 secure random bytes, and store it where only the user can read it. It decides the peer id, which is the end of `addr()`.
- **Anyone who can reach the port can connect.** On `Connected`, compare the whole `peer_id(conn)` with the ids you trust, and `disconnect(conn)` the others. Do it again for each new connection: a peer that reconnects gets a new number and keeps its id. Open streams and use data only on connections that passed.
- **A dial checks the peer too:** `connect` fails unless the other side proves the id in the address.
- `Endpoint` is linear, so the compiler insists on `close`. Deregister it, or close the poller, first.

`echo/peer.blood` does all of this.

### Configured endpoints

```blood
let config = minip2p.Config.new()
    .with_seed(seed)
    .with_listen("/ip4/0.0.0.0/udp/4001/quic-v1")
    .with_listen("/ip4/0.0.0.0/tcp/4001")
    .with_protocol("/my-app/1")
    .with_gossipsub()
let endpoint = minip2p.Endpoint.open_config(config)?
```

Drive it like any other endpoint, but read `batch.all_events()`: `batch.events()` skips what only configured endpoints report. The [guide](dist/README.md#configured-endpoints) explains each feature, and the tests are working examples:

| Feature | Settings | Events | Example |
| --- | --- | --- | --- |
| [Several addresses and protocols](dist/README.md#configured-endpoints) | `with_listen`, `with_listen_default`, `with_protocol` | `StreamReady` | `echo/config_tests.blood` |
| [Dials, peers and connections](dist/README.md#dials-and-connections), [keys](dist/README.md#keys) and [closing](dist/README.md#closing) | `with_connect_deadline`, `with_timeouts`, `with_protocol_options`, `with_hybrid_seed`, `with_key_exchange` | `Control` | `echo/config_tests.blood` |
| [Limits](dist/README.md#backpressure-and-memory), interface pinning and WebTransport certificates | `with_quic_limits`, `with_quic_interface`, `with_tcp_config`, `with_webtransport_certificate` | `Transport` | `echo/transport_tests.blood` |
| [Gossipsub](dist/README.md#gossipsub) | `with_gossipsub`, `with_gossipsub_config` | `Pubsub` | `echo/pubsub_tests.blood` |
| [Beacons and mDNS](dist/README.md#finding-peers) | `with_discovery`, `with_mdns`, `with_peer_discovery_config` | `Discovery` | `echo/discovery_tests.blood` |
| [Relays, AutoNAT and hole punching](dist/README.md#behind-a-nat) | `with_relay`, `with_autonat_server`, `with_nat`, `with_circuit_limit` | `Nat` | `echo/nat_tests.blood` |
| [Relay server and mesh](dist/README.md#relaying-for-others) | `with_relay_server`, `with_relay_server_announce`, `with_relay_mesh` | `RelayServer` | `echo/relay_server_tests.blood` |
| [Portable endpoints](dist/README.md#portable-endpoints) | `with_address`, `with_link`, `with_socket_limits`, `with_mdns_buffers` | as above | `echo/portable_tests.blood` |

A portable endpoint works only on the thread that opened it. Any other can be used from every thread.

### Where it is tested

CI builds the package and runs these tests on Ubuntu 24.04 on x86-64 and macOS 26 on Apple silicon. They use loopback, or a simulated network for portable endpoints. mDNS between real machines and hole punching through real NATs aren't tested from Blood.

## Known limits

- `close`, `close_within` and `disconnect` can lose data the other program hasn't read yet. `finish` your stream, and close only after the peer has answered and finished too. The side that answered waits for `ConnClosed` instead of closing. `has_pending()` being `false` only means that nothing is left to send. Data without a `RemoteFinished` after it may be incomplete.
- The other peer normally sees a close within a fraction of a second, also in the middle of a transfer. The close is sent once, in one UDP packet: if the packet is lost, or the socket has no room for it, the other peer notices only after the 30-second QUIC idle timeout.
- `has_pending` covers all connections of an endpoint together.
- At most 64 endpoints can be open at once, portable ones included.
