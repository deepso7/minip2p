# minip2p for Blood

[Blood](https://github.com/anomalyco/blood) bindings for [minip2p](https://github.com/deepso7/minip2p), a small libp2p implementation in Rust. The Rust library is included prebuilt, so you don't need Rust.

**Experimental.** Endpoints talk over QUIC. `Endpoint.open()` is for trying it out on one machine: it listens on `127.0.0.1` with a fresh key and speaks `/echo/1`. `Endpoint.open_with()` takes your own key, listen address and protocol, so it also connects machines. The API can change in any release.

## Requirements

- Linux on x86-64 with glibc, or macOS 15 or later on Apple silicon. The Linux library was built on @BUILD_OS@ (glibc @GLIBC@); linking against an older glibc is untested.
- Blood @BLOOD@, the version this release is tested with.
- What Blood uses to link your program: on Linux, Clang, `ld.lld` and the GCC runtime library (`libgcc_s`); on macOS, Apple's command line tools (`xcode-select --install`).

## Install

```sh
blood pkg add github:deepso7/minip2p-blood@v@VERSION@ --name minip2p --allow-ffi
```

`--allow-ffi` is needed because the package links native code, which runs with your program's privileges.

## Use

This opens an endpoint and prints the address another peer on the same machine can dial:

```blood
namespace app

pub fn main() -> u8 {
    provide { std.sys.Host, minip2p.Native } {
        let addr: Option<str> = try {
            let endpoint = minip2p.Endpoint.open()?
            defer endpoint.close()
            .Some(endpoint.addr()?)
        } catch { _ => .None }
        let .Some(text) = addr else { return 1 }
        std.sys.Stdio.eprintln(text)
        0
    }
}
```

Nothing calls back into Blood. Your program drives each endpoint:

1. `Endpoint.open()`, then `register` it on a `std.sys.Poll` queue.
2. `poll(mut batch)`. If it returns `true`, handle all of `batch.events()` and poll again.
3. When it returns `false`, and you haven't called `send`, `consumed` or another command since, wait with `std.sys.Poll.wait` for at most `timeout_ns()`. Then go to 2.

- `send` may take only part of the data. `0` means the stream is full: wait for `Writable`.
- Call `consumed` for every byte of a `Data` event once you've handled or dropped it, or the sender stalls.
- `ConnectSettled` answers each `connect`, and `StreamOpened` tells you a stream is ready.
- `finish` ends your writing and leaves reading open. Call it once per stream.
- `reset` gives up one stream, `disconnect` one connection.
- `Endpoint` is linear, so the compiler makes you `close` it. Deregister it, or close the poller, first.

To connect machines:

```blood
let endpoint = minip2p.Endpoint.open_with(seed, "/ip4/192.0.2.7/udp/4001/quic-v1", "/my-app/1")?
```

- `seed` is 32 secure random bytes. Create it once and keep it private: it decides the endpoint's peer id.
- Anyone who can reach the port can connect. On every `Connected`, compare the whole `peer_id(conn)` with the ids you trust, and `disconnect(conn)` the others.

The [echo example](https://github.com/deepso7/minip2p/tree/v@VERSION@/bindings/blood/echo) is a complete program with two peers. `blood map 'minip2p.*' --docs` lists the API.

## Known limits

- `close` and `disconnect` can lose data the other program hasn't read yet. `finish` your stream, and close only after the peer has answered and finished too. The side that answered waits for `ConnClosed` instead of closing. `has_pending()` being `false` only means that nothing is left to send. Data without a `RemoteFinished` after it may be incomplete.
- A close is sent once, in one UDP packet. If it is lost, the other peer notices only after the 30-second QUIC idle timeout.
- An endpoint has one listen address and one protocol. You can't cancel a single dial, and there is no relay or peer discovery.
- At most 64 endpoints can be open at once.

## Where this comes from

This repository is generated. Please send issues and changes to [deepso7/minip2p](https://github.com/deepso7/minip2p).

| | |
| --- | --- |
| Source | [`@COMMIT@`](https://github.com/deepso7/minip2p/tree/@COMMIT@) |
| Compiler | `@RUSTC@` |
| `lib/linux-x86_64/libminip2p_blood_cabi.a` SHA-256 | `@SHA256@` |
| `lib/macos-arm64/libminip2p_blood_cabi.a` SHA-256 | `@MACOS_SHA256@` |

`scripts/package-blood.sh` in that repository builds the libraries from `crates/blood-cabi` with the locked dependencies, removes debug information from the Linux one and copies the Blood sources from `bindings/blood/minip2p`.

Licensed under the [MIT License](LICENSE). [NOTICE](NOTICE) has the licenses of the third-party code in the libraries.
