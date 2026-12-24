# Benchmark contract

Two programs run the same workload and print the same rows, so the difference is the cost of the Blood binding: the native Rust baseline (`crates/minip2p/examples/blood_baseline.rs`, `minip2p::Endpoint` directly) and the Blood consumer (through the C ABI in `ABI.md`).

## Setup

- One process, one thread, two endpoints: `client` and `server`, each with a fresh key, QUIC on `127.0.0.1` port 0, protocol `/echo/1`, default limits.
- Optimized builds only.
- Received bytes are acknowledged only after the application handled them (`mp_consumed`; `manual_ack_protocol` + `stream_consumed` in Rust).
- The client dials the server and opens one stream. RTT and bulk share that connection and stream, in that order. Setup is not timed.
- Never sleep for a fixed time. Drain both endpoints; when neither has work, block until either has socket work or the earlier deadline passes. Watch both descriptors: a poll that returned no events may still have sent packets that the other endpoint has to read.
- Drain the server before the client on every turn. The other order adds empty polls inside each timed round trip.
- Use a monotonic clock. Fail with a nonzero exit on any error, unexpected close, wrong byte count, or no progress for 10 s.

## RTT: 64-byte serial echo

1. Client sends 64 bytes of `0x5a`; the server sends back what it receives.
2. The next request starts only once all 64 bytes returned. Check the length and contents.
3. Run 1,000 warmup round trips, untimed, then 10,000 timed ones.
4. Each sample runs from just before the client's send until its 64th byte is handled. Report p50 and p99 in microseconds: sort ascending, take index `n * 50 / 100` and `n * 99 / 100` (integer division).

## Bulk: 64 KiB writes, one way

1. The server stops echoing and only counts and acknowledges bytes.
2. Client writes 65,536-byte chunks of `0x5a`. After a short write, resend exactly the unaccepted suffix once the stream has room.
3. Transfer 64 MiB (1,024 chunks) of warmup, untimed. When the server has counted all of it, transfer 256 MiB (4,096 chunks), timed.
4. Time runs from just before the first timed write until the server has handled the last byte. Report MiB/s (2^20 bytes).

Both phases run in one process, so the server switches mode directly; nothing about the switch goes over the wire.

## Output

Exactly these stdout lines, `<impl>` being `rust` or `blood`; diagnostics go to stderr:

```text
<impl> rtt_64b_p50_us <decimal>
<impl> rtt_64b_p99_us <decimal>
<impl> bulk_64k_mib_s <decimal>
```

Run at least nine pairs on one quiet physical core, swapping which program goes first each time, and compare the medians. Nothing may be compiling. Build both programs from the same source first: `--example` alone skips the static library, hence `--lib`. From the repository root in bash, with `CORE` a CPU whose sibling hyperthread is idle too:

```sh
cargo build --release -p minip2p-rs -p minip2p-blood-cabi --lib --example blood_baseline
(source bindings/blood/env.sh && cd bindings/blood && mkdir -p out &&
  blood build --release echo.main -o out/echo)

rust=target/release/examples/blood_baseline
blood="bindings/blood/out/echo bench"
for i in $(seq 10); do
  if ((i % 2)); then order=("$rust" "$blood"); else order=("$blood" "$rust"); fi
  for program in "${order[@]}"; do taskset -c "$CORE" $program; done
done
```

## Rust baseline

```sh
cargo build --release -p minip2p-rs --example blood_baseline
target/release/examples/blood_baseline
```

The workspace forbids `unsafe`, so the baseline cannot `poll(2)` both descriptors. When idle it re-polls both endpoints a few times, then sleeps on one for at most 1 ms. It reports sleeps during the timed phases on stderr; the results are comparable while those are 0 or close to it.

## Results

2026-12-25, i7-9750H laptop at a fixed 2.6 GHz (turbo off), Linux 7.0, both programs pinned to CPU 4. Release builds without LTO, both built fresh from `50b98ea8` plus two then uncommitted changes: the `mp_consumed` credit accounting in `crates/blood-cabi/src/{batch,host}.rs` and the remote FIN handling in `echo/peer.blood`. Fourteen alternating pairs, median (interquartile range):

|  | Rust | Blood | Blood / Rust, paired median (95% bootstrap CI) |
| --- | --- | --- | --- |
| RTT p50, µs | 60.48 (60.00–61.47) | 65.00 (64.58–65.35) | 1.080 (1.051–1.094) |
| RTT p99, µs | 80.65 (78.49–85.78) | 86.18 (81.42–88.61) | 1.034 (0.995–1.099) |
| Bulk, MiB/s | 262.62 (261.38–263.19) | 252.25 (251.37–252.68) | 0.960 (0.955–0.964) |

- Through the binding, p50 is about 8% higher (14 of 14 pairs) and bulk about 4% slower (14 of 14). The p99 interval includes 1, so it shows no clear difference.
- Blood's p50 rose with the credit change. Blood built from `50b98ea8` against Blood with that change but not the FIN one, 12 alternating pairs under the same rules: 62.50 to 64.89 µs, ratio 1.040 (1.030–1.048), slower in 12 of 12. Bulk is 0.991 (0.986–1.000) and p99 1.007 (0.942–1.062), neither a clear difference. The cause within the change was not profiled.
- The machine was not idle: all CPUs together were about 15% busy, of which the benchmark itself is 8%. A pair started only when nothing was compiling and the core was quiet, and was dropped if the sibling hyperthread was over 10% busy during either program: 1 more pair was dropped. With it, the ratios are 1.081, 1.034 and 0.960.
- Two earlier runs of 14 kept pairs agree on p50 and bulk. Without the FIN change (12 more pairs dropped): 1.076, 1.057 and 0.956. With it, but while other builds and tests ran on the machine (10 more dropped): 1.074, 1.029 and 0.956.
- Neither program slept while timed, and `strace -c` counts the same socket and epoll calls in both to within two (49,656 `sendmsg`, 94,825 `recvmmsg`, 46,870 `epoll_wait` in Rust), so the difference is in user space. Other likely causes, not profiled: for bulk, the payload copies into `mp_send` and out through `mp_poll_batch`, where the baseline shares `Bytes`; for RTT, the per-call handle lookup, lock and record encoding.
- Both endpoints share one thread on loopback, so the rates include both sides' QUIC work and say nothing about a real network.

## Toolchain

`setup.sh` downloads the pinned Blood compiler and clang 21 (Ubuntu 26.04 x86_64) into a new directory under `~/tmp` and records it in `.toolchain`. `source env.sh` (bash) then puts `blood` on `PATH`. To remove it, delete the directory named in `.toolchain`, then `.toolchain` itself.
