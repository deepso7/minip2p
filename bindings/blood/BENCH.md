# Benchmark contract

Two programs run the same workload and print the same rows, so the difference is the cost of the Blood binding: the native Rust baseline (`crates/minip2p/examples/blood_baseline.rs`, `minip2p::Endpoint` directly) and the Blood consumer (through the C ABI in `ABI.md`).

## Setup

- One process, one thread, two endpoints: `client` and `server`, each with a fresh key, QUIC on `127.0.0.1` port 0, protocol `/echo/1`, default limits.
- Optimized builds only.
- Received bytes are acknowledged only after the application handled them (`mp_consumed`; `manual_ack_protocol` + `stream_consumed` in Rust).
- The client dials the server and opens one stream. RTT and bulk share that connection and stream, in that order. Setup is not timed.
- On every turn, poll each endpoint at least once and handle its events. Poll the same endpoint again at once only if it returned events and its timeout is zero.
- Never sleep for a fixed time. Block only after a turn in which neither endpoint returned events and no command ran, until either has socket work or the earlier deadline passes. Watch both descriptors: a poll that returned no events may still have sent packets that the other endpoint has to read.
- Step the server before the client on every turn. The other order adds empty polls inside each timed round trip.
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

Run at least twelve pairs on one quiet physical core, swapping which program goes first each time, and take the median of the per-pair ratios. Nothing may be compiling. Build both programs from the same source first: `--example` alone skips the static library, hence `--lib`, and the empty `--db` makes Blood link the new library. From the repository root in bash, with `CORE` a CPU whose sibling hyperthread is idle too (macOS has no `taskset`, so drop it there and expect more noise):

```sh
cargo build --release -p minip2p-rs -p minip2p-blood-cabi --lib --example blood_baseline
(source bindings/blood/env.sh && cd bindings/blood && mkdir -p out &&
  blood build --release --db "$(mktemp -d)" echo.main -o out/echo)

rust=target/release/examples/blood_baseline
blood="bindings/blood/out/echo bench"
for i in $(seq 12); do
  if ((i % 2)); then order=("$rust" "$blood"); else order=("$blood" "$rust"); fi
  for program in "${order[@]}"; do taskset -c "$CORE" $program; done
done
```

## Rust baseline

The workspace forbids `unsafe`, so the baseline cannot `poll(2)` both descriptors. When idle it re-polls both endpoints a few times, then sleeps on one for at most 1 ms. Both programs report their waits during the timed phases on stderr; the results are comparable while those are 0 or close to it.

## Results

2026-12-25, i7-9750H laptop at a fixed 2.6 GHz (turbo off), Linux 7.0, everything pinned to CPU 2. Release builds without LTO. "Before" is `d1452594`. Two changes on top of it, uncommitted when measured:

- **Polling**: `Peer.step` and the Rust baseline skip the extra poll after a batch unless the endpoint is due at once.
- **Borrowed send**: `mp_send` uses `Endpoint::try_send_slice`, which over QUIC copies only the bytes it accepts, instead of copying the payload into a `Bytes` first.

Medians (interquartile range), up to 18 rounds:

|  | RTT p50, µs | RTT p99, µs | Bulk, MiB/s |
| --- | --- | --- | --- |
| Blood, before | 63.40 (62.82–64.11) | 100.96 (90.40–105.40) | 250.41 (247.96–252.86) |
| Blood, polling only | 58.52 (57.94–58.85) | 94.64 (83.64–98.59) | 253.55 (250.66–254.47) |
| Blood, both changes | 57.07 (56.56–57.77) | 93.31 (83.15–94.76) | 256.65 (254.69–259.03) |
| Rust, before | 59.81 (59.41–60.76) | 97.94 (82.91–99.15) | 261.24 (259.83–262.94) |
| Rust, now | 54.16 (53.82–54.65) | 88.89 (73.65–91.23) | 262.05 (260.32–266.58) |

Median of the per-round ratios (95% bootstrap interval). Below 1 is better for RTT, above 1 for bulk:

|  | Rounds | RTT p50 | RTT p99 | Bulk |
| --- | --- | --- | --- | --- |
| Blood: polling / before | 16 | 0.920 (0.913–0.934) | 0.971 (0.896–1.026) | 1.007 (0.999–1.020) |
| Blood: both / polling | 18 | 0.984 (0.974–0.990) | 0.982 (0.964–1.036) | 1.018 (1.006–1.021) |
| Blood: both / before | 16 | 0.903 (0.889–0.922) | 0.929 (0.878–0.981) | 1.021 (1.014–1.035) |
| Rust: now / before | 17 | 0.908 (0.900–0.916) | 0.904 (0.846–0.967) | 1.003 (0.993–1.015) |
| Blood / Rust, before | 16 | 1.060 (1.048–1.068) | 1.057 (0.977–1.184) | 0.958 (0.954–0.968) |
| Blood / Rust, now | 18 | 1.058 (1.046–1.067) | 1.050 (1.025–1.142) | 0.975 (0.970–0.983) |

- **Polling cuts Blood's p50 by about 8%**, in 16 of 16 rounds. The Rust baseline gains about as much, so this is a better drive loop, not a cheaper binding. Bulk shows no clear change.
- **Borrowed send adds about 1–3% to bulk.** Its effect on RTT is not established, see the layout check.
- **The binding still costs about 6% in p50 and 2.5% in bulk.** The bulk gap was about 4%; the p50 gap has not clearly moved. Received payloads are still copied out through `mp_poll_batch`, where the baseline shares `Bytes`.
- **The work matches.** Nothing blocked while timed. `strace -f -c` counts the same `sendmsg`, `recvmmsg` and `epoll_wait` calls in Blood and Rust to within four. Polling lowers `epoll_wait` from 46,870 to about 24,300 and `recvmmsg` from about 94,800 to 72,250; `sendmsg` stays at about 49,650. Borrowed send changes none of them.

### Code layout

Any rebuild moves code, which alone can shift results by a percent or two. Two checks on borrowed send, both with the new polling:

|  | Rounds | RTT p50 | RTT p99 | Bulk |
| --- | --- | --- | --- | --- |
| Against the new library with only the old `mp_send` body | 18 | 0.995 (0.981–1.004) | 0.995 (0.974–1.125) | 1.026 (1.022–1.042) |
| The same, Rust functions aligned to 64 bytes | 12 | 1.005 (1.000–1.024) | 1.013 (0.905–1.054) | 1.014 (0.997–1.021) |
| Against polling only, Rust functions aligned to 64 bytes | 12 | 0.993 (0.966–1.014) | 1.016 (0.984–1.107) | 1.012 (1.005–1.022) |

The p50 gain disappears here. The new library with the old `mp_send` body is itself 1.4% faster in p50 than polling only, although both copy the same way, so layout is the likely reason for the 0.984 above. The bulk gain stays positive but shrinks when aligned, and one interval then just includes 1.

### Busy sibling hyperthread

Twelve rounds with a loop copying 8 MiB buffers on the core's other hyperthread:

|  | RTT p50 | RTT p99 | Bulk |
| --- | --- | --- | --- |
| Blood: polling / before | 0.908 (0.893–0.915) | 0.920 (0.886–0.952) | 1.001 (0.998–1.005) |
| Blood: both / polling | 0.966 (0.960–0.989) | 0.963 (0.945–0.987) | 1.025 (1.019–1.031) |
| Blood: both / before | 0.887 (0.862–0.894) | 0.894 (0.862–0.916) | 1.027 (1.024–1.031) |
| Blood / Rust, now | 1.038 (1.026–1.060) | 1.045 (1.002–1.073) | 0.983 (0.974–0.989) |

Everything is slower (Blood with both changes: 77.13 µs p50, 155.71 MiB/s), but the gains hold. There was no layout control here, so the RTT gain from borrowed send is open here too.

### Method and caveats

- Each round ran every program once, in an order balanced so that each follows each other one equally often. The three sets (main, aligned, busy) ran one after another, so compare ratios across them, not absolute numbers.
- Outside the busy set, a run was repeated, up to eight times, if the sibling hyperthread was over 10% busy or a compiler was running when it ended: 61 of 166 main runs and 17 of 65 aligned ones were rejected. Three main slots never got a clean run, hence 16 or 17 rounds in some rows.
- The machine was not idle: about 15% busy overall, 8% of it the benchmark, with other builds and tests running during part of the main set. Leaving out runs above 20% keeps every conclusion for p50 and bulk.
- p99 varies widely between runs. Outside the busy set, only the combined change in Blood and the polling change in Rust clearly improve it.
- Both endpoints share one thread on loopback, so the rates include both sides' QUIC work and say nothing about a real network.

## Toolchain

`setup.sh` downloads the pinned Blood compiler and clang 21 (Ubuntu 26.04 x86_64) into a new directory under `~/tmp` and records it in `.toolchain`. `source env.sh` (bash) then puts `blood` on `PATH`. To remove it, delete the directory named in `.toolchain`, then `.toolchain` itself.
