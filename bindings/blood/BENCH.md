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

Run at least twelve pairs on one quiet physical core, swapping which program goes first each time, and take the median of the per-pair ratios. Nothing may be compiling. Build both programs from the same source first: `--example` alone skips the static library, hence `--lib`, and the empty `--db` makes Blood link the new library. Building both packages in one command also gives the Rust baseline the features the Blood library turns on; without them it is faster, and the binding looks more expensive than it is. From the repository root in bash, with `CORE` a CPU whose sibling hyperthread is idle too (macOS has no `taskset`, so drop it there and expect more noise):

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

2026-12-27, i7-9750H laptop at a fixed 2.6 GHz (turbo off), Linux 7.0, everything pinned to CPU 2. Release builds without LTO. "Before" is `40110f89`, just before the binding covered more of the Rust API; "after" is `87db3315`. The benchmark opens plain endpoints, so relays, discovery, Gossipsub and the other additions are compiled in but not turned on. Rust is built with the same features as the Blood library of its commit.

Medians (interquartile range) of 12 rounds:

|  | RTT p50, µs | RTT p99, µs | Bulk, MiB/s |
| --- | --- | --- | --- |
| Blood, before | 58.79 (58.42–60.03) | 84.73 (76.65–93.68) | 249.64 (247.35–256.98) |
| Blood, after | 62.25 (61.96–63.43) | 97.16 (81.01–103.94) | 253.28 (251.13–255.94) |
| Rust, before | 54.05 (53.61–54.98) | 75.32 (69.86–80.70) | 264.39 (257.57–265.54) |
| Rust, after | 58.48 (57.78–59.07) | 83.04 (81.08–95.27) | 263.57 (257.95–266.18) |

Median of the per-round ratios (95% bootstrap interval). Below 1 is better for RTT, above 1 for bulk:

|  | RTT p50 | RTT p99 | Bulk |
| --- | --- | --- | --- |
| Blood / Rust, after | 1.065 (1.050–1.090) | 1.102 (1.003–1.194) | 0.964 (0.954–0.982) |
| Blood / Rust, before | 1.094 (1.077–1.106) | 1.057 (1.009–1.361) | 0.956 (0.928–0.978) |
| Blood: after / before | 1.051 (1.047–1.064) | 1.112 (1.030–1.147) | 1.012 (0.994–1.034) |
| Rust: after / before | 1.077 (1.063–1.103) | 1.139 (1.001–1.243) | 1.001 (0.988–1.013) |

- **The binding costs about 6.5% in p50 and 3.6% in bulk** over Rust with the same features. p99 is about 10% higher, but its interval almost reaches 1.
- **Blood's small-message latency got worse**: p50 by about 5% (3.5 µs), in 12 of 12 rounds, and p99 by about 11%, in 9 of 12. Bulk shows no clear change.
- **Rust slowed down too**, so the narrower p50 gap to Rust is not a faster binding.

### Where the latency went

A second set of 12 rounds, Rust only, swaps source and features separately. Ratios to Rust before:

|  | RTT p50 | RTT p99 | Bulk |
| --- | --- | --- | --- |
| Old source, new features | 1.065 (1.046–1.081) | 1.036 (0.972–1.094) | 1.003 (0.992–1.011) |
| New source, old features | 0.990 (0.971–1.015) | 0.947 (0.914–1.032) | 1.005 (0.999–1.012) |
| New source, new features | 1.066 (1.044–1.088) | 1.063 (1.012–1.207) | 0.999 (0.989–1.004) |

In Rust, compiling in the extra features accounts for the p50 cost, even with none turned on; the source changes show no clear effect. That probably explains most of Blood's loss too, but it was not measured there. Nor was it separated from code layout, which alone can shift results by a percent or two.

### Size

| Linux x86-64, bytes | Before | After | Change |
| --- | --- | --- | --- |
| Packaged static library, debug info stripped | 38,541,980 | 55,343,634 | +44% |
| Release `echo` program | 5,558,712 | 9,782,832 | +76% |

### Method and caveats

- Each round ran all four programs once, in an order balanced so that each follows each other one equally often. Absolute numbers from the two sets are not comparable.
- A run started only with no compiler running and the sibling hyperthread at most 10% busy, and was repeated if either no longer held when it ended: 20 of 68 runs were rejected in the first set, 6 of 54 in the second. The rest of the machine was not idle.
- No run blocked while timed.
- This is one laptop, one connection and one stream over loopback QUIC, with both endpoints on one thread. It says nothing about a real network, other transports, many connections, macOS, or the cost of a feature once it is turned on.

## Older results: polling and borrowed send

2026-12-25, on the same laptop and settings. These numbers predate the results above and don't describe the current binding. "Before" is `d1452594`. Two changes on top of it, uncommitted when measured and since landed in `9bdfc18f`:

- **Polling**: `Peer.step` and the Rust baseline skip the extra poll after a batch unless the endpoint is due at once.
- **Borrowed send**: `mp_send` uses `Endpoint::try_send_slice`, which over QUIC copies only the bytes it accepts, instead of copying the payload into a `Bytes` first.

Medians (interquartile range), up to 18 rounds:

|  | RTT p50, µs | RTT p99, µs | Bulk, MiB/s |
| --- | --- | --- | --- |
| Blood, before | 63.40 (62.82–64.11) | 100.96 (90.40–105.40) | 250.41 (247.96–252.86) |
| Blood, polling only | 58.52 (57.94–58.85) | 94.64 (83.64–98.59) | 253.55 (250.66–254.47) |
| Blood, both changes | 57.07 (56.56–57.77) | 93.31 (83.15–94.76) | 256.65 (254.69–259.03) |
| Rust, before | 59.81 (59.41–60.76) | 97.94 (82.91–99.15) | 261.24 (259.83–262.94) |
| Rust, polling | 54.16 (53.82–54.65) | 88.89 (73.65–91.23) | 262.05 (260.32–266.58) |

Median of the per-round ratios (95% bootstrap interval). Below 1 is better for RTT, above 1 for bulk:

|  | Rounds | RTT p50 | RTT p99 | Bulk |
| --- | --- | --- | --- | --- |
| Blood: polling / before | 16 | 0.920 (0.913–0.934) | 0.971 (0.896–1.026) | 1.007 (0.999–1.020) |
| Blood: both / polling | 18 | 0.984 (0.974–0.990) | 0.982 (0.964–1.036) | 1.018 (1.006–1.021) |
| Blood: both / before | 16 | 0.903 (0.889–0.922) | 0.929 (0.878–0.981) | 1.021 (1.014–1.035) |
| Rust: polling / before | 17 | 0.908 (0.900–0.916) | 0.904 (0.846–0.967) | 1.003 (0.993–1.015) |
| Blood / Rust, before | 16 | 1.060 (1.048–1.068) | 1.057 (0.977–1.184) | 0.958 (0.954–0.968) |
| Blood / Rust, both changes | 18 | 1.058 (1.046–1.067) | 1.050 (1.025–1.142) | 0.975 (0.970–0.983) |

- **Polling cut Blood's p50 by about 8%**, in 16 of 16 rounds. The Rust baseline gained about as much, so this was a better drive loop, not a cheaper binding. Bulk showed no clear change.
- **Borrowed send added about 1–3% to bulk.** Its effect on RTT is not established, see the layout check.
- **The binding then cost about 6% in p50 and 2.5% in bulk.** The bulk gap had been about 4%; the p50 gap had not clearly moved. Received payloads were still copied out through `mp_poll_batch`, where the baseline shared `Bytes`.
- **The work matched.** Nothing blocked while timed. `strace -f -c` counted the same `sendmsg`, `recvmmsg` and `epoll_wait` calls in Blood and Rust to within four. Polling lowered `epoll_wait` from 46,870 to about 24,300 and `recvmmsg` from about 94,800 to 72,250; `sendmsg` stayed at about 49,650. Borrowed send changed none of them.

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
| Blood / Rust, both changes | 1.038 (1.026–1.060) | 1.045 (1.002–1.073) | 0.983 (0.974–0.989) |

Everything is slower (Blood with both changes: 77.13 µs p50, 155.71 MiB/s), but the gains hold. There was no layout control here, so the RTT gain from borrowed send is open here too.

### Method and caveats of the older results

- Each round ran every program once, in an order balanced so that each follows each other one equally often. The three sets (main, aligned, busy) ran one after another, so compare ratios across them, not absolute numbers.
- Outside the busy set, a run was repeated, up to eight times, if the sibling hyperthread was over 10% busy or a compiler was running when it ended: 61 of 166 main runs and 17 of 65 aligned ones were rejected. Three main slots never got a clean run, hence 16 or 17 rounds in some rows.
- The machine was not idle: about 15% busy overall, 8% of it the benchmark, with other builds and tests running during part of the main set. Leaving out runs above 20% keeps every conclusion for p50 and bulk.
- p99 varies widely between runs. Outside the busy set, only the combined change in Blood and the polling change in Rust clearly improve it.
- Both endpoints share one thread on loopback, so the rates include both sides' QUIC work and say nothing about a real network.

## Toolchain

`setup.sh` downloads the pinned Blood compiler and clang 21 (Ubuntu 26.04 x86_64) into a new directory under `~/tmp` and records it in `.toolchain`. `source env.sh` (bash) then puts `blood` on `PATH`. To remove it, delete the directory named in `.toolchain`, then `.toolchain` itself.
