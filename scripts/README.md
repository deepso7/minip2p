# scripts

Each script prints its usage when called without valid arguments; the environment and subcommands it does not print are below. The `justfile` and the workflows in `.github/workflows/` call most of them; run them from the repo root.

The `.ts` scripts are strict TypeScript run directly by Bun (`bun scripts/<name>.ts`, pinned in `.github/actions/setup-bun`) and use Effect for subprocesses, file I/O and typed errors; `runtime.ts` holds their shared plumbing. `pnpm test:scripts` runs their `*.test.ts` files with `bun test`, and `pnpm typecheck:scripts` typechecks them against `scripts/tsconfig.json`.

## Local dev and CI

| Script | Used by | What it does |
| --- | --- | --- |
| `affected.ts` | `ci.yml` (`plan`) | Computes diff-reachable crates, matrix rows, benches, fuzz, docs, and TS binding checks. |
| `affected.test.ts` | `ci.yml` (`checks`) | Unit tests for `affected.ts`, including cross-checks against `cargo tree`. |
| `check-comments.ts` | `just dev`, `just comments`, `ci.yml` (`checks`) | The implementation-comment ratchet against `comment-baseline.json`. |
| `check-invariants.ts` | `just dev`, `just invariants`, `ci.yml` (`checks`) | Enforces the layer DAG, sans-I/O, `unsafe` budget, and binding/matrix/fuzz/link sync; tested by `check-invariants.test.ts`. |
| `run-feature-matrix.sh` | `just check`, `just clippy`, `just test`, `just matrix`, `ci.yml`, `publish.yml` | Runs `check`, `clippy` or `test` over named feature-matrix rows (`ci`, `full`, `<row>`, `--rows <csv>`, optional `--shard i/n`; `list` prints them). |
| `check-targets.sh` | `just check-nostd`, `check-wasm`, `docs`, `package-check`, `ci.yml`, `publish.yml` | The no_std, wasm32, rustdoc and package lists. |
| `publish-order.ts` | `check-targets.sh package-check`, `publish-crates.sh` | Prints the publishable crates in dependency order. |
| `prune-caches.sh` | `ci.yml` (`prune-caches` on `main`) | Deletes superseded GitHub Actions caches per key group to stay under the 10 GiB cap. |
| `clean.sh` | `just clean`, `pnpm clean:all` | Removes build outputs, `node_modules`, Turbo caches and docs output. |

`check-targets.sh` subcommands:

- `nostd`: every `no_std` crate, and the Endpoint's portable feature sets, on a real `no_std` target (`thumbv7em-none-eabi`).
- `wasm`: the browser build's crates on `wasm32-unknown-unknown`.
- `docs`: rustdoc, with `-D warnings` where the docs are kept clean.
- `package-check [--allow-dirty]`: every published crate ships its README, and the publish order resolves.

## Benchmarks

| Script | Used by | What it does |
| --- | --- | --- |
| `run-benches.sh` | `just bench`, `just bench-ir`, `run-container-benches.sh` | Runs one pass of `bench/targets` and collects its result documents; the `ir` pass runs `BENCH_IR_JOBS` benches at a time (default: the core count, at most 4). |
| `build-benches.sh` | `just bench-build`, CI, `infra/bench/Dockerfile` | Builds the benches listed in `bench/targets` without running them. |
| `check-bench-ids.ts` | `just bench-build`, CI | Checks the IR bench ids against `bench-results.ts`. |
| `bench-results.ts` | `run-benches.sh`, `run-container-benches.sh`, the Node package's `bench` script, `bench.yml`, `check-bench-ids.ts`, `bench/bench-results.test.ts` | Normalizes results and compares a head run with its base. |
| `run-bench-container.sh` | `bench.yml` | Builds the bench image and runs the suite on this host. |
| `run-container-benches.sh` | `run-bench-container.sh` | Runs one pass inside the bench container. |
| `start-bench-runner.sh` | `bench.yml` | Wakes the on-demand EC2 bench instance (ADR 0025). |
| `rtt-sweep.sh` | `run-container-benches.sh` (entry point: `bench.yml`'s sweep input) | Runs the `endpoint_rtt` window sweeps over an emulated link. |

`run-bench-container.sh` runs from the trusted checkout's root and writes the result document (or a sweep's `rtt/` tree) and the container log to `target/bench-artifacts/`. Its environment:

- `BENCH_GIT_SHA` (required): the measured commit.
- `BENCH_CONTEXT`: the build context holding the measured code (default `.`).
- `BENCH_BASE_CONTEXT`, with `BENCH_BASE_GIT_SHA`: a base tree to measure alongside it. The result is then `base.json` and `head.json` instead of `current.json`, and both sides run with `MINIP2P_BENCH_QUICK=1` (ADR 0026).
- `BENCH_SWEEP`: `rtt-sweep.sh` sweep names, space-separated, or `all`, to run instead of the benchmarks; one tree only.
- `BENCH_RUN_ID`: names the images, containers and work directory (default: the GitHub run ID and attempt, or `local-<time>`).

`run-container-benches.sh` takes one pass: `ir`, `wall` or `node` runs that tier, `results` merges the tiers and prints the result document as a base64 `MINIP2P_BENCH_RESULTS=` line, and `sweep` runs `rtt-sweep.sh` and prints its logs as a `MINIP2P_SWEEP_RESULTS=` line. `build-benches.sh cook` cooks the same package and feature sets' dependencies with `cargo chef` (the bench image's dependency layer).

`rtt-sweep.sh` runs the sweeps in order, feeding each pick into the next: `quic-stream` picks S\*; `quic-connection` at S\* picks C\*; `quic-send` at S\* picks W\*; `quic-check` at (S\*, C\*, W\*); `yamux`; `retry`; then `secondary`, which runs `quic-check` and `yamux` on the `1g_20ms` profile and is recorded only. `yamux-check` is not in the default order: pass it by name to measure 256 KiB, 1,216 KiB and `TcpConfig::std_default()` against a large window, with loaded ping, on each profile in `MINIP2P_RTT_CHECK_PROFILES` (default `10m_20ms 100m_10ms 100m_100ms 1g_20ms 1g_1ms`). Logs and JSON lines land in `target/bench-results/rtt/`. Pass sweep names to run only those; the picks then come from `MINIP2P_RTT_STREAM`, `MINIP2P_RTT_CONNECTION` and `MINIP2P_RTT_SEND`. `MINIP2P_RTT_RUNS` sets the runs per point (default 5), and `MINIP2P_RTT_PROFILE` the profile the picks come from (default `100m_100ms`; any `<rate>m_<rtt>ms`, such as `100m_300ms`).

## Release

| Script | Used by | What it does |
| --- | --- | --- |
| `release.sh` | `just release` | Bumps versions, pushes, publishes the GitHub release, waits for the registries and checks the published Blood tag. |
| `verify-release-versions.sh` | `publish.yml` | Checks lockstep Rust and TypeScript versions and release tag alignment. |
| `publish-crates.sh` | `publish.yml` | Publishes workspace crates to crates.io in dependency order with idempotent retries. |
| `publish-npm-packages.sh` | `publish.yml` | Publishes packed `@minip2p/*` tarballs to npm with trusted publishing. |
| `build-blood-macos.sh` | `ci.yml`, `publish.yml` | Builds the Blood package's static library for macOS arm64, on any Mac with that Rust target. |
| `package-blood.sh` | `ci.yml`, `publish.yml` | Builds the Linux static library and assembles the Blood package from it and the macOS one. |
| `test-blood-package.sh` | `ci.yml`, `publish.yml` | Installs the built or published Blood package in a new project and runs the echo program. |
| `publish-blood.sh` | `publish.yml`, `release.sh` | Pushes the Blood package and its version tag to `deepso7/minip2p-blood`; `--verify` checks a published tag. |
| `build-node-musl.sh` | `bindings-native.yml`, `publish.yml` | Builds (and optionally tests with `--test`) Linux musl `@minip2p/node` addons in Docker. |
| `npm-trusted-publisher-web.sh` | by hand | Wizard for the npm trusted-publisher setup of `@minip2p/web`. |

### Blood package

`just release <version>` also publishes the [Blood binding](../bindings/blood/README.md). `publish.yml` builds the static library for macOS arm64 and, on Ubuntu 24.04, for Linux, and puts both in one package. On Ubuntu and on macOS arm64 it then installs the package in a new project and runs the echo program and its tests. Once the Rust tests pass too, it pushes the package to [deepso7/minip2p-blood](https://github.com/deepso7/minip2p-blood) and tests the published tag the same way, on Ubuntu. `release.sh` then checks that the tag has the right version, source commit and both static libraries.

When a pull request affects the package, `ci.yml` builds it the same way but publishes nothing. On Ubuntu it runs the same package test, then all of the binding's tests against the packaged library, including those the package leaves out. On macOS arm64 it doesn't install the package: it links the macOS library into the echo program and the binding's tests from this repository, and runs both.

Both workflows cross-compile the macOS library on Intel runners, because GitHub's arm64 ones are often unavailable for longer than a job may queue. Only the macOS tests wait for an arm64 runner: Blood has no Intel macOS build.

`build-blood-macos.sh` sets `MACOSX_DEPLOYMENT_TARGET` to 11.0, Rust's own default. Without it, the C objects are marked for the SDK's macOS version and the linker warns on older ones. With 13.0 or later, the proc macros Rust 1.91 builds don't load on macOS 27. It leaves the library unstripped: after Xcode's `strip -S`, linking a Blood program can fail with duplicate symbols.

Set up once, before the first release:

1. Create the public repository `deepso7/minip2p-blood`, without a README, license or `.gitignore`: the script refuses a `main` it did not publish.
2. Add an SSH deploy key with write access to that repository only.
3. Save its private key as the Actions secret `BLOOD_DEPLOY_KEY` in `deepso7/minip2p`.

`publish-blood.sh` pushes `main` and `v<version>` together or not at all, and never forces. The commit message records the source commit. If the tag already exists, the script succeeds without pushing when that commit matches and fails when it doesn't; it doesn't compare the packages, since builds may not be byte for byte the same. It also refuses a version that isn't newer than `main`. To resume a failed release, run `just release <version>` again after re-running the failed workflow jobs.

To try it without GitHub, set `MINIP2P_BLOOD_REMOTE` to a scratch bare repository.

## Relay container and installer

| Script | Used by | What it does |
| --- | --- | --- |
| `build-relay-release.sh` | `publish.yml`, `test-relay-container.sh` | Builds the static musl `minip2p-relay` binary. |
| `package-relay-server.sh` | `publish.yml`, `test-relay-container.sh`, `examples/relay-server/tests/release_archive.rs` | Packages the relay binary as a release archive. |
| `relay-builder.Dockerfile` | `test-relay-container.sh` | Toolchain image for the musl build. |
| `check-relay-image.sh` | `test-relay-container.sh`, `relay-container.yml` | Checks that a built relay image starts and keeps its identity. |
| `test-relay-container.sh` | CI | Builds, packages and checks the relay image end to end. |
| `test-relay-installer.sh` | CI | Tests the relay install script. |

`build-relay-release.sh TARGET` needs the Rust target installed (`rustup target add TARGET`) and musl-tools' `musl-gcc` for TARGET's architecture, so build on a native host. It prints the binary's path. `check-relay-image.sh IMAGE VERSION [PLATFORM]` runs a foreign-architecture image (`PLATFORM`, such as `linux/arm64`) under QEMU.
