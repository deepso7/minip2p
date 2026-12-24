# minip2p

Minimal sans-I/O libp2p implementation in Rust (`no_std + alloc` core crates, caller-driven, no `async`/`.await`). Pre-1.0: breaking API changes are fine.

## Commands

- `just dev` — workspace format check, comment ratchet, `scripts/check-invariants.ts`, workspace clippy, workspace nextest.
- `just test` — nextest + doctests + CI feature-matrix rows.
- `just clippy full` — lint every feature-matrix row before pushing feature-gated code.

## Architecture & Conventions

- Four layers (enforced by `scripts/check-invariants.ts`): L1 sans-I/O protocols/core (`crates/`), L2 orchestrators (`swarm`, `nat`, `relay-server`, `pubsub`), L3 transport adapters (`transports/`), L4 `Endpoint<P>` (`crates/minip2p`, unified across `std` and `Portable`) and bindings (`ffi-core`, `ffi`, `nodejs`, `web`, `blood-cabi`).
- The default swarm composes only Identify + ping + user-registered protocols; relay/AutoNAT/DCUtR policy belongs to the host.
- Keep rustdoc current on all public APIs, and keep `README.md` current for every published crate.
- YAGNI: simple solutions, lean on the type system, focused deterministic tests (no sleep-based timing).
- TypeScript: prefer Effect for application services, concurrency, resource management, and typed errors; keep it out of trivial pure code.
- Add the `bench` PR label when touching a perf-sensitive path. Never edit `code-ref/`.

## Process Safety & Read-Only Questions

- Kill only a PID you captured, or a listener from `lsof -nP -iTCP:<port> -sTCP:LISTEN -t` after checking its cwd with `lsof -a -p <pid> -d cwd -Fn`; never use `pkill -f` or `pgrep | kill`.
- Questions ("how hard", "should we", "why does", "can X do Y") get an answer, not edits.
