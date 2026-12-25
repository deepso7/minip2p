import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { Effect } from "effect";

import type { FeatureRoot } from "./affected.ts";
import {
  checkAsync,
  checkEvents,
  checkFeatures,
  checkFuzz,
  checkLayers,
  checkMarkdownLinks,
  checkNostd,
  checkSansIo,
  checkUnsafe,
  ENDPOINT_EVENT_FILE,
  FFI_EVENTS_FILE,
  FUZZ_WIRE_TARGET,
  GATE_STD,
  GATE_TEST,
  isFuzzed,
  isGate,
  LAYERS,
  removeGatedItems,
  stripRust,
  TS_TYPES_FILE,
  UNSAFE_ABI_FILE,
  UNSAFE_BUDGETS,
  UNSAFE_FILE,
  wireDecoders,
} from "./check-invariants.ts";
import type { Package } from "./check-invariants.ts";

const lines = (...text: string[]): string => `${text.join("\n")}\n`;

const pkg = (
  name: string,
  dir = "",
  deps: readonly string[] = []
): Package => ({ deps, dir, name });

let root = "";

const write = (rel: string, text: string): string => {
  const file = path.join(root, rel);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, text);
  return file;
};

const read = (rel: string): string =>
  readFileSync(path.join(root, rel), "utf-8");

const run = <A, E>(effect: Effect.Effect<A, E>): Promise<A> =>
  Effect.runPromise(effect);

beforeEach(() => {
  root = mkdtempSync(path.join(tmpdir(), "check-invariants-"));
});

afterEach(() => {
  rmSync(root, { force: true, recursive: true });
});

describe("stripRust", () => {
  test("blanks comments, strings and chars preserving layout", () => {
    const src = `\n${lines(
      "/// doc .await",
      String.raw`let a = "x.await \" async fn"; // async fn`,
      `/* outer /* inner */ unsafe */ let b = r#"unsafe "quoted""#;`,
      String.raw`let c = b'"'; let d = '\''; let e = br"async {";`
    )}`;
    const bare = stripRust(src);
    expect(bare.length).toBe(src.length);
    expect(bare.split("\n").length).toBe(src.split("\n").length);
    for (const word of ["await", "async", "unsafe", "quoted", "doc"]) {
      expect(bare).not.toContain(word);
    }
    expect(bare).toContain("let a =");
    expect(bare).toContain("let e =");
  });

  test("keeps lifetimes and optionally strings", () => {
    const src = `fn f<'a>(x: &'a str) -> char { let s = "std"; 'x' }`;
    expect(stripRust(src)).toContain("&'a str");
    expect(stripRust(src)).not.toContain("std");
    expect(stripRust(src, true)).toContain('"std"');
  });

  test("isGate", () => {
    expect(isGate("test", GATE_TEST)).toBe(true);
    expect(isGate('feature = "std"', GATE_STD)).toBe(true);
    expect(isGate('all(feature = "std", unix)', GATE_STD)).toBe(true);
    expect(isGate('any(test, feature = "std")', GATE_STD)).toBe(true);
    expect(
      isGate('all(any(test, feature = "std"), not(windows))', GATE_STD)
    ).toBe(true);
    expect(isGate('any(test, feature = "std")', GATE_TEST)).toBe(false);
    expect(isGate('feature = "std"', GATE_TEST)).toBe(false);
    expect(isGate('not(feature = "std")', GATE_STD)).toBe(false);
    expect(isGate('any(feature = "std", feature = "x")', GATE_STD)).toBe(false);
  });

  test("removeGatedItems blanks only gated items", () => {
    const src = `\n${lines(
      '#[cfg(feature = "std")]',
      "fn now() -> std::time::Instant { std::time::Instant::now() }",
      '#[cfg(not(feature = "std"))]',
      "fn kept() { keep_me(); }",
      "#[cfg(test)]",
      'mod tests { #[cfg(feature = "std")] fn inner() {} fn t() { std::thread::sleep(); } }',
      "fn after() {}"
    )}`;
    const bare = removeGatedItems(src, GATE_STD);
    expect(bare).not.toContain("Instant");
    expect(bare).not.toContain("thread");
    expect(bare).toContain("keep_me");
    expect(bare).toContain("fn after");
  });

  test("gated item inside a block stops at the block", () => {
    const src =
      "fn f() { #[cfg(test)] let x = 1 }\nfn g() { std::fs::read(); }";
    expect(removeGatedItems(src, GATE_TEST)).toContain("std::fs");
  });
});

const packages = (
  deps: Readonly<Record<string, readonly string[]>> = {}
): Package[] => [...LAYERS.keys()].map((name) => pkg(name, "", deps[name]));

describe("layers", () => {
  test("current classification passes", () => {
    const pkgs = packages().map((p) => {
      const layer = LAYERS.get(p.name);
      return layer !== null &&
        layer !== undefined &&
        layer <= 3 &&
        p.name !== "minip2p-core"
        ? pkg(p.name, "", ["minip2p-core"])
        : p;
    });
    expect(checkLayers(pkgs)).toEqual([]);
  });

  test("rejects upward and sideways edges", () => {
    const cases: Readonly<Record<string, readonly string[]>> = {
      "minip2p-core": ["minip2p-swarm"],
      "minip2p-quic": ["minip2p-rs"],
      "minip2p-rs": ["minip2p-test-support"],
      "minip2p-swarm": ["minip2p-nat"],
      "minip2p-tcp": ["minip2p-swarm"],
    };
    for (const [name, deps] of Object.entries(cases)) {
      const errors = checkLayers(packages({ [name]: deps }));
      expect(errors).toHaveLength(1);
      expect(errors[0]).toContain(`${name} (layer`);
    }
  });

  test("allows permitted edges", () => {
    const pkgs = [
      ...packages(),
      pkg("minip2p-nat", "", ["minip2p-swarm", "minip2p-relay"]),
      pkg("minip2p-quic", "", ["minip2p-webtransport", "minip2p-tls"]),
      pkg("minip2p-chat", "", ["minip2p-test-support"]),
    ];
    expect(checkLayers(pkgs)).toEqual([]);
  });

  test("unclassified and stale crates fail", () => {
    const pkgs = [
      ...packages().filter((p) => p.name !== "minip2p-ping"),
      pkg("minip2p-new"),
    ];
    const errors = checkLayers(pkgs);
    expect(errors.some((e) => e.includes("minip2p-new is unclassified"))).toBe(
      true
    );
    expect(errors.some((e) => e.includes("minip2p-ping is classified"))).toBe(
      true
    );
  });
});

describe("sans-io", () => {
  const pkgs = [pkg("minip2p-core", "core"), pkg("minip2p-tcp", "tcp")];

  beforeEach(() => {
    write(
      "core/src/lib.rs",
      lines(
        '#[cfg(feature = "std")]',
        "mod driver;",
        "#[cfg(test)]",
        '#[path = "lib_tests.rs"]',
        "mod tests;",
        "mod proto;",
        "/// Uses `std::net` in a doc comment only.",
        `pub fn f() -> &'static str { "std::fs" }`
      )
    );
    write("core/src/driver.rs", "use std::time::Instant;\nmod sub;\n");
    write("core/src/driver/sub.rs", "use std::net::UdpSocket;\n");
    write("core/src/lib_tests.rs", "use std::thread;\n");
    write(
      "core/src/proto.rs",
      '#[cfg(feature = "std")]\nfn now() { std::time::SystemTime::now(); }\n'
    );
    write("tcp/src/lib.rs", "use std::net::TcpStream;\n");
  });

  test("gated sources pass and other layers are skipped", async () => {
    expect(await run(checkSansIo(root, pkgs))).toEqual([]);
  });

  test("ungated I/O fails", async () => {
    write(
      "core/src/proto.rs",
      lines(
        "use std::time::{Duration, Instant};",
        "use std::{fs, io, mem, time};",
        '#[cfg(any(test, feature = "std"))]',
        "fn ok() { std::thread::yield_now(); }",
        "fn t() { let _ = time::Instant::now(); }",
        "fn r() { getrandom::fill(); }"
      )
    );
    const errors = await run(checkSansIo(root, pkgs));
    expect(errors).toHaveLength(4);
    expect(errors[0]).toStartWith("sans-io: core/src/proto.rs:1:");
    expect(errors[1]).toContain("std::{fs}");
    expect(errors[2]).toContain("time::Instant");
    expect(errors[3]).toContain("getrandom::");
  });
});

describe("async and unsafe", () => {
  const pkgs = [
    pkg("minip2p-a", "crates/a"),
    pkg("minip2p-quic", "transports/quic"),
    pkg("minip2p-nodejs", "crates/nodejs"),
    pkg("minip2p-blood-cabi", "crates/blood-cabi"),
  ];
  const files = ["crates/a/src/lib.rs", UNSAFE_FILE, UNSAFE_ABI_FILE];

  beforeEach(() => {
    write(
      "Cargo.toml",
      lines("[workspace.lints.rust]", 'unsafe_code = "forbid"')
    );
    write("crates/a/Cargo.toml", "[lints]\nworkspace = true\n");
    write("transports/quic/Cargo.toml", '[lints.rust]\nunsafe_code = "deny"\n');
    write("crates/nodejs/Cargo.toml", '[lints.rust]\nunsafe_code = "deny"\n');
    write(
      "crates/blood-cabi/Cargo.toml",
      '[lints.rust]\nunsafe_code = "deny"\n'
    );
    const abiUses = UNSAFE_BUDGETS.get(UNSAFE_ABI_FILE)?.keywords ?? 0;
    write(
      UNSAFE_ABI_FILE,
      lines(
        '#![expect(unsafe_code, reason = "a C ABI")]',
        "unsafe fn f() {}\n".repeat(abiUses)
      )
    );
    write(
      UNSAFE_FILE,
      lines(
        "#[expect(",
        "    unsafe_code,",
        '    reason = "one exception"',
        ")]",
        "fn f() { unsafe { g() } }"
      )
    );
    write(
      "crates/a/src/lib.rs",
      '/// `unsafe { }` and `x.await`\nfn f() { let _ = "async fn unsafe"; }\n'
    );
  });

  test("clean tree passes", async () => {
    expect(await run(checkAsync(root, files))).toEqual([]);
    expect(await run(checkUnsafe(root, pkgs, files))).toEqual([]);
  });

  test("async and await fail", async () => {
    write(
      "crates/a/src/lib.rs",
      lines(
        "async fn f() { g().await; let h = async move {}; let c = async || {}; let d = async |x| {}; }",
        "fn async_ok(r#async: u32) -> u32 { r#async | 1 }"
      )
    );
    expect(await run(checkAsync(root, files))).toHaveLength(5);
  });

  test("unsafe outside the budget fails", async () => {
    write("crates/a/src/lib.rs", "#[allow(unsafe_code)]\nunsafe fn f() {}\n");
    expect(await run(checkUnsafe(root, pkgs, files))).toHaveLength(2);
  });

  test("manifest lints fail", async () => {
    write("Cargo.toml", '[workspace.lints.rust]\nunsafe_code = "deny"\n');
    write("crates/a/Cargo.toml", "[package]\nname = 'a'\n");
    write("transports/quic/Cargo.toml", "[lints]\nworkspace = true\n");
    expect(await run(checkUnsafe(root, pkgs, files))).toHaveLength(3);
  });

  test("a second unsafe in the exception file fails", async () => {
    appendFileSync(path.join(root, UNSAFE_FILE), "fn h() { unsafe { i() } }\n");
    expect(await run(checkUnsafe(root, pkgs, files))).toEqual([
      `unsafe: ${UNSAFE_FILE} has 2 \`unsafe\` uses, expected 1`,
    ]);
  });

  test("the C ABI boundary's budget is exact", async () => {
    write(UNSAFE_ABI_FILE, "#![expect(unsafe_code)]\nunsafe fn f() {}\n");
    expect(await run(checkUnsafe(root, pkgs, files))).toEqual([
      `unsafe: ${UNSAFE_ABI_FILE} has 1 \`unsafe\` uses, expected 18`,
    ]);
  });
});

describe("no_std and feature sync", () => {
  const pkgs = [
    pkg("minip2p-core", "crates/core"),
    pkg("minip2p-rs", "crates/minip2p"),
    pkg("minip2p-ffi", "crates/ffi"),
  ];
  const nostdRoots: readonly FeatureRoot[] = [
    ["minip2p-core", false, []],
    ["minip2p-rs", false, ["relay"]],
  ];
  const features: Readonly<Record<string, readonly string[]>> = {
    "_peer-book": [],
    autonat: [],
    bench: ["std"],
    default: ["std", "quic"],
    discovery: [],
    mdns: [],
    pubsub: [],
    quic: ["std"],
    relay: ["autonat"],
    "relay-server": [],
    smoltcp: ["tcp", "mdns"],
    std: [],
    tcp: [],
  };

  beforeEach(() => {
    write(
      "scripts/check-targets.sh",
      lines(
        "nostd() {",
        "  run cargo check -p minip2p-core \\",
        "    -p minip2p-rs",
        "  for features in smoltcp,pubsub autonat relay relay-server mdns,discovery; do",
        '    run cargo check --features "$features" -p minip2p-rs',
        "  done",
        "}"
      )
    );
    write(
      "scripts/run-feature-matrix.sh",
      lines(
        "matrix=$(cat <<'EOF'",
        "relay|minip2p-rs|default|relay,tcp|ci",
        "everything|minip2p-rs|default|autonat,pubsub,discovery,mdns,relay-server,smoltcp,bench|ci",
        "other|minip2p-tcp|default|extra|ci",
        "EOF",
        ")"
      )
    );
    write(
      "crates/minip2p/Cargo.toml",
      `[features]\n${Object.entries(features)
        .map(([feature, deps]) => `"${feature}" = ${JSON.stringify(deps)}\n`)
        .join("")}`
    );
    write(
      "crates/core/src/lib.rs",
      '#![cfg_attr(not(feature = "std"), no_std)]\n'
    );
    write("crates/minip2p/src/lib.rs", "#![no_std]\n");
    write("crates/ffi/src/lib.rs", "pub fn f() {}\n");
  });

  test("in sync passes", async () => {
    expect(await run(checkNostd(root, pkgs, nostdRoots))).toEqual([]);
    expect(await run(checkFeatures(root))).toEqual([]);
  });

  test("an unlisted no_std crate fails", async () => {
    write("crates/ffi/src/lib.rs", "// #![no_std] in a comment\n#![no_std]\n");
    const errors = await run(checkNostd(root, pkgs, nostdRoots));
    expect(errors).toHaveLength(2);
    expect(errors.every((e) => e.includes("minip2p-ffi"))).toBe(true);
  });

  test("unmatrixed and non-portable features fail", async () => {
    appendFileSync(
      path.join(root, "crates/minip2p/Cargo.toml"),
      '"webrtc" = []\n'
    );
    write(
      "scripts/run-feature-matrix.sh",
      read("scripts/run-feature-matrix.sh").replace(
        "relay,tcp",
        "relay,tcp,webrtc"
      )
    );
    appendFileSync(
      path.join(root, "crates/minip2p/Cargo.toml"),
      '"unmatrixed" = []\n'
    );
    write(
      "scripts/check-targets.sh",
      lines(
        "nostd() {",
        "  # run cargo check --features pubsub -p minip2p-rs",
        "  for features in smoltcp autonat relay relay-server mdns,discovery; do",
        '    run cargo check --features "$features" -p minip2p-rs',
        "  done",
        "  for features in webrtc; do",
        "    run cargo check -p minip2p-rs",
        "  done",
        "}"
      )
    );
    const errors = await run(checkFeatures(root));
    expect(errors).toContain(
      "features: `unmatrixed` has no row in scripts/run-feature-matrix.sh"
    );
    expect(errors).toContain(
      "features: portable `pubsub` is missing from nostd() in scripts/check-targets.sh"
    );
    expect(errors).toContain(
      "features: portable `webrtc` is missing from nostd() in scripts/check-targets.sh"
    );
  });
});

describe("events", () => {
  beforeEach(() => {
    write(
      ENDPOINT_EVENT_FILE,
      lines(
        "pub enum EndpointEvent {",
        "    /// Doc with `Fake` text.",
        "    PeerReady { peer_id: PeerId, protocols: Vec<String> },",
        "    Error(Error),",
        '    #[cfg(feature = "relay-server")]',
        "    RelayServer(RelayServerEvent),",
        "    StreamWritable { stream: StreamKey },",
        "}"
      )
    );
    write(
      FFI_EVENTS_FILE,
      lines(
        'pub const DROPPED_ENDPOINT_EVENTS: &[&str] = &["RelayServer", "StreamWritable"];',
        "pub enum P2pEvent {",
        "    PeerReady { peer_id: String },",
        '    #[cfg(feature = "driver")]',
        "    EndpointError { detail: String },",
        "}",
        "fn convert_endpoint_event(event: EndpointEvent) -> Option<P2pEvent> {",
        "    match event {",
        "        EndpointEvent::PeerReady { peer_id, .. } => Some(todo!()),",
        "        EndpointEvent::Error(e) => Some(todo!()),",
        "        _ => None,",
        "    }",
        "}"
      )
    );
    write(
      TS_TYPES_FILE,
      lines(
        "export const P2pEvent_Tags = {",
        '  EndpointError: "EndpointError",',
        '  PeerReady: "PeerReady",',
        "} as const;"
      )
    );
  });

  test("in sync passes", async () => {
    expect(await run(checkEvents(root))).toEqual([]);
  });

  test("a new variant and a stale drop fail", async () => {
    write(
      FFI_EVENTS_FILE,
      read(FFI_EVENTS_FILE).replace('"StreamWritable"', '"Gone"')
    );
    const errors = await run(checkEvents(root));
    expect(errors).toHaveLength(2);
    expect(errors[0]).toContain("StreamWritable is neither converted");
    expect(errors[1]).toContain("lists Gone");
  });

  test("test-only matches do not count", async () => {
    write(
      FFI_EVENTS_FILE,
      `${read(FFI_EVENTS_FILE).replace(
        "EndpointEvent::Error(e) => Some(todo!()),",
        ""
      )}#[cfg(test)]\nmod tests { fn t() { EndpointEvent::Error(e); } }\n`
    );
    expect(await run(checkEvents(root))).toHaveLength(1);
  });

  test("a None arm must be listed in the dropped events", async () => {
    write(
      FFI_EVENTS_FILE,
      read(FFI_EVENTS_FILE).replace(
        "EndpointEvent::Error(e) => Some(todo!()),",
        "EndpointEvent::Error(error) => { drop(error); return None; }"
      )
    );
    const errors = await run(checkEvents(root));
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain("EndpointEvent::Error is neither converted");
  });

  test("tag drift and value mismatch fail", async () => {
    write(
      TS_TYPES_FILE,
      'export const P2pEvent_Tags = {\n  PeerReady: "PeerReady" + "Typo",\n  Extra: "Extra",\n};\n'
    );
    const errors = await run(checkEvents(root));
    expect(errors).toHaveLength(3);
    expect(
      errors.some((e) => e.includes('has value null, expected "PeerReady"'))
    ).toBe(true);
  });
});

describe("fuzz coverage", () => {
  const pkgs = [pkg("minip2p-relay", "relay"), pkg("minip2p-swarm", "swarm")];

  beforeEach(() => {
    write(
      "relay/src/lib.rs",
      lines(
        "pub fn decode_frame(input: &[u8]) -> Frame<'_> { todo!() }",
        "pub(crate) fn decode_private() {}",
        "impl HopMessage { pub fn decode(input: &[u8]) -> Self { Peer::decode(input) } }",
        "impl<'a> Wrapper<'a> for &'a Peer { }",
        "impl Peer {",
        "    pub fn decode(input: &[u8]) -> Self { todo!() }",
        "    fn parse_inner() {}",
        "}",
        "#[cfg(test)]",
        "mod tests { pub fn decode_fixture() {} }"
      )
    );
    write("swarm/src/lib.rs", "pub fn decode_unfuzzed() {}\n");
    write(
      FUZZ_WIRE_TARGET,
      lines(
        "fuzz_target!(|data: &[u8]| {",
        "    f(data);",
        "});",
        "fn f(data: &[u8]) {",
        "    if let Frame::Complete { payload } = minip2p_relay::decode_frame(data) {",
        "        let _ = HopMessage::decode(payload);",
        "    }",
        "}"
      )
    );
  });

  test("wire decoder keys", () => {
    const bare = removeGatedItems(read("relay/src/lib.rs"), GATE_TEST);
    expect(wireDecoders(bare, "minip2p_relay")).toEqual([
      "minip2p_relay::decode_frame",
      "HopMessage::decode",
      "Peer::decode",
    ]);
  });

  test("covered or allowlisted decoders pass", async () => {
    expect(
      await run(checkFuzz(root, pkgs, { "Peer::decode": "HopMessage::decode" }))
    ).toEqual([]);
  });

  test("unfuzzed decoders and a stale allowlist fail", async () => {
    const errors = await run(
      checkFuzz(root, pkgs, {
        "Gone::decode": "parent",
        "HopMessage::decode": "direct",
      })
    );
    expect(errors).toHaveLength(3);
    expect(errors[0]).toContain("Peer::decode is not exercised");
    expect(errors[1]).toContain("Gone::decode, which is not");
    expect(errors[2]).toContain("HopMessage::decode is fuzzed directly");
  });

  test("isFuzzed matches whole paths", () => {
    expect(
      isFuzzed(
        "minip2p_core::decode_frame",
        "minip2p_core::frame::decode_frame(x)"
      )
    ).toBe(true);
    expect(isFuzzed("Peer::decode", "HopPeer::decode(x)")).toBe(false);
  });

  test("a disconnected helper and a use import do not count", async () => {
    write(
      FUZZ_WIRE_TARGET,
      lines(
        "use minip2p_relay::decode_frame;",
        "fuzz_target!(|data: &[u8]| {",
        "    #[cfg(test)]",
        "    gated(data);",
        "    let _ = data;",
        "});",
        "fn gated(data: &[u8]) {",
        "    let _ = HopMessage::decode(data);",
        "}"
      )
    );
    const errors = await run(
      checkFuzz(root, pkgs, { "Peer::decode": "HopMessage::decode" })
    );
    expect(errors).toHaveLength(2);
    expect(
      errors.some((e) => e.includes("HopMessage::decode is not exercised"))
    ).toBe(true);
    expect(
      errors.some((e) =>
        e.includes("minip2p_relay::decode_frame is not exercised")
      )
    ).toBe(true);
  });
});

describe("markdown links", () => {
  test("links pass and fail", async () => {
    write(
      "crates/demo/README.md",
      "See [root](../../README.md) and `inline [x](missing.md)`.\n```md\n[fenced](missing.md)\n```\n"
    );
    write(
      "README.md",
      "External [site](https://example.com) and [anchor](#top).\n"
    );
    write("CHANGELOG.md", "See [readme](README.md).\n");
    expect(await run(checkMarkdownLinks(root))).toEqual([]);
    write("CHANGELOG.md", "Broken [doc](docs/adr/0001-gone.md).\n");
    write("AGENTS.md", "Broken [doc](docs/missing.md#sec).\n");
    const errors = await run(checkMarkdownLinks(root));
    expect(errors).toHaveLength(2);
    expect(errors[0]).toContain(
      "AGENTS.md:1 broken link `docs/missing.md#sec`"
    );
    expect(errors[1]).toContain(
      "CHANGELOG.md:1 broken link `docs/adr/0001-gone.md`"
    );
  });
});
