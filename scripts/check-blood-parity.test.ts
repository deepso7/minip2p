import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { Effect } from "effect";

import {
  bloodSurface,
  checkBloodParity,
  parityErrors,
  parityRows,
  protocolListErrors,
  rustSurface,
  textConstants,
} from "./check-blood-parity.ts";
import type { RustSurface } from "./check-blood-parity.ts";
import {
  GATE_TEST,
  loadPackages,
  removeGatedItems,
} from "./check-invariants.ts";

const REPO = path.resolve(import.meta.dir, "..");
const packages = await Effect.runPromise(loadPackages(REPO));
const stripped = new Map<string, string>();
/** Cached by content: the repository cases differ in one file each. */
const strip = (source: string): string => {
  const bare = stripped.get(source) ?? removeGatedItems(source, GATE_TEST);
  stripped.set(source, bare);
  return bare;
};
const run = <A, E>(effect: Effect.Effect<A, E>): Promise<A> =>
  Effect.runPromise(effect);

/**
 * The real repository's errors, with `from` replaced by `to` in its source.
 * Fails if `from` is nowhere in it, as the case would then test nothing.
 */
const checkRepo = async (from = "", to = ""): Promise<string[]> => {
  let edited = false;
  const errors = await run(
    checkBloodParity(REPO, packages, (source) => {
      if (from === "" || !source.includes(from)) {
        return strip(source);
      }
      edited = true;
      return strip(source.replace(from, to));
    })
  );
  expect(edited).toBe(from !== "");
  return errors;
};

const missing = (name: string): string =>
  `blood-parity: public Rust \`${name}\` has no row in bindings/blood/PARITY.md; decide what Blood does about it`;

describe("the repository", () => {
  test("has a decision for every public item", async () => {
    expect(await checkRepo()).toEqual([]);
  });

  const additions: readonly (readonly [string, string, string, string])[] = [
    [
      "a shared method",
      "    pub fn listen_all(",
      "    pub fn brand_new(&self) {}\n    pub fn listen_all(",
      "Endpoint::brand_new",
    ],
    [
      "a std-only method",
      "    pub fn wait_handle(",
      "    pub fn brand_new(&self) {}\n    pub fn wait_handle(",
      "Endpoint<Std>::brand_new",
    ],
    [
      "a feature-gated portable method",
      "    pub fn next_deadline(",
      '    #[cfg(feature = "relay")]\n    pub fn brand_new(&self) {}\n    pub fn next_deadline(',
      "Endpoint<Portable>::brand_new",
    ],
    [
      "a builder setter",
      "    pub fn agent_version(",
      "    pub fn brand_new(self) -> Self {}\n    pub fn agent_version(",
      "EndpointBuilder::brand_new",
    ],
    [
      "an event",
      "    Discovery(minip2p_discovery::DiscoveryEvent),",
      "    Discovery(minip2p_discovery::DiscoveryEvent),\n    BrandNew { size: u8 },",
      "EndpointEvent::BrandNew",
    ],
    [
      "a field of a covered event",
      "    StreamClosed { peer_id: PeerId, stream: StreamKey },",
      "    StreamClosed { peer_id: PeerId, stream: StreamKey, brand_new: u8 },",
      "EndpointEvent::StreamClosed.brand_new",
    ],
    [
      "a positional field of a covered event",
      "    Error(SwarmRuntimeError),",
      "    Error(SwarmRuntimeError, u8),",
      "EndpointEvent::Error.1",
    ],
    [
      "an export",
      "pub use builder::EndpointBuilder;",
      "pub use builder::EndpointBuilder;\npub const BRAND_NEW: u8 = 0;",
      "BRAND_NEW",
    ],
    [
      "a trait impl",
      "impl std::os::fd::AsRawFd for Endpoint {",
      "impl Clone for Endpoint {}\nimpl std::os::fd::AsRawFd for Endpoint {",
      "Endpoint<Std>: Clone",
    ],
  ];
  for (const [what, from, to, name] of additions) {
    test(`fails on ${what} without a row`, async () => {
      expect(await checkRepo(from, to)).toEqual([missing(name)]);
    });
  }

  for (const type of [
    "Event",
    "ControlEvent",
    "DiscoveryEvent",
    "EndpointEvent",
    "NatEvent",
    "PubsubEvent",
    "RelayServerEvent",
    "TransportEvent",
  ]) {
    test(`fails on a Blood ${type} without a row`, async () => {
      const open = `@derive(Copy)\npub enum ${type} {\n`;
      expect(
        await checkRepo(open, `${open}    BrandNew { size: u8 },\n`)
      ).toEqual([
        `blood-parity: Blood \`${type}.BrandNew\` is in no row of bindings/blood/PARITY.md`,
      ]);
    });
  }

  test("fails when a mapped Rust method, its use or a Blood name goes", async () => {
    const renamed = await checkRepo("    pub fn ping(", "    pub fn ping2(");
    expect(renamed).toHaveLength(2);
    expect(renamed[0]).toBe(missing("Endpoint::ping2"));
    expect(renamed[1]).toContain("`Endpoint::ping` is not public Rust");
    const unused = await checkRepo(".abandon_stream(", ".other(");
    expect(unused[0]).toEndWith(
      "crates/blood-cabi never uses `Endpoint::abandon_stream`"
    );
    const blood = await checkRepo(
      "pub fn Endpoint.finish(",
      "pub fn Endpoint.end("
    );
    expect(blood).toHaveLength(2);
    expect(blood[0]).toEndWith("Blood has no public `Endpoint.finish`");
    expect(blood[1]).toContain("Blood `Endpoint.end` is in no row");
  });
});

describe("rustSurface", () => {
  let root = "";
  const write = (rel: string, text: string): void => {
    const file = path.join(root, rel);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  };
  const surface = (lib: string, endpoint = ""): Promise<RustSurface> => {
    write("crates/minip2p/src/lib.rs", lib);
    write("crates/minip2p/src/endpoint.rs", endpoint);
    return run(
      rustSurface(
        root,
        [
          { deps: ["minip2p-dep"], dir: "crates/minip2p", name: "minip2p-rs" },
          { deps: [], dir: "crates/dep", name: "minip2p-dep" },
        ],
        strip
      )
    );
  };

  beforeEach(() => {
    root = mkdtempSync(path.join(tmpdir(), "check-blood-parity-"));
    write("crates/dep/src/lib.rs", "");
  });
  afterEach(() => {
    rmSync(root, { force: true, recursive: true });
  });

  test("follows globs, aliases and other crates, and skips private and test items", async () => {
    write(
      "crates/dep/src/lib.rs",
      "pub struct Limits {\n    pub max: Vec<u8>,\n    pub(crate) inner: u8,\n    hidden: u8,\n}\n"
    );
    const found = await surface(
      "mod endpoint;\npub use endpoint::*;\npub use minip2p_dep::{Limits as Caps};\n",
      [
        "pub enum Kind {\n    #[doc(hidden)]\n    A(u8, u8),\n    B { x: u8, y: u8 },\n}",
        "pub struct Endpoint<P>(P);",
        "pub(crate) struct Inner;",
        "impl<P: Fn() -> u8> Endpoint<P>\nwhere\n    P: Copy,\n{",
        "    pub const fn one() {}",
        "    pub(crate) fn two() {}",
        "    fn three() {}",
        "    #[cfg(test)]\n    pub fn four() {}",
        "}",
        "impl<E, C> Endpoint<Portable<E, C>> {\n    #[inline]\n    pub fn five() {}\n}",
        "impl From<u8> for &mut Endpoint {}",
      ].join("\n")
    );
    expect([...found.exports]).toEqual(["Kind", "Endpoint", "Caps"]);
    expect(found.members.get("Caps")).toEqual(["Caps.max"]);
    expect(found.members.get("Kind")).toEqual([
      "Kind::A",
      "Kind::A.0",
      "Kind::A.1",
      "Kind::B",
      "Kind::B.x",
      "Kind::B.y",
    ]);
    expect([...found.methods]).toEqual([
      "Endpoint::one",
      "Endpoint<Portable>::five",
      "Endpoint<Std>: From",
    ]);
  });

  test("numbers public tuple fields by position", async () => {
    const found = await surface(
      [
        "pub struct Pair<F: Fn(u8, u8) -> u8>(pub Map<u8, F>, u8, #[doc(hidden)] pub u8)\nwhere\n    F: Copy;",
        "pub struct Hidden(u8, pub(crate) u8);",
        "pub struct Unit;",
        "pub struct Named<F: Fn(u8)> {\n    pub call: F,\n}",
        "pub enum Kind {\n    A(Map<u8, u8>, #[from] fn(u8, u8) -> u8),\n    B = (1),\n    C(),\n}",
      ].join("\n")
    );
    expect(Object.fromEntries(found.members)).toEqual({
      Hidden: [],
      Kind: ["Kind::A", "Kind::A.0", "Kind::A.1", "Kind::B", "Kind::C"],
      Named: ["Named.call"],
      Pair: ["Pair.0", "Pair.2"],
      Unit: [],
    });
  });

  test("reads inline modules, whose macros may only be values or definitions", async () => {
    const found = await surface(
      "mod endpoint;\n",
      [
        "mod inner {",
        "    macro_rules! local {\n        () => {};\n    }",
        '    const TEXT: &str =\n        concat!("a", "b");',
        "    fn run() {\n        local!();\n    }",
        "    // setters!();",
        "    // mod gone;",
        "    #[cfg(test)]\n    mod tests;",
        "    mod empty {}",
        "    #[cfg(test)]\n    setters!();",
        "    impl Endpoint {\n        pub fn one() {\n            local!();\n        }\n    }",
        "}",
        "mod empty {}",
      ].join("\n")
    );
    expect([...found.methods]).toEqual(["Endpoint<Std>::one"]);
  });

  test("fails rather than miss what it can't read", async () => {
    const failing: readonly (readonly [string, string])[] = [
      ["impl Endpoint {\n    methods!();\n}", "can't see what `methods!`"],
      ["setters! { a }", "can't see what `setters!`"],
      ["mod inner {\n    setters!();\n}", "adds to mod inner"],
      [
        "mod a {\n    mod b {\n        #[rustfmt::skip]\n        x::y! { a }\n    }\n}",
        "`x::y!` adds to mod b",
      ],
      ["mod a {\n    fn b() {}\n    setters!();\n}", "adds to mod a"],
      [
        "mod a {\n    #[macro_export]\n    macro_rules! b { () => {} }\n}",
        "can't see what `macro_rules!`",
      ],
      ["impl Endpoint<Wasm> {\n    pub fn a() {}\n}", "unknown platform"],
      ["pub auto trait A {}", "can't read public item"],
      ["mod gone;", "no file for `mod gone`"],
      ["mod a {\n    mod b;\n}", "can't follow `mod b;` inside inline `mod a`"],
      [
        "mod a {\n    pub mod b {\n        pub(crate) mod c;\n    }\n}",
        "can't follow `mod c;` inside inline `mod b`",
      ],
    ];
    for (const [source, message] of failing) {
      // oxlint-disable-next-line no-await-in-loop -- Each case rewrites the same fixture.
      await expect(surface("mod endpoint;\n", source)).rejects.toThrow(message);
    }
    await expect(surface("pub use minip2p_dep::Gone;\n")).rejects.toThrow(
      "can't find the definition of export Gone"
    );
  });
});

describe("parityErrors", () => {
  const rust: RustSurface = {
    exports: new Set(["Limits"]),
    members: new Map([["Limits", ["Limits.max"]]]),
    methods: new Set(["Endpoint::poll"]),
  };
  const blood = bloodSurface(
    "pub fn Endpoint.poll() {}\npriv fn hidden() {}\npub enum Event {\n    Data { key: u64 },\n}\n"
  );
  const check = (...rows: string[]): string[] =>
    parityErrors(
      parityRows(
        [
          "| Rust | Blood | Status | Notes |",
          "| --- | --- | --- | --- |",
          "| `Endpoint::poll` | `Endpoint.poll`, `Event.{Data}`, `Event` | covered | |",
          ...rows,
        ].join("\n")
      ),
      rust,
      blood,
      "endpoint.poll()"
    ).map((error) => error.replace("bindings/blood/PARITY.md", "MAP"));

  test("asks for a type's members once Blood has the type", () => {
    expect(check("| `Limits` | | gap | |")).toEqual([]);
    expect(check("| `Limits` | `Event` | partial | Some |")).toEqual([
      missing("Limits.max").replace("bindings/blood/PARITY.md", "MAP"),
    ]);
  });

  test("rejects rows that contradict themselves", () => {
    const gap = "| `Limits` | | gap | |";
    expect(check("| `Limits` | | done | |")[0]).toContain("unknown status");
    expect(check("| `Limits` | `Event` | gap | |")[0]).toContain("no Blood");
    expect(check("| `Limits` | | equivalent | Why |")[0]).toContain("a Blood");
    expect(check("| `Limits` | | n/a | |")[0]).toContain("needs a note");
    expect(check(gap, gap)[0]).toContain("already on line 4");
    expect(check("| `Limits` | `hidden` | equivalent | Why |")[0]).toContain(
      "Blood has no public `hidden`"
    );
    expect(check(gap, "| | `Event` | covered | |")[0]).toContain(
      "name no Rust"
    );
    expect(() => check("| `Limits` | gap | |")).toThrow("needs four cells");
  });
});

const constants = (source: string): Map<string, string[]> =>
  textConstants(source, strip(source));

describe("protocolListErrors", () => {
  const rust = constants(
    [
      '// pub const A_IDS: [&str; 1] = ["/commented/1"];',
      'pub const ONE: &str = "/one/1";',
      'pub const TWO: &str = "/two/1";',
      "pub const A_IDS: [&str; 2] = [ONE, crate::two::TWO];",
      'pub const B_IDS: &[&str] = &[\n    ONE,\n    "/three/1",\n];',
    ].join("\n")
  );
  const check = (list: string): string[] =>
    protocolListErrors(constants(`pub const ${list}\n`), rust);

  test("accepts equal lists and nothing else", () => {
    expect(check('A_IDS: [str; 2] = ["/one/1", "/two/1"]')).toEqual([]);
    expect(check('B_IDS: [str; 2] = ["/one/1", "/three/1"]')).toEqual([]);
    for (const ids of [
      '"/two/1", "/one/1"',
      '"/one/1"',
      '"/one/1", "/two/2"',
    ]) {
      expect(check(`A_IDS: [str; 2] = [${ids}]`)).toEqual([
        'blood-parity: Blood `A_IDS` must be Rust\'s: "/one/1", "/two/1"',
      ]);
    }
    expect(check('C_IDS: [str; 1] = ["/one/1"]')[0]).toContain("no such list");
  });

  test("fails on a Rust constant it can't find", () => {
    const gone = constants("pub const A_IDS: [&str; 1] = [GONE];");
    expect(() => protocolListErrors(gone, gone)).toThrow("constant GONE");
  });
});
