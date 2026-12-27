/**
 * Mechanically enforce minip2p's repository invariants.
 *
 * Each check turns an architectural or release rule into a CI failure:
 *
 * - the four-layer dependency DAG, with every workspace crate classified;
 * - sans-I/O purity of layer 1 and 2 sources outside `std`/test gates;
 * - no `async` or `.await` in Rust;
 * - the exact `unsafe_code` budget (one socket call, the Blood C ABI boundary,
 *   and napi-rs only);
 * - `no_std` crates listed in check-targets.sh and affected.ts;
 * - minip2p-rs features covered by the feature matrix and the `no_std` checks;
 * - `EndpointEvent`, `P2pEvent`, and TypeScript `P2pEvent_Tags` in step;
 * - fuzz coverage of every public layer 1 wire decoder from `fuzz_target!`;
 * - every public Rust endpoint API decided on in the Blood parity mapping;
 * - relative markdown links in root docs and READMEs resolve on disk.
 *
 * Run from anywhere; exits non-zero and lists every violation found.
 *
 * @module
 */

import { existsSync, realpathSync } from "node:fs";
import path from "node:path";

import { Console, Data, Effect } from "effect";
import type { Schema } from "effect";

import { NOSTD_ROOTS } from "./affected.ts";
import type { FeatureRoot } from "./affected.ts";
import { checkBloodParity } from "./check-blood-parity.ts";
import type { ParityError } from "./check-blood-parity.ts";
import {
  compareStrings,
  escapeRegExp,
  isDirectory,
  isFile,
  loadCargoMetadata,
  readText,
  runCommand,
  runMain,
  sortedStrings,
  splitLines,
} from "./runtime.ts";
import type { CommandError, FileError } from "./runtime.ts";

const ROOT = path.resolve(import.meta.dir, "..");

/** Layer of every workspace crate; `null` marks auxiliary crates. */
export const LAYERS: ReadonlyMap<string, number | null> = new Map([
  ["minip2p-identity", 1],
  ["minip2p-core", 1],
  ["minip2p-smoltcp", 1],
  ["minip2p-transport", 1],
  ["minip2p-tls", 1],
  ["minip2p-multistream-select", 1],
  ["minip2p-secure-mux", 1],
  ["minip2p-circuit", 1],
  ["minip2p-ping", 1],
  ["minip2p-identify", 1],
  ["minip2p-relay", 1],
  ["minip2p-mdns", 1],
  ["minip2p-discovery", 1],
  ["minip2p-swarm", 2],
  ["minip2p-nat", 2],
  ["minip2p-relay-server", 2],
  ["minip2p-pubsub", 2],
  ["minip2p-quic", 3],
  ["minip2p-tcp", 3],
  ["minip2p-webtransport", 3],
  ["minip2p-rs", 4],
  ["minip2p-ffi-core", 4],
  ["minip2p-ffi", 4],
  ["minip2p-nodejs", 4],
  ["minip2p-web", 4],
  ["minip2p-blood-cabi", 4],
  ["minip2p-test-support", null],
  ["minip2p-example-common", null],
  ["minip2p-chat", null],
  ["minip2p-mdns-demo", null],
  ["minip2p-peer", null],
  ["minip2p-relay-server-example", null],
]);

const ALLOWED_LAYERS: ReadonlyMap<number, ReadonlySet<number>> = new Map([
  [1, new Set([1])],
  [2, new Set([1, 2])],
  [3, new Set([1, 3])],
  [4, new Set([1, 2, 3, 4])],
]);

const LAYER_OVERRIDES: ReadonlyMap<string, ReadonlySet<number>> = new Map([
  ["minip2p-swarm", new Set([1])],
]);

const SANS_IO_FORBIDDEN =
  /\bstd::(?:net|thread|fs)\b|\bstd::time::(?:Instant|SystemTime)\b|\bstd::time::\{[^}]*\b(?:Instant|SystemTime)\b|\bgetrandom(?:::|\s*;|\s+as\b)/gu;
const SANS_IO_GROUPED_STD = /\bstd::\{/gu;
const SANS_IO_GROUPED_ITEM =
  /\b(?:net|thread|fs)\b|\btime::(?:Instant|SystemTime)\b|\btime::\{[^}]*\b(?:Instant|SystemTime)\b/gu;
const SANS_IO_TIME_MOD = /\bstd::time(?:\s+as\s+(?<alias>\w+))?\s*;/gu;
const SANS_IO_GROUPED_TIME_MOD =
  /(?:^|,)\s*time(?:\s+as\s+(?<alias>\w+))?\s*(?=,|$)/gu;

const RUST_ROOTS = ["crates/", "transports/", "examples/", "fuzz/"] as const;

const ASYNC_PATTERN = /(?<!r#)\basync\s+(?:fn|move|\{|\|)|\.await\b/gu;

/** How much `unsafe` a budgeted file has, counted exactly. */
export interface UnsafeBudget {
  /** `allow(unsafe_code)` and `expect(unsafe_code)` attributes. */
  readonly attributes: number;
  /** `unsafe` keywords: blocks, functions, and `#[unsafe(...)]`. */
  readonly keywords: number;
}

/** The QUIC adapter's one `unsafe` call (ADR 0019). */
export const UNSAFE_FILE = "transports/quic/src/socket.rs";
/** The Blood binding's C ABI boundary. */
export const UNSAFE_ABI_FILE = "crates/blood-cabi/src/abi.rs";
/**
 * The only files allowed `unsafe`. The C ABI's 38 uses are 18 `no_mangle`
 * exports, 8 functions that take a pointer, and the 12 blocks that turn those
 * pointers into slices.
 */
export const UNSAFE_BUDGETS: ReadonlyMap<string, UnsafeBudget> = new Map([
  [UNSAFE_FILE, { attributes: 1, keywords: 1 }],
  [UNSAFE_ABI_FILE, { attributes: 1, keywords: 38 }],
]);
const NO_UNSAFE: UnsafeBudget = { attributes: 0, keywords: 0 };
const UNSAFE_LINT_EXCEPTIONS: ReadonlySet<string> = new Set([
  "minip2p-quic",
  "minip2p-nodejs",
  "minip2p-blood-cabi",
]);
const UNSAFE_ATTR = /\b(?:allow|expect)\(\s*unsafe_code\b/gu;
const UNSAFE_KEYWORD = /\bunsafe\b/gu;

const NO_STD_ATTR =
  /#!\[(?:cfg_attr\(\s*not\(\s*feature\s*=\s*"std"\s*\)\s*,\s*no_std\s*\)|no_std)\]/u;

const ENDPOINT_PACKAGE = "minip2p-rs";
const UNMATRIXED_FEATURES: ReadonlySet<string> = new Set([
  "default",
  "std",
  "_peer-book",
  "quic",
]);
const NON_PORTABLE_FEATURES: ReadonlySet<string> = new Set([
  "default",
  "std",
  "quic",
  "bench",
  "_peer-book",
]);

/** Where `EndpointEvent` is declared. */
export const ENDPOINT_EVENT_FILE =
  "crates/minip2p/src/portable/event_stream.rs";
/** Where `P2pEvent` and its conversions live. */
export const FFI_EVENTS_FILE = "crates/ffi-core/src/events.rs";
/** Where the TypeScript `P2pEvent_Tags` live. */
export const TS_TYPES_FILE = "bindings/ts/core/src/types.ts";

/** The fuzz target that must reach every public layer 1 wire decoder. */
export const FUZZ_WIRE_TARGET = "fuzz/fuzz_targets/wire_inputs.rs";
const WIRE_DECODER =
  /\bpub\s+(?:const\s+)?fn\s+(?<decoder>(?:decode|parse|from_bytes)\w*)/gu;

/** Decoders fuzzed through a parent decoder, and which one. */
export const FUZZED_VIA_PARENT: Readonly<Record<string, string>> = {
  "Limit::decode": "HopMessage::decode and StopMessage::decode",
  "Peer::decode": "HopMessage::decode and StopMessage::decode",
  "PeerId::from_bytes": "Multiaddr text parsing (/p2p)",
  "Reservation::decode": "HopMessage::decode",
  "minip2p_core::decode_frame":
    "minip2p_relay::decode_frame and dcutr::decode_frame",
  "minip2p_identity::decode_base16": "Multiaddr text parsing (/certhash)",
  "minip2p_identity::decode_base32": "Multiaddr text parsing (/p2p, /certhash)",
  "minip2p_identity::decode_base58btc":
    "Multiaddr text parsing (/p2p, /certhash)",
};

const MD_LINK = /(?<!!)\[[^\]]+\]\((?<target>[^)\s]+)(?:\s+"[^"]*")?\)/gu;
const MD_LINK_ROOTS = [
  "AGENTS.md",
  "CHANGELOG.md",
  "README.md",
  "crates",
  "docs",
  "transports",
  "examples",
  "infra",
  "bindings/ts",
  "tests",
  "scripts",
] as const;
const MD_SKIPPED_DIRS: ReadonlySet<string> = new Set([
  ".blume",
  ".blume-verify",
  "target",
  "node_modules",
  "dist",
  "build",
  "lib",
]);
const EXTERNAL_LINK = /^(?:https?:\/\/|mailto:|#)/u;

/** `cfg` atoms that gate test-only code. */
export const GATE_TEST: ReadonlySet<string> = new Set(["test"]);
/** `cfg` atoms that gate test-only or `std`-only code. */
export const GATE_STD: ReadonlySet<string> = new Set([
  "test",
  'feature = "std"',
]);

/** A workspace member: name, repo-relative directory, internal normal deps. */
export interface Package {
  readonly deps: readonly string[];
  readonly dir: string;
  readonly name: string;
}

/** A source file did not have the shape a check expects. */
export class InvariantError extends Data.TaggedError("InvariantError")<{
  readonly message: string;
}> {}

/** Anything that can stop the checker before it reports violations. */
export type CheckError =
  | CommandError
  | FileError
  | InvariantError
  | ParityError
  | Schema.SchemaError;

const fail = (message: string): never => {
  throw new InvariantError({ message });
};

const attempt = <A>(evaluate: () => A): Effect.Effect<A, InvariantError> =>
  Effect.try({
    catch: (cause) =>
      cause instanceof InvariantError
        ? cause
        : new InvariantError({ message: String(cause) }),
    try: evaluate,
  });

const toPosix = (file: string): string => file.split(path.sep).join("/");

const codeUnits = (text: string): string[] => {
  const units: string[] = [];
  for (let index = 0; index < text.length; index += 1) {
    units.push(text.charAt(index));
  }
  return units;
};

/** Workspace members from `cargo metadata --no-deps`. */
export const loadPackages = (
  root: string = ROOT
): Effect.Effect<Package[], CommandError | Schema.SchemaError> =>
  Effect.map(loadCargoMetadata(root), (metadata) => {
    const realRoot = realpathSync(root);
    const names = new Set(metadata.packages.map((pkg) => pkg.name));
    return metadata.packages.map((pkg) => ({
      deps: sortedStrings(
        new Set(
          pkg.dependencies
            .filter((dep) => dep.kind === null && names.has(dep.name))
            .map((dep) => dep.name)
        )
      ),
      dir: toPosix(
        path.relative(realRoot, realpathSync(path.dirname(pkg.manifest_path)))
      ),
      name: pkg.name,
    }));
  });

const RAW_STRING = /b?r(?<hashes>#*)"/uy;
const CHAR_LITERAL =
  /'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'/uy;
const NON_ASCII_WORD = /^[\p{L}\p{N}]$/u;
const IDENT_START = /^[\p{L}_]$/u;

const isWordChar = (char: string): boolean => {
  const code = char.codePointAt(0) ?? 0;
  if (code < 128) {
    return (
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      code === 95
    );
  }
  return NON_ASCII_WORD.test(char);
};

const stickyMatch = (
  pattern: RegExp,
  text: string,
  index: number
): RegExpExecArray | null => {
  pattern.lastIndex = index;
  return pattern.exec(text);
};

const blockCommentEnd = (src: string, start: number): number => {
  let depth = 1;
  let end = start + 2;
  while (end < src.length && depth > 0) {
    if (src.startsWith("/*", end)) {
      depth += 1;
      end += 2;
    } else if (src.startsWith("*/", end)) {
      depth -= 1;
      end += 2;
    } else {
      end += 1;
    }
  }
  return end;
};

const rustCommentEnd = (src: string, index: number): number | undefined => {
  if (src.startsWith("//", index)) {
    const newline = src.indexOf("\n", index);
    return newline === -1 ? src.length : newline;
  }
  return src.startsWith("/*", index) ? blockCommentEnd(src, index) : undefined;
};

const quotedEnd = (src: string, index: number): number => {
  let end = index + 1;
  while (end < src.length && src[end] !== '"') {
    end += src[end] === "\\" ? 2 : 1;
  }
  return end + 1;
};

const rustLiteralEnd = (src: string, index: number): number | undefined => {
  const char = src.charAt(index);
  const raw =
    char === "b" || char === "r" ? stickyMatch(RAW_STRING, src, index) : null;
  if (raw) {
    const close = `"${raw.groups?.hashes ?? ""}`;
    const found = src.indexOf(close, index + raw[0].length);
    return found === -1 ? src.length : found + close.length;
  }
  if (char === '"') {
    return quotedEnd(src, index);
  }
  const literal = char === "'" ? stickyMatch(CHAR_LITERAL, src, index) : null;
  return literal ? index + literal[0].length : undefined;
};

/**
 * `src` with Rust comments (and string/char literals unless `keepStrings`)
 * blanked. The result has the same length and line structure as `src`, so
 * offsets and line numbers carry over.
 */
export const stripRust = (src: string, keepStrings = false): string => {
  const out = codeUnits(src);
  const n = src.length;
  const blank = (start: number, end: number): void => {
    for (let index = start; index < Math.min(end, n); index += 1) {
      if (out[index] !== "\n") {
        out[index] = " ";
      }
    }
  };
  let index = 0;
  while (index < n) {
    const commentEnd = rustCommentEnd(src, index);
    const literalEnd =
      commentEnd === undefined ? rustLiteralEnd(src, index) : undefined;
    if (commentEnd !== undefined) {
      blank(index, commentEnd);
      index = commentEnd;
    } else if (literalEnd !== undefined) {
      if (!keepStrings) {
        blank(index, literalEnd);
      }
      index = literalEnd;
    } else if (isWordChar(src.charAt(index))) {
      while (index < n && isWordChar(src.charAt(index))) {
        index += 1;
      }
    } else {
      index += 1;
    }
  }
  return out.join("");
};

/** Index of the delimiter matching `text[openIdx]`, or `-1` if unbalanced. */
export const matchingDelim = (
  text: string,
  openIdx: number,
  open: string,
  close: string
): number => {
  let depth = 0;
  for (let index = openIdx; index < text.length; index += 1) {
    const char = text[index];
    if (char === open) {
      depth += 1;
    } else if (char === close) {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
};

const splitTopLevel = (text: string): string[] => {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === "(") {
      depth += 1;
    } else if (char === ")") {
      depth -= 1;
    } else if (char === "," && depth === 0) {
      const part = text.slice(start, index).trim();
      if (part) {
        parts.push(part);
      }
      start = index + 1;
    }
  }
  const tail = text.slice(start).trim();
  if (tail) {
    parts.push(tail);
  }
  return parts;
};

/** Whether `cfg(condition)` only compiles when one of `atoms` holds. */
export const isGate = (
  condition: string,
  atoms: ReadonlySet<string>
): boolean => {
  const cond = condition
    .trim()
    .replaceAll(/\s+/gu, " ")
    .replaceAll("( ", "(")
    .replaceAll(" )", ")");
  if (atoms.has(cond)) {
    return true;
  }
  const wraps = (prefix: string): boolean =>
    cond.startsWith(prefix) &&
    matchingDelim(cond, 3, "(", ")") === cond.length - 1;
  if (wraps("all(")) {
    return splitTopLevel(cond.slice(4, -1)).some((part) => isGate(part, atoms));
  }
  if (wraps("any(")) {
    const parts = splitTopLevel(cond.slice(4, -1));
    return parts.length > 0 && parts.every((part) => isGate(part, atoms));
  }
  return false;
};

const CFG_ATTR = /#\[\s*cfg\s*\((?<condition>.*?)\)\s*\]/gsu;
const INNER_CFG = /#!\[\s*cfg\s*\((?<condition>.*?)\)\s*\]/gsu;

const blockEnd = (bare: string, start: number): number => {
  let braces = 0;
  for (let index = start; index < bare.length; index += 1) {
    if (bare[index] === "{") {
      braces += 1;
    } else if (bare[index] === "}") {
      braces -= 1;
      if (braces === 0) {
        return index + 1;
      }
    }
  }
  return bare.length;
};

const itemEnd = (bare: string, start: number): number => {
  let depth = 0;
  for (let index = start; index < bare.length; index += 1) {
    const char = bare[index];
    if (char === "(" || char === "[") {
      depth += 1;
    } else if (char === ")" || char === "]") {
      depth -= 1;
    } else if (char === "}") {
      return index;
    } else if (depth === 0 && char === ";") {
      return index + 1;
    } else if (depth === 0 && char === "{") {
      return blockEnd(bare, index);
    }
  }
  return bare.length;
};

/**
 * `src` stripped of comments and literals, with items behind a gating
 * `#[cfg(...)]` blanked.
 */
export const removeGatedItems = (
  src: string,
  atoms: ReadonlySet<string>
): string => {
  const code = stripRust(src, true);
  const bare = stripRust(src);
  const out = codeUnits(bare);
  let covered = 0;
  for (const match of code.matchAll(CFG_ATTR)) {
    if (
      match.index < covered ||
      !isGate(match.groups?.condition ?? "", atoms)
    ) {
      continue;
    }
    covered = itemEnd(bare, match.index + match[0].length);
    for (let { index } = match; index < covered; index += 1) {
      if (out[index] !== "\n") {
        out[index] = " ";
      }
    }
  }
  return out.join("");
};

const MOD_DECL =
  /(?<attrs>(?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?<name>\w+)\s*;/gu;
const PATH_ATTR = /#\[\s*path\s*=\s*"(?<path>[^"]+)"\s*\]/u;

const comparePaths = (left: string, right: string): number => {
  const a = left.split("/");
  const b = right.split("/");
  for (let index = 0; index < Math.min(a.length, b.length); index += 1) {
    const order = compareStrings(a[index] ?? "", b[index] ?? "");
    if (order !== 0) {
      return order;
    }
  }
  return a.length - b.length;
};

const filesUnder = (dir: string, pattern: string): string[] =>
  isDirectory(dir)
    ? [...new Bun.Glob(pattern).scanSync({ cwd: dir, dot: true })]
        .map(toPosix)
        .toSorted(comparePaths)
        .map((rel) => path.join(dir, rel))
    : [];

const isGated = (attrs: string, atoms: ReadonlySet<string>): boolean =>
  [...attrs.matchAll(CFG_ATTR)].some((match) =>
    isGate(match.groups?.condition ?? "", atoms)
  );

const gatedPaths = (
  srcDir: string,
  atoms: ReadonlySet<string>
): Effect.Effect<Set<string>, FileError> =>
  Effect.gen(function* gated() {
    const result = new Set<string>();
    for (const file of filesUnder(srcDir, "**/*.rs")) {
      const code = stripRust(yield* readText(file), true);
      if (
        [...code.matchAll(INNER_CFG)].some((match) =>
          isGate(match.groups?.condition ?? "", atoms)
        )
      ) {
        result.add(path.resolve(file));
      }
      const ownsDir = ["lib.rs", "main.rs", "mod.rs"].includes(
        path.basename(file)
      );
      const moduleDir = ownsDir
        ? path.dirname(file)
        : path.join(path.dirname(file), path.basename(file, ".rs"));
      for (const decl of code.matchAll(MOD_DECL)) {
        const attrs = decl.groups?.attrs ?? "";
        const moduleName = decl.groups?.name ?? "";
        if (!isGated(attrs, atoms)) {
          continue;
        }
        const pathAttr = PATH_ATTR.exec(attrs);
        if (pathAttr) {
          result.add(
            path.resolve(path.dirname(file), pathAttr.groups?.path ?? "")
          );
        } else {
          result.add(path.resolve(moduleDir, `${moduleName}.rs`));
          result.add(path.resolve(moduleDir, moduleName));
        }
      }
    }
    return result;
  });

const isUnder = (file: string, gated: ReadonlySet<string>): boolean => {
  let current = path.resolve(file);
  let parent = path.dirname(current);
  while (!gated.has(current)) {
    if (parent === current) {
      return false;
    }
    current = parent;
    parent = path.dirname(current);
  }
  return true;
};

const ungatedSources = (
  srcDir: string,
  atoms: ReadonlySet<string>
): Effect.Effect<string[], FileError> =>
  Effect.map(gatedPaths(srcDir, atoms), (gated) =>
    filesUnder(srcDir, "**/*.rs").filter((file) => !isUnder(file, gated))
  );

const lineOf = (text: string, offset: number): number => {
  let line = 1;
  for (let index = 0; index < offset && index < text.length; index += 1) {
    if (text[index] === "\n") {
      line += 1;
    }
  }
  return line;
};

/** Every member is classified, and normal deps respect the layer DAG. */
export const checkLayers = (packages: readonly Package[]): string[] => {
  const errors: string[] = [];
  const names = new Set(packages.map((pkg) => pkg.name));
  for (const name of sortedStrings(LAYERS.keys())) {
    if (!names.has(name)) {
      errors.push(
        `layers: ${name} is classified but is not a workspace member`
      );
    }
  }
  for (const pkg of packages) {
    if (!LAYERS.has(pkg.name)) {
      errors.push(
        `layers: ${pkg.name} is unclassified; add it to LAYERS in scripts/check-invariants.ts`
      );
      continue;
    }
    const layer = LAYERS.get(pkg.name) ?? null;
    if (layer === null) {
      continue;
    }
    const allowed =
      LAYER_OVERRIDES.get(pkg.name) ?? ALLOWED_LAYERS.get(layer) ?? new Set();
    for (const dep of pkg.deps) {
      const depLayer = LAYERS.get(dep) ?? null;
      if (depLayer === null || !allowed.has(depLayer)) {
        const where =
          depLayer === null ? "auxiliary/unclassified" : `layer ${depLayer}`;
        errors.push(
          `layers: ${pkg.name} (layer ${layer}) depends on ${dep} (${where})`
        );
      }
    }
  }
  return errors;
};

/** `[offset, snippet]` for forbidden I/O, time, or entropy uses in `bare`. */
export const findSansIoViolations = (
  bare: string
): (readonly [number, string])[] => {
  const hits: (readonly [number, string])[] = [
    ...bare.matchAll(SANS_IO_FORBIDDEN),
  ].map((match) => [match.index, match[0]] as const);
  const timeAliases = new Set(
    [...bare.matchAll(SANS_IO_TIME_MOD)].map(
      (match) => match.groups?.alias ?? "time"
    )
  );
  for (const group of bare.matchAll(SANS_IO_GROUPED_STD)) {
    const groupEnd = group.index + group[0].length;
    const close = matchingDelim(bare, groupEnd - 1, "{", "}");
    if (close === -1) {
      continue;
    }
    const inner = bare.slice(groupEnd, close);
    for (const match of inner.matchAll(SANS_IO_GROUPED_ITEM)) {
      hits.push([groupEnd + match.index, `std::{${match[0]}}`]);
    }
    for (const match of inner.matchAll(SANS_IO_GROUPED_TIME_MOD)) {
      timeAliases.add(match.groups?.alias ?? "time");
    }
  }
  for (const alias of sortedStrings(timeAliases)) {
    const pattern = new RegExp(
      String.raw`(?<!::)\b${escapeRegExp(alias)}::(?:Instant|SystemTime)\b`,
      "gu"
    );
    for (const match of bare.matchAll(pattern)) {
      hits.push([match.index, match[0]]);
    }
  }
  return hits.toSorted((left, right) => left[0] - right[0]);
};

/** Layer 1 and 2 sources outside `std`/test gates do no I/O, time, or entropy. */
export const checkSansIo = (
  root: string,
  packages: readonly Package[]
): Effect.Effect<string[], FileError> =>
  Effect.gen(function* sansIo() {
    const errors: string[] = [];
    for (const pkg of packages) {
      const layer = LAYERS.get(pkg.name);
      if (layer !== 1 && layer !== 2) {
        continue;
      }
      const sources = yield* ungatedSources(
        path.join(root, pkg.dir, "src"),
        GATE_STD
      );
      for (const file of sources) {
        const bare = removeGatedItems(yield* readText(file), GATE_STD);
        const rel = toPosix(path.relative(root, file));
        for (const [offset, snippet] of findSansIoViolations(bare)) {
          errors.push(
            `sans-io: ${rel}:${lineOf(bare, offset)}: \`${snippet}\` outside a std/test gate`
          );
        }
      }
    }
    return errors;
  });

const trackedRustFiles = (
  root: string
): Effect.Effect<string[], CommandError> =>
  Effect.map(
    runCommand(
      [
        "git",
        "ls-files",
        "-z",
        "--",
        ...RUST_ROOTS.map((prefix) => `${prefix}*.rs`),
      ],
      root
    ),
    (out) => sortedStrings(out.split("\0").filter(Boolean))
  );

/** No `async` blocks/fns or `.await` in Rust code. */
export const checkAsync = (
  root: string,
  files: readonly string[]
): Effect.Effect<string[], FileError> =>
  Effect.gen(function* asyncCheck() {
    const errors: string[] = [];
    for (const rel of files) {
      const bare = stripRust(yield* readText(path.join(root, rel)));
      for (const match of bare.matchAll(ASYNC_PATTERN)) {
        errors.push(
          `async: ${rel}:${lineOf(bare, match.index)}: \`${match[0].trim()}\` is forbidden`
        );
      }
    }
    return errors;
  });

type Table = Readonly<Record<string, unknown>>;

const table = (value: unknown): Table =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Table)
    : {};

const lookup = (value: unknown, ...keys: readonly string[]): unknown => {
  let current = value;
  for (const key of keys) {
    current = table(current)[key];
  }
  return current;
};

const readToml = (
  file: string
): Effect.Effect<Table, FileError | InvariantError> =>
  Effect.flatMap(readText(file), (text) =>
    attempt(() => table(Bun.TOML.parse(text)))
  );

/** `unsafe_code` is forbidden workspace-wide except the documented spots. */
export const checkUnsafe = (
  root: string,
  packages: readonly Package[],
  files: readonly string[]
): Effect.Effect<string[], FileError | InvariantError> =>
  Effect.gen(function* unsafeCheck() {
    const errors: string[] = [];
    const workspace = yield* readToml(path.join(root, "Cargo.toml"));
    if (
      lookup(workspace, "workspace", "lints", "rust", "unsafe_code") !==
      "forbid"
    ) {
      errors.push(
        'unsafe: Cargo.toml must set unsafe_code = "forbid" in [workspace.lints.rust]'
      );
    }
    for (const pkg of packages) {
      const manifest = yield* readToml(path.join(root, pkg.dir, "Cargo.toml"));
      const lints = lookup(manifest, "lints");
      if (UNSAFE_LINT_EXCEPTIONS.has(pkg.name)) {
        if (lookup(lints, "rust", "unsafe_code") !== "deny") {
          errors.push(
            `unsafe: ${pkg.name} must set unsafe_code = "deny" in [lints.rust]`
          );
        }
      } else if (lookup(lints, "workspace") !== true) {
        errors.push(`unsafe: ${pkg.name} must set lints.workspace = true`);
      }
    }
    for (const rel of files) {
      const bare = stripRust(yield* readText(path.join(root, rel)));
      const attrs = [...bare.matchAll(UNSAFE_ATTR)].length;
      const keywords = [...bare.matchAll(UNSAFE_KEYWORD)].length;
      const budget = UNSAFE_BUDGETS.get(rel) ?? NO_UNSAFE;
      if (attrs !== budget.attributes) {
        errors.push(
          `unsafe: ${rel} has ${attrs} allow/expect(unsafe_code) attributes, expected ${budget.attributes}`
        );
      }
      if (keywords !== budget.keywords) {
        errors.push(
          `unsafe: ${rel} has ${keywords} \`unsafe\` uses, expected ${budget.keywords}`
        );
      }
    }
    for (const file of UNSAFE_BUDGETS.keys()) {
      if (!files.includes(file)) {
        errors.push(`unsafe: ${file} is missing; update UNSAFE_BUDGETS`);
      }
    }
    return errors;
  });

/** Body of the shell function `name() { ... }` in `text`. */
export const shellFunction = (text: string, name: string): string =>
  new RegExp(String.raw`^${escapeRegExp(name)}\(\) \{\n(.*?)^\}`, "msu").exec(
    text
  )?.[1] ?? fail(`could not find ${name}() in shell script`);

/** Every `no_std` library is checked by check-targets.sh and affected.ts. */
export const checkNostd = (
  root: string,
  packages: readonly Package[],
  nostdRoots: readonly FeatureRoot[] = NOSTD_ROOTS
): Effect.Effect<string[], FileError | InvariantError> =>
  Effect.gen(function* nostd() {
    const targetsText = yield* readText(
      path.join(root, "scripts/check-targets.sh")
    );
    const targets = yield* attempt(() => shellFunction(targetsText, "nostd"));
    const targetPackages = new Set(
      [...targets.matchAll(/-p\s+(?<pkg>\S+)/gu)].map(
        (match) => match.groups?.pkg ?? ""
      )
    );
    const rootPackages = new Set(nostdRoots.map(([name]) => name));
    const errors: string[] = [];
    for (const pkg of packages) {
      const lib = path.join(root, pkg.dir, "src/lib.rs");
      if (
        !existsSync(lib) ||
        !NO_STD_ATTR.test(stripRust(yield* readText(lib), true))
      ) {
        continue;
      }
      if (!targetPackages.has(pkg.name)) {
        errors.push(
          `nostd: ${pkg.name} is no_std but missing from nostd() in scripts/check-targets.sh`
        );
      }
      if (!rootPackages.has(pkg.name)) {
        errors.push(
          `nostd: ${pkg.name} is no_std but missing from NOSTD_ROOTS in scripts/affected.ts`
        );
      }
    }
    return errors;
  });

const MATRIX_TABLE = /matrix=\$\(cat <<'EOF'\n(?<rows>.*?)\nEOF\n\)/su;

/** Features any row of run-feature-matrix.sh enables for `pkg`. */
export const matrixFeatures = (text: string, pkg: string): Set<string> => {
  const rows =
    MATRIX_TABLE.exec(text)?.groups?.rows ??
    fail("could not find the matrix table in scripts/run-feature-matrix.sh");
  const features = new Set<string>();
  for (const line of splitLines(rows)) {
    const fields = line.trim().split("|");
    if (fields.length === 5 && fields[1] === pkg) {
      for (const feature of (fields[3] ?? "").split(",")) {
        if (feature) {
          features.add(feature);
        }
      }
    }
  }
  return features;
};

const addCsv = (
  target: Set<string>,
  csv: string,
  skipVariables: boolean
): void => {
  for (const feature of csv.split(",")) {
    if (feature && !(skipVariables && feature.startsWith("$"))) {
      target.add(feature);
    }
  }
};

const loopFeatures = (
  uncommented: string,
  checksEndpoint: string
): Set<string> => {
  const direct = new Set<string>();
  for (const loop of uncommented.matchAll(
    /\bfor\s+(?<variable>\w+)\s+in\s+(?<combos>.*?);\s*do\b(?<body>.*?)\bdone\b/gsu
  )) {
    const { body = "", combos = "", variable = "" } = loop.groups ?? {};
    const usesVar = new RegExp(
      String.raw`--features\s+"?\$\{?${escapeRegExp(variable)}\}?"?`,
      "u"
    ).test(body);
    if (usesVar && new RegExp(checksEndpoint, "su").test(body)) {
      for (const combo of combos.split(/\s+/u)) {
        addCsv(direct, combo, false);
      }
    }
  }
  return direct;
};

/** Features of `minip2p-rs` enabled (directly or transitively) in `nostd()`. */
export const nostdEndpointFeatures = (
  nostdBody: string,
  featureTable: Readonly<Record<string, readonly string[]>>
): Set<string> => {
  const uncommented = splitLines(nostdBody)
    .map((line) => line.replace(/#.*$/u, ""))
    .join("\n");
  const checksEndpoint = String.raw`\bcargo\s+check\b.*-p\s+${escapeRegExp(ENDPOINT_PACKAGE)}\b`;
  const direct = loopFeatures(uncommented, checksEndpoint);
  const checksEndpointLine = new RegExp(checksEndpoint, "u");
  for (const line of splitLines(uncommented)) {
    if (checksEndpointLine.test(line)) {
      for (const match of line.matchAll(/--features\s+(?<csv>[^\s"']+)/gu)) {
        addCsv(direct, match.groups?.csv ?? "", true);
      }
    }
  }
  const covered = new Set(direct);
  const queue = [...direct];
  for (
    let feature = queue.pop();
    feature !== undefined;
    feature = queue.pop()
  ) {
    for (const implied of featureTable[feature] ?? []) {
      if (implied in featureTable && !covered.has(implied)) {
        covered.add(implied);
        queue.push(implied);
      }
    }
  }
  return covered;
};

const stringListTable = (value: unknown): Record<string, readonly string[]> =>
  Object.fromEntries(
    Object.entries(table(value)).map(([key, list]) => [
      key,
      Array.isArray(list)
        ? list.filter((item): item is string => typeof item === "string")
        : [],
    ])
  );

const featureErrors = (
  all: ReadonlySet<string>,
  matrix: ReadonlySet<string>,
  nostdCovered: ReadonlySet<string>
): string[] => [
  ...sortedStrings(UNMATRIXED_FEATURES)
    .filter((feature) => !all.has(feature))
    .map(
      (feature) =>
        `features: exempt feature \`${feature}\` no longer exists in crates/minip2p/Cargo.toml`
    ),
  ...sortedStrings(NON_PORTABLE_FEATURES)
    .filter((feature) => !all.has(feature))
    .map(
      (feature) =>
        `features: non-portable feature \`${feature}\` no longer exists in crates/minip2p/Cargo.toml`
    ),
  ...sortedStrings(all)
    .filter(
      (feature) => !UNMATRIXED_FEATURES.has(feature) && !matrix.has(feature)
    )
    .map(
      (feature) =>
        `features: \`${feature}\` has no row in scripts/run-feature-matrix.sh`
    ),
  ...sortedStrings(all)
    .filter(
      (feature) =>
        !NON_PORTABLE_FEATURES.has(feature) && !nostdCovered.has(feature)
    )
    .map(
      (feature) =>
        `features: portable \`${feature}\` is missing from nostd() in scripts/check-targets.sh`
    ),
];

/** minip2p-rs features are exercised by the feature matrix and `no_std` checks. */
export const checkFeatures = (
  root: string
): Effect.Effect<string[], FileError | InvariantError> =>
  Effect.gen(function* features() {
    const manifest = yield* readToml(
      path.join(root, "crates/minip2p/Cargo.toml")
    );
    const featureTable = stringListTable(manifest.features);
    const matrixText = yield* readText(
      path.join(root, "scripts/run-feature-matrix.sh")
    );
    const targetsText = yield* readText(
      path.join(root, "scripts/check-targets.sh")
    );
    return yield* attempt(() =>
      featureErrors(
        new Set(Object.keys(featureTable)),
        matrixFeatures(matrixText, ENDPOINT_PACKAGE),
        nostdEndpointFeatures(shellFunction(targetsText, "nostd"), featureTable)
      )
    );
  });

/** Variant names of `enum name` in comment- and literal-stripped Rust. */
export const enumVariants = (bare: string, name: string): string[] => {
  const header =
    new RegExp(String.raw`\benum\s+${escapeRegExp(name)}\b[^{;]*\{`, "u").exec(
      bare
    ) ?? fail(`could not find enum ${name}`);
  const variants: string[] = [];
  let depth = 0;
  let expectVariant = true;
  let index = header.index + header[0].length;
  while (index < bare.length) {
    const char = bare.charAt(index);
    if ("{([".includes(char)) {
      depth += 1;
    } else if ("})]".includes(char)) {
      if (depth === 0) {
        return variants;
      }
      depth -= 1;
    } else if (depth === 0 && char === ",") {
      expectVariant = true;
    } else if (depth === 0 && expectVariant && IDENT_START.test(char)) {
      const ident = /^\w+/u.exec(bare.slice(index))?.[0] ?? char;
      variants.push(ident);
      expectVariant = false;
      index += ident.length;
      continue;
    }
    index += 1;
  }
  return fail(`unterminated enum ${name}`);
};

/**
 * Key to string-literal value (or `null` if non-literal) of
 * `export const name = { ... }`.
 */
export const tsObjectEntries = (
  text: string,
  name: string
): Map<string, string | null> => {
  const body =
    new RegExp(
      String.raw`export const ${escapeRegExp(name)} = \{(.*?)\}`,
      "su"
    ).exec(text)?.[1] ?? fail(`could not find ${name}`);
  const entries = new Map<string, string | null>();
  for (const line of splitLines(body)) {
    const stripped = line.trim();
    const keyMatch = stripped.startsWith("//")
      ? null
      : /^(?<key>\w+)\s*:\s*(?<rest>.*)$/u.exec(stripped);
    if (keyMatch) {
      const value =
        /^(?:"(?<double>[^"]*)"|'(?<single>[^']*)')\s*,?\s*(?:\/\/.*)?$/u.exec(
          keyMatch.groups?.rest ?? ""
        );
      entries.set(
        keyMatch.groups?.key ?? "",
        value ? (value.groups?.double ?? value.groups?.single ?? "") : null
      );
    }
  }
  return entries;
};

/** Body `{ ... }` of `fn name(...)` in comment- and literal-stripped Rust. */
export const fnBody = (bare: string, name: string): string | undefined => {
  const match = new RegExp(
    String.raw`\bfn\s+${escapeRegExp(name)}\b`,
    "u"
  ).exec(bare);
  if (!match) {
    return undefined;
  }
  const brace = bare.indexOf("{", match.index + match[0].length);
  if (brace === -1) {
    return undefined;
  }
  const close = matchingDelim(bare, brace, "{", "}");
  if (close === -1) {
    return fail(`unterminated fn ${name}`);
  }
  return bare.slice(brace + 1, close);
};

const skipSpace = (text: string, start: number): number => {
  let index = start;
  while (index < text.length && /\s/u.test(text.charAt(index))) {
    index += 1;
  }
  return index;
};

const armPattern = (
  block: string,
  start: number
): readonly [string, number] | undefined => {
  let depth = 0;
  for (let index = start; index < block.length; index += 1) {
    const char = block.charAt(index);
    if ("([{".includes(char)) {
      depth += 1;
    } else if (")]}".includes(char)) {
      depth -= 1;
    } else if (depth === 0 && block.startsWith("=>", index)) {
      return [block.slice(start, index).trim(), index + 2];
    }
  }
  return undefined;
};

const armExpression = (
  block: string,
  start: number
): readonly [string, number] => {
  if (block[start] === "{") {
    const end = matchingDelim(block, start, "{", "}");
    if (end === -1) {
      return fail("unterminated match arm block");
    }
    const after = skipSpace(block, end + 1);
    return [
      block.slice(start, end + 1).trim(),
      block[after] === "," ? after + 1 : after,
    ];
  }
  let depth = 0;
  let index = start;
  while (index < block.length) {
    const char = block.charAt(index);
    if ("([{".includes(char)) {
      depth += 1;
    } else if (")]}".includes(char)) {
      depth -= 1;
    } else if (depth === 0 && char === ",") {
      break;
    }
    index += 1;
  }
  return [
    block.slice(start, index).trim(),
    block[index] === "," ? index + 1 : index,
  ];
};

/** Top-level `[pattern, expr]` arms of every `match ... { ... }` inside `body`. */
export const matchArms = (body: string): (readonly [string, string])[] => {
  const arms: (readonly [string, string])[] = [];
  for (const match of body.matchAll(/\bmatch\b[^{;]*\{/gu)) {
    const openBrace = match.index + match[0].length - 1;
    const closeBrace = matchingDelim(body, openBrace, "{", "}");
    if (closeBrace === -1) {
      return fail("unterminated match expression");
    }
    const block = body.slice(openBrace + 1, closeBrace);
    let index = skipSpace(block, 0);
    while (index < block.length) {
      const pattern = armPattern(block, index);
      if (!pattern) {
        break;
      }
      const [expr, next] = armExpression(block, skipSpace(block, pattern[1]));
      arms.push([pattern[0], expr]);
      index = skipSpace(block, next);
    }
  }
  return arms;
};

const NONE_RESULTS: ReadonlySet<string> = new Set(["None", "return None"]);

/** Whether a match-arm expression unconditionally returns `None`. */
export const isNoneArm = (expr: string): boolean => {
  let compact = expr.trim().replaceAll(/\s+/gu, " ");
  let unwrapped = true;
  while (unwrapped) {
    unwrapped = false;
    if (compact.startsWith("{") && compact.endsWith("}")) {
      compact = compact.slice(1, -1).trim();
      unwrapped = true;
    } else if (compact.endsWith(";")) {
      compact = compact.slice(0, -1).trim();
      unwrapped = true;
    }
  }
  if (NONE_RESULTS.has(compact)) {
    return true;
  }
  if (/\b(?:Some|P2pEvent::|convert_\w+)\b/u.test(compact)) {
    return false;
  }
  return NONE_RESULTS.has(compact.slice(compact.lastIndexOf(";") + 1).trim());
};

const convertedEndpointVariants = (live: string): Set<string> => {
  const bodies = ["convert_endpoint_event", "convert_swarm"]
    .map((name) => fnBody(live, name))
    .filter((body): body is string => body !== undefined);
  if (bodies.length === 0) {
    return fail(`could not find convert_endpoint_event in ${FFI_EVENTS_FILE}`);
  }
  const converted = new Set<string>();
  for (const body of bodies) {
    for (const [pat, expr] of matchArms(body)) {
      if (!isNoneArm(expr)) {
        for (const match of pat.matchAll(
          /\bEndpointEvent::(?<variant>\w+)/gu
        )) {
          converted.add(match.groups?.variant ?? "");
        }
      }
    }
  }
  return converted;
};

const droppedEndpointEvents = (eventsSrc: string): Set<string> | undefined => {
  const decl =
    /DROPPED_ENDPOINT_EVENTS\s*:\s*&\[&str\]\s*=\s*&\[(?<names>.*?)\]/su.exec(
      stripRust(eventsSrc, true)
    );
  return decl
    ? new Set(
        [...(decl.groups?.names ?? "").matchAll(/"(?<name>\w+)"/gu)].map(
          (match) => match.groups?.name ?? ""
        )
      )
    : undefined;
};

const eventErrors = (
  endpointSrc: string,
  eventsSrc: string,
  typesSrc: string
): string[] => {
  const endpoint = enumVariants(stripRust(endpointSrc), "EndpointEvent");
  const endpointSet = new Set(endpoint);
  const matched = convertedEndpointVariants(
    removeGatedItems(eventsSrc, GATE_TEST)
  );
  const errors: string[] = [];
  const dropped = droppedEndpointEvents(eventsSrc) ?? new Set<string>();
  if (!droppedEndpointEvents(eventsSrc)) {
    errors.push(
      `events: ${FFI_EVENTS_FILE} must declare DROPPED_ENDPOINT_EVENTS`
    );
  }
  for (const variant of endpoint) {
    if (!matched.has(variant) && !dropped.has(variant)) {
      errors.push(
        `events: EndpointEvent::${variant} is neither converted in ${FFI_EVENTS_FILE} nor listed in DROPPED_ENDPOINT_EVENTS`
      );
    }
  }
  for (const variant of sortedStrings(dropped)) {
    if (!endpointSet.has(variant)) {
      errors.push(
        `events: DROPPED_ENDPOINT_EVENTS lists ${variant}, which is not an EndpointEvent variant`
      );
    }
  }
  for (const variant of sortedStrings(dropped)) {
    if (matched.has(variant)) {
      errors.push(
        `events: EndpointEvent::${variant} is both converted and listed in DROPPED_ENDPOINT_EVENTS`
      );
    }
  }
  const p2p = new Set(enumVariants(stripRust(eventsSrc), "P2pEvent"));
  const tags = tsObjectEntries(typesSrc, "P2pEvent_Tags");
  for (const variant of sortedStrings(p2p)) {
    if (!tags.has(variant)) {
      errors.push(
        `events: P2pEvent::${variant} is missing from P2pEvent_Tags in ${TS_TYPES_FILE}`
      );
    }
  }
  for (const tag of sortedStrings(tags.keys())) {
    if (!p2p.has(tag)) {
      errors.push(
        `events: P2pEvent_Tags.${tag} in ${TS_TYPES_FILE} is not a P2pEvent variant`
      );
    }
  }
  for (const tag of sortedStrings(tags.keys())) {
    const value = tags.get(tag) ?? null;
    if (p2p.has(tag) && value !== tag) {
      errors.push(
        `events: P2pEvent_Tags.${tag} in ${TS_TYPES_FILE} has value ${JSON.stringify(value)}, expected ${JSON.stringify(tag)}`
      );
    }
  }
  return errors;
};

/** Endpoint events are converted or dropped on purpose, and tags agree. */
export const checkEvents = (
  root: string
): Effect.Effect<string[], FileError | InvariantError> =>
  Effect.gen(function* events() {
    const endpointSrc = yield* readText(path.join(root, ENDPOINT_EVENT_FILE));
    const eventsSrc = yield* readText(path.join(root, FFI_EVENTS_FILE));
    const typesSrc = yield* readText(path.join(root, TS_TYPES_FILE));
    return yield* attempt(() => eventErrors(endpointSrc, eventsSrc, typesSrc));
  });

const IMPL_HEADER =
  /\bimpl\b(?:\s*<[^{]*?>)?\s+(?:[^{]*?\bfor\s+)?(?:&(?:'\w+\s+)?)?(?:\w+::)*(?<owner>[A-Za-z_]\w*)[^{]*$/u;

/** Public decoder keys in `bare`: `Type::fn` in impls, else `crate::fn`. */
export const wireDecoders = (bare: string, crate: string): string[] => {
  const starts = new Map(
    [...bare.matchAll(WIRE_DECODER)].map(
      (match) => [match.index, match.groups?.decoder ?? ""] as const
    )
  );
  const keys: string[] = [];
  const stack: (string | undefined)[] = [];
  let headerStart = 0;
  for (let index = 0; index < bare.length; index += 1) {
    const decoder = starts.get(index);
    if (decoder !== undefined) {
      const owner = stack.findLast((label) => label !== undefined);
      keys.push(`${owner ?? crate}::${decoder}`);
    }
    const char = bare[index];
    if (char === "{") {
      stack.push(
        IMPL_HEADER.exec(bare.slice(headerStart, index))?.groups?.owner
      );
      headerStart = index + 1;
    } else if (char === "}") {
      stack.pop();
      headerStart = index + 1;
    } else if (char === ";") {
      headerStart = index + 1;
    }
  }
  return keys;
};

const USE_STMT = /\buse\s+[^;]+;/gu;
const FN_ITEM = /fn\s+(?<name>\w+)\b/uy;

const topLevelHelpers = (fuzzBare: string): Map<string, string> => {
  const helpers = new Map<string, string>();
  let depth = 0;
  let index = 0;
  while (index < fuzzBare.length) {
    const char = fuzzBare.charAt(index);
    const fnMatch =
      depth === 0 && (index === 0 || !isWordChar(fuzzBare.charAt(index - 1)))
        ? stickyMatch(FN_ITEM, fuzzBare, index)
        : null;
    const brace = fnMatch
      ? fuzzBare.indexOf("{", index + fnMatch[0].length)
      : -1;
    const end = brace === -1 ? -1 : matchingDelim(fuzzBare, brace, "{", "}");
    if (fnMatch && end !== -1) {
      helpers.set(
        fnMatch.groups?.name ?? "",
        fuzzBare.slice(brace + 1, end).replaceAll(USE_STMT, "")
      );
      index = end + 1;
      continue;
    }
    if (char === "{") {
      depth += 1;
    } else if (char === "}") {
      depth = Math.max(0, depth - 1);
    }
    index += 1;
  }
  return helpers;
};

/**
 * Code executed from `fuzz_target!` and transitively reachable local helpers,
 * minus `use` statements.
 */
export const reachableFuzzCode = (fuzzBare: string): string => {
  const entry =
    /\bfuzz_target!\s*\(/u.exec(fuzzBare) ??
    fail(`could not find fuzz_target! in ${FUZZ_WIRE_TARGET}`);
  const entryOpen = entry.index + entry[0].length - 1;
  const close = matchingDelim(fuzzBare, entryOpen, "(", ")");
  if (close === -1) {
    return fail(`unterminated fuzz_target! in ${FUZZ_WIRE_TARGET}`);
  }
  const entryBody = fuzzBare
    .slice(entryOpen + 1, close)
    .replaceAll(USE_STMT, "");
  const helpers = topLevelHelpers(fuzzBare);
  const seen = new Set<string>();
  const bodies = [entryBody];
  const queue = [entryBody];
  for (
    let current = queue.pop();
    current !== undefined;
    current = queue.pop()
  ) {
    for (const [name, body] of helpers) {
      if (
        !seen.has(name) &&
        new RegExp(String.raw`\b${escapeRegExp(name)}\b`, "u").test(current)
      ) {
        seen.add(name);
        bodies.push(body);
        queue.push(body);
      }
    }
  }
  return bodies.join("\n");
};

/** Whether reachable fuzz code calls or references decoder `key` directly. */
export const isFuzzed = (key: string, fuzzCode: string): boolean => {
  const split = key.lastIndexOf("::");
  const owner = key.slice(0, split);
  const name = key.slice(split + 2);
  const pattern = owner.startsWith("minip2p_")
    ? String.raw`\b${owner}(?:::\w+)*::${name}\b`
    : String.raw`\b${owner}::${name}\b`;
  return new RegExp(pattern, "u").test(fuzzCode);
};

/** Every public layer 1 wire decoder is fuzzed directly or via its parent. */
export const checkFuzz = (
  root: string,
  packages: readonly Package[],
  fuzzedViaParent: Readonly<Record<string, string>> = FUZZED_VIA_PARENT
): Effect.Effect<string[], FileError | InvariantError> =>
  Effect.gen(function* fuzz() {
    const decoders = new Set<string>();
    for (const pkg of packages) {
      if (LAYERS.get(pkg.name) !== 1) {
        continue;
      }
      const crate = pkg.name.replaceAll("-", "_");
      const sources = yield* ungatedSources(
        path.join(root, pkg.dir, "src"),
        GATE_TEST
      );
      for (const file of sources) {
        const bare = removeGatedItems(yield* readText(file), GATE_TEST);
        for (const key of wireDecoders(bare, crate)) {
          decoders.add(key);
        }
      }
    }
    const fuzzSrc = yield* readText(path.join(root, FUZZ_WIRE_TARGET));
    const fuzzCode = yield* attempt(() =>
      reachableFuzzCode(removeGatedItems(fuzzSrc, GATE_TEST))
    );
    const errors: string[] = [];
    for (const key of sortedStrings(decoders)) {
      if (!(key in fuzzedViaParent) && !isFuzzed(key, fuzzCode)) {
        errors.push(
          `fuzz: wire decoder ${key} is not exercised by ${FUZZ_WIRE_TARGET}`
        );
      }
    }
    for (const key of sortedStrings(Object.keys(fuzzedViaParent))) {
      if (!decoders.has(key)) {
        errors.push(
          `fuzz: FUZZED_VIA_PARENT lists ${key}, which is not a public layer 1 decoder`
        );
      } else if (isFuzzed(key, fuzzCode)) {
        errors.push(
          `fuzz: ${key} is fuzzed directly; drop it from FUZZED_VIA_PARENT`
        );
      }
    }
    return errors;
  });

/** `text` with fenced and inline code removed, so example syntax is not parsed as links. */
export const stripMarkdownCode = (text: string): string => {
  const out: string[] = [];
  let inFence = false;
  for (const line of splitLines(text)) {
    if (line.trimStart().startsWith("```")) {
      inFence = !inFence;
      out.push("");
    } else if (inFence) {
      out.push("");
    } else {
      out.push(line.replaceAll(/`[^`]*`/gu, ""));
    }
  }
  return out.join("\n");
};

const markdownCandidates = (root: string): string[] =>
  MD_LINK_ROOTS.flatMap((entry) => {
    const target = path.join(root, entry);
    if (isFile(target)) {
      return [target];
    }
    return filesUnder(target, "**/README.md").filter(
      (file) =>
        !toPosix(path.relative(target, file))
          .split("/")
          .some((part) => MD_SKIPPED_DIRS.has(part))
    );
  });

const brokenLinks = (file: string, text: string, rel: string): string[] =>
  splitLines(stripMarkdownCode(text)).flatMap((line, offset) =>
    [...line.matchAll(MD_LINK)].flatMap((match) => {
      const target = match.groups?.target ?? "";
      const filePart = target.split("#", 1)[0]?.split("?", 1)[0] ?? "";
      return EXTERNAL_LINK.test(target) ||
        !filePart ||
        existsSync(path.resolve(path.dirname(file), filePart))
        ? []
        : [`markdown-links: ${rel}:${offset + 1} broken link \`${target}\``];
    })
  );

/** Relative markdown links in root instructions and READMEs resolve on disk. */
export const checkMarkdownLinks = (
  root: string
): Effect.Effect<string[], FileError> =>
  Effect.gen(function* links() {
    const errors: string[] = [];
    for (const file of markdownCandidates(root)) {
      errors.push(
        ...brokenLinks(
          file,
          yield* readText(file),
          toPosix(path.relative(root, file))
        )
      );
    }
    return errors;
  });

/** Every invariant violation in the repository at `root`. */
export const runChecks = (
  root: string = ROOT
): Effect.Effect<string[], CheckError> =>
  Effect.gen(function* checks() {
    const packages = yield* loadPackages(root);
    const files = yield* trackedRustFiles(root);
    return [
      ...checkLayers(packages),
      ...(yield* checkSansIo(root, packages)),
      ...(yield* checkAsync(root, files)),
      ...(yield* checkUnsafe(root, packages, files)),
      ...(yield* checkNostd(root, packages)),
      ...(yield* checkFeatures(root)),
      ...(yield* checkEvents(root)),
      ...(yield* checkFuzz(root, packages)),
      ...(yield* checkBloodParity(root, packages, (source) =>
        removeGatedItems(source, GATE_TEST)
      )),
      ...(yield* checkMarkdownLinks(root)),
    ];
  });

const main: Effect.Effect<number, CheckError> = Effect.gen(function* cli() {
  const errors = yield* runChecks();
  if (errors.length > 0) {
    yield* Console.error(
      [...errors, `${errors.length} invariant violation(s)`].join("\n")
    );
    return 1;
  }
  yield* Console.log("repository invariants hold");
  return 0;
});

if (import.meta.main) {
  process.exitCode = await runMain(main);
}
