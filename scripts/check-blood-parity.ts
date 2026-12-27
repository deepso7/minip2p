/**
 * Keeps `bindings/blood/PARITY.md` in step with the public Rust Endpoint API.
 *
 * The inventory comes from source, whatever features gate it: every name the
 * `minip2p` crate root exports, every public method and trait impl of
 * `Endpoint` and `EndpointBuilder` on each platform, and the public fields and
 * variants of each exported type the mapping calls covered or partial (a
 * variant's fields once the variant is). Every item needs exactly one row, so a
 * new Rust API fails CI until someone decides what Blood does about it.
 *
 * Blood's public lists of protocol ids must also equal the Rust constants of the
 * same names, in the same order.
 *
 * What it can't tell is whether a covered row behaves the same, or whether a
 * signature changed: those are for the binding's compiler, tests and reviewers.
 *
 * Run through `check-invariants.ts`, which passes in its Rust stripper.
 *
 * @module
 */

import path from "node:path";

import { Data, Effect } from "effect";

import { isFile, readText, sortedStrings, splitLines } from "./runtime.ts";
import type { FileError } from "./runtime.ts";

/** The checked mapping. */
export const PARITY_FILE = "bindings/blood/PARITY.md";
const ENDPOINT_ROOT = "crates/minip2p/src/lib.rs";
const ENDPOINT_PACKAGE = "minip2p-rs";
const CABI_ROOT = "crates/blood-cabi/src/lib.rs";
const BLOOD_DIR = "bindings/blood/minip2p";
/** Exported names that no workspace crate defines. */
const EXTERNAL_EXPORTS: ReadonlySet<string> = new Set(["Bytes", "smoltcp"]);

const STATUSES: ReadonlySet<string> = new Set([
  "covered",
  "partial",
  "equivalent",
  "gap",
  "n/a",
  "blood-only",
]);
const BOUND: ReadonlySet<string> = new Set(["covered", "partial"]);

/** A source file or the mapping did not have the shape the check expects. */
export class ParityError extends Data.TaggedError("ParityError")<{
  readonly message: string;
}> {}

/** Blanks comments, literals and test-only items, keeping offsets. */
export type StripSource = (source: string) => string;

/** A workspace crate: its internal dependencies, directory and Cargo name. */
export interface CrateDir {
  readonly deps: readonly string[];
  readonly dir: string;
  readonly name: string;
}

/** The public Rust surface. */
export interface RustSurface {
  /** Names exported by the crate root. */
  readonly exports: ReadonlySet<string>;
  /** Members of each exported struct and enum. */
  readonly members: ReadonlyMap<string, readonly string[]>;
  /** `Endpoint::poll`, `EndpointBuilder<Std>::bind`, `Endpoint<Std>: AsRawFd`. */
  readonly methods: ReadonlySet<string>;
}

/** The public Blood surface. */
export interface BloodSurface {
  /** Everything a row may cite, down to fields. */
  readonly all: ReadonlySet<string>;
  /**
   * What must be cited by some row: functions, types, constants and the
   * variants of each `Event` or `...Event` enum.
   */
  readonly required: ReadonlySet<string>;
}

/** One table row of the mapping. */
export interface ParityRow {
  readonly blood: readonly string[];
  readonly line: number;
  readonly note: string;
  readonly rust: readonly string[];
  readonly status: string;
}

const fail = (message: string): never => {
  throw new ParityError({ message });
};

const attempt = <A>(evaluate: () => A): Effect.Effect<A, ParityError> =>
  Effect.try({
    catch: (cause) =>
      cause instanceof ParityError
        ? cause
        : new ParityError({ message: String(cause) }),
    try: evaluate,
  });

const BRACKET = /[()[\]{}]/gu;

/** Index just past the bracket closing the one at `open`. */
const closeOf = (text: string, open: number): number => {
  let depth = 0;
  BRACKET.lastIndex = open;
  for (
    let match = BRACKET.exec(text);
    match !== null;
    match = BRACKET.exec(text)
  ) {
    depth += "([{".includes(match[0]) ? 1 : -1;
    if (depth === 0) {
      return match.index + 1;
    }
  }
  return fail(`blood-parity: unbalanced \`${text.charAt(open)}\``);
};

/** Index just past the `>` closing the `<` at `open`; `->` closes nothing. */
const angleClose = (text: string, open: number): number => {
  let depth = 0;
  for (let index = open; index < text.length; index += 1) {
    if (text[index] === "<") {
      depth += 1;
    } else if (text[index] === ">" && text[index - 1] !== "-") {
      depth -= 1;
      if (depth === 0) {
        return index + 1;
      }
    }
  }
  return fail("blood-parity: unbalanced `<`");
};

/** `text` with everything nested in brackets blanked, brackets included. */
const topLevel = (text: string): string => {
  let out = "";
  let index = 0;
  for (
    let open = text.search(/[([{]/u);
    open !== -1;
    open = text.slice(index).search(/[([{]/u)
  ) {
    const start = index + open;
    const end = closeOf(text, start);
    out += text.slice(index, start) + " ".repeat(end - start);
    index = end;
  }
  return out + text.slice(index);
};

const splitCommas = (text: string): string[] => {
  const flat = topLevel(text);
  const parts: string[] = [];
  let start = 0;
  for (let index = 0; index <= flat.length; index += 1) {
    if (index === flat.length || flat[index] === ",") {
      parts.push(text.slice(start, index).trim());
      start = index + 1;
    }
  }
  return parts.filter(Boolean);
};

const withoutAttributes = (text: string): string => {
  let rest = text.trim();
  while (rest.startsWith("#")) {
    rest = rest.slice(closeOf(rest, rest.indexOf("["))).trim();
  }
  return rest;
};

interface Item {
  /** The text in the item's own braces; empty if it has none. */
  readonly body: string;
  /** Whether it has braces, even empty ones: `mod a {}`, not `mod a;`. */
  readonly braced: boolean;
  /** From the name to the body or `;`. */
  readonly head: string;
  readonly kind: string;
  readonly name: string;
  readonly public: boolean;
}

const RESTRICTED = /\bpub\s*\([^)]*\)/gu;
/** An item at the start of a line, where rustfmt puts it; `#` is an attribute. */
const ITEM =
  /^[ \t#]*(?:@\w+\s*)*(?<vis>pub\s+)?(?:(?:unsafe|async|linear|shareable|extern|const(?=\s+(?:unsafe|extern|fn)\b))\s+)*(?<kind>use|mod|struct|enum|union|trait|type|const|static|fn|service|impl)\b\s*(?<name>[\w.]*)/gmu;
const PUBLIC = /\bpub\b.*$/gmu;
/** A macro invocation where an item goes: it could expand to anything. */
const ITEM_MACRO = /^[ \t#]*(?<name>[\w:]+)!/gmu;

/** The items directly in stripped Rust or Blood `text`, not those nested in them. */
const itemsOf = (source: string): Item[] => {
  const text = source.replaceAll(RESTRICTED, (match) =>
    " ".repeat(match.length)
  );
  const flat = topLevel(text);
  const matches = [...flat.matchAll(ITEM)];
  const read = matches.map(
    (match) => [match.index, match.index + match[0].length] as const
  );
  for (const match of flat.matchAll(PUBLIC)) {
    if (!read.some(([from, to]) => from <= match.index && match.index < to)) {
      fail(`blood-parity: can't read public item \`${match[0].trim()}\``);
    }
  }
  return matches.map((match) => {
    const start = match.index + match[0].length;
    let end = start;
    while (end < text.length && text[end] !== ";" && text[end] !== "{") {
      end = "([".includes(text.charAt(end)) ? closeOf(text, end) : end + 1;
    }
    return {
      body:
        text[end] === "{" ? text.slice(end + 1, closeOf(text, end) - 1) : "",
      braced: text[end] === "{",
      head: text.slice(start, end),
      kind: match.groups?.kind ?? "",
      name: match.groups?.name ?? "",
      public: match.groups?.vis !== undefined,
    };
  });
};

const moduleFile = (dir: string, name: string): string | undefined =>
  [path.join(dir, `${name}.rs`), path.join(dir, name, "mod.rs")].find(isFile);

interface Module {
  readonly items: readonly Item[];
  readonly source: string;
}

/** Fails on a `mod b;` in an inline module: its file would go unread. */
const rejectNestedFiles = (items: readonly Item[], where: string): void => {
  for (const item of items) {
    if (item.kind !== "mod" || !item.braced) {
      continue;
    }
    const inner = itemsOf(item.body);
    for (const { braced, kind, name } of inner) {
      if (kind === "mod" && !braced) {
        fail(
          `blood-parity: can't follow \`mod ${name};\` inside inline \`mod ${item.name}\` of ${where}; move \`${item.name}\` to its own file`
        );
      }
    }
    rejectNestedFiles(inner, where);
  }
};

/** Every module in the crate rooted at `file`, by file, with stripped source. */
const crateModules = (
  file: string,
  strip: StripSource
): Effect.Effect<Map<string, Module>, FileError | ParityError> =>
  Effect.gen(function* modules() {
    const found = new Map<string, Module>();
    const pending = [file];
    for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
      const current = next;
      const source = strip(yield* readText(current));
      const items = yield* attempt(() => itemsOf(source));
      yield* attempt(() => rejectNestedFiles(items, current));
      found.set(current, { items, source });
      const owns = ["lib.rs", "mod.rs"].includes(path.basename(current));
      const dir = owns
        ? path.dirname(current)
        : current.slice(0, -path.extname(current).length);
      for (const item of items) {
        if (item.kind === "mod" && !item.braced) {
          const child = moduleFile(dir, item.name);
          if (child === undefined) {
            return yield* new ParityError({
              message: `blood-parity: no file for \`mod ${item.name}\` of ${current}`,
            });
          }
          pending.push(child);
        }
      }
    }
    return found;
  });

/** `[name in scope, path]` of every leaf of a `use` tree. */
const importLeaves = (
  tree: string,
  prefix = ""
): (readonly [string, string])[] => {
  const text = tree.trim();
  const brace = text.indexOf("{");
  if (brace !== -1) {
    const inner = text.slice(brace + 1, closeOf(text, brace) - 1);
    return splitCommas(inner).flatMap((part) =>
      importLeaves(part, prefix + text.slice(0, brace))
    );
  }
  const [source = "", alias] = text.split(/\s+as\s+/u);
  const full = prefix + source.trim();
  const last = full.split("::").at(-1) ?? "";
  return [[alias?.trim() ?? last, full]];
};

/** The import tree of a `use` item, whose braces were read as its body. */
const importTree = ({ body, head, name }: Item): string =>
  name + head + (body && `{${body}}`);

/** Crate-root exports and where each comes from: a path, or `""` if local. */
const exportsOf = (
  file: string,
  modules: ReadonlyMap<string, Module>
): Map<string, string> => {
  const found = new Map<string, string>();
  for (const item of modules.get(file)?.items ?? []) {
    if (!item.public) {
      continue;
    }
    if (item.kind !== "use") {
      found.set(item.name, "");
      continue;
    }
    for (const [name, source] of importLeaves(importTree(item))) {
      if (name !== "*") {
        found.set(name, source);
        continue;
      }
      const child = moduleFile(path.dirname(file), source.split("::")[0] ?? "");
      if (child === undefined || !modules.has(child)) {
        fail(`blood-parity: can't follow \`pub use ${source}\``);
      } else {
        for (const entry of exportsOf(child, modules)) {
          found.set(...entry);
        }
      }
    }
  }
  return found;
};

/** `prefix.field` of each named public field in a brace body. */
const fieldsOf = (body: string, prefix: string, all: boolean): string[] =>
  splitCommas(body).flatMap((part) => {
    const field = /^(?<vis>pub\s+)?(?<name>\w+)\s*:(?!:)/u.exec(
      withoutAttributes(part)
    );
    return field && (all || field.groups?.vis)
      ? [`${prefix}.${field.groups?.name}`]
      : [];
  });

/** `text` with the generic arguments in it blanked, so their commas are too. */
const withoutGenerics = (text: string): string => {
  let out = text;
  for (let open = out.indexOf("<"); open !== -1; open = out.indexOf("<")) {
    const end = angleClose(out, open);
    out = out.slice(0, open) + " ".repeat(end - open) + out.slice(end);
  }
  return out;
};

/** `prefix.0` of each public field if `text` starts with a tuple body. */
const tupleFieldsOf = (
  text: string,
  prefix: string,
  all: boolean
): string[] => {
  const tuple = withoutGenerics(text).trim();
  return tuple.startsWith("(")
    ? splitCommas(tuple.slice(1, closeOf(tuple, 0) - 1)).flatMap(
        (part, index) =>
          all || /^pub\b/u.test(withoutAttributes(part))
            ? [`${prefix}.${index}`]
            : []
      )
    : [];
};

/**
 * `Type.field`, `Type::Variant` and `Type::Variant.field` of a struct or enum,
 * where a tuple's fields are `0`, `1`, ...
 */
const membersOf = (item: Item, name: string, separator = "::"): string[] => {
  if (item.kind !== "enum") {
    return [
      ...fieldsOf(item.body, name, false),
      ...(item.kind === "struct" ? tupleFieldsOf(item.head, name, false) : []),
    ];
  }
  return splitCommas(item.body).flatMap((part) => {
    const text = withoutAttributes(part);
    const id =
      /^\w+/u.exec(text)?.[0] ??
      fail(`blood-parity: can't read a variant of ${name}`);
    const variant = `${name}${separator}${id}`;
    const payload = text.slice(id.length).trim();
    return [
      variant,
      ...(payload.startsWith("{")
        ? fieldsOf(payload.slice(1, closeOf(payload, 0) - 1), variant, true)
        : []),
      ...(payload.startsWith("(") ? tupleFieldsOf(payload, variant, true) : []),
    ];
  });
};

const OWNER =
  /^(?:\w+::)*(?<platform>Portable|Smoltcp)?(?<owner>Endpoint(?:Builder)?)$/u;

/** `Endpoint`, `Endpoint<Std>`, ... for an impl's target, if it is one of these. */
const ownerOf = (target: string): string | undefined => {
  const open = target.indexOf("<");
  const name = open === -1 ? target : target.slice(0, open);
  const match = OWNER.exec(name.trim());
  if (!match) {
    return undefined;
  }
  const owner = match.groups?.owner ?? "";
  const args =
    open === -1 ? "" : target.slice(open + 1, angleClose(target, open) - 1);
  const state = args.trim().replace(/^(?:\w+::)*/u, "");
  if (match.groups?.platform) {
    return `${owner}<${match.groups.platform}>`;
  }
  if (/^[A-Z]$/u.test(state)) {
    return owner;
  }
  const platform =
    state === "" ? "Std" : /^(?:Std|Portable|Smoltcp)/u.exec(state)?.[0];
  return platform
    ? `${owner}<${platform}>`
    : fail(`blood-parity: unknown platform in \`impl ${target.trim()}\``);
};

/**
 * Fails on a macro invoked among the items of `source`. One that continues an
 * item, as `const A: u8 =` does on its next line, is a value, and a
 * `macro_rules!` that isn't exported adds nothing until it is invoked.
 */
const rejectMacros = (source: string, where: string): void => {
  for (const match of topLevel(source).matchAll(ITEM_MACRO)) {
    const before = source.slice(0, match.index).trimEnd();
    if (
      /[^;}\]]$/u.test(before) ||
      (match.groups?.name === "macro_rules" &&
        !/\bmacro_export\b/u.test(source))
    ) {
      continue;
    }
    fail(
      `blood-parity: can't see what \`${match.groups?.name}!\` adds to ${where}; write it out`
    );
  }
};

/** Public methods and trait impls of the endpoint and its builders. */
const methodsOf = (items: readonly Item[]): string[] =>
  items.flatMap((item) => {
    if (item.kind === "mod") {
      rejectMacros(item.body, `mod ${item.name}`);
      return methodsOf(itemsOf(item.body));
    }
    if (item.kind !== "impl") {
      return [];
    }
    const whole = (item.name + item.head).trim();
    const header = whole.startsWith("<")
      ? whole.slice(angleClose(whole, 0))
      : whole;
    const [first = "", second] = header
      .split(/\bwhere\b/u, 1)[0]
      ?.split(/\sfor\s/u) ?? [""];
    const owner = ownerOf(
      (second ?? first).trim().replace(/^&\s*(?:'\w+\s+)?(?:mut\s+)?/u, "")
    );
    if (owner === undefined) {
      return [];
    }
    if (second !== undefined) {
      const trait = first.replace(/<.*$/su, "").trim().split("::").at(-1);
      return [`${owner}: ${trait}`];
    }
    rejectMacros(item.body, `impl ${owner}`);
    return itemsOf(item.body)
      .filter((member) => member.public)
      .map((member) => `${owner}::${member.name}`);
  });

/**
 * The crate `name` and every workspace crate it depends on, however deep: a
 * set also yields the names added while it is iterated.
 */
const dependencyClosure = (
  crates: readonly CrateDir[],
  name: string
): CrateDir[] => {
  const names = new Set([name]);
  for (const next of names) {
    for (const dep of crates.find((crate) => crate.name === next)?.deps ?? []) {
      names.add(dep);
    }
  }
  return crates.filter((crate) => names.has(crate.name));
};

/** The public Rust surface of the crate at `ENDPOINT_ROOT`. */
export const rustSurface = (
  root: string,
  crates: readonly CrateDir[],
  strip: StripSource
): Effect.Effect<RustSurface, FileError | ParityError> =>
  Effect.gen(function* surface() {
    const main = path.join(root, ENDPOINT_ROOT);
    const modules = yield* crateModules(main, strip);
    for (const [file, { source }] of modules) {
      yield* attempt(() => rejectMacros(source, path.relative(root, file)));
    }
    const exported = yield* attempt(() => exportsOf(main, modules));
    const definitions = new Map<string, Item[]>();
    for (const crate of dependencyClosure(crates, ENDPOINT_PACKAGE)) {
      const found =
        crate.name === ENDPOINT_PACKAGE
          ? modules
          : yield* crateModules(
              path.join(root, crate.dir, "src/lib.rs"),
              strip
            );
      for (const item of [...found.values()].flatMap(({ items }) => items)) {
        if (item.public && item.kind !== "use") {
          for (const key of [
            `${crate.name.replaceAll("-", "_")}::${item.name}`,
            item.name,
          ]) {
            definitions.set(key, [...(definitions.get(key) ?? []), item]);
          }
        }
      }
    }
    return yield* attempt(() => {
      const members = new Map<string, readonly string[]>();
      for (const [name, source] of exported) {
        const original = source.split("::").at(-1) || name;
        const crate = source.startsWith("minip2p_")
          ? source.split("::")[0]
          : "minip2p_rs";
        const found =
          definitions.get(`${crate}::${original}`) ??
          definitions.get(original) ??
          [];
        if (found.length === 0 && !EXTERNAL_EXPORTS.has(name)) {
          fail(`blood-parity: can't find the definition of export ${name}`);
        }
        members.set(name, [
          ...new Set(found.flatMap((item) => membersOf(item, name))),
        ]);
      }
      return {
        exports: new Set(exported.keys()),
        members,
        methods: new Set(
          [...modules.values()].flatMap(({ items }) => methodsOf(items))
        ),
      };
    });
  });

/** The public Blood surface of one stripped `.blood` source. */
export const bloodSurface = (bare: string): BloodSurface => {
  const all = new Set<string>();
  const required = new Set<string>();
  for (const item of itemsOf(bare).filter((entry) => entry.public)) {
    all.add(item.name);
    required.add(item.name);
    for (const member of membersOf(item, item.name, ".")) {
      all.add(member);
      if (/^\w*Event\.\w+$/u.test(member)) {
        required.add(member);
      }
    }
  }
  return { all, required };
};

/** Names in a cell's code spans, with `a.{b, c}` standing for `a.b` and `a.c`. */
const namesIn = (cell: string): string[] =>
  [...cell.matchAll(/`(?<span>[^`]+)`/gu)].flatMap(({ groups }) => {
    const span = groups?.span ?? "";
    const list = /^(?<head>[^{]*)\{(?<names>[^}]*)\}$/u.exec(span);
    return list
      ? (list.groups?.names ?? "")
          .split(",")
          .map((name) => `${list.groups?.head}${name.trim()}`)
      : [span];
  });

/** Rows of every `| Rust | Blood | Status | Notes |` table in the mapping. */
export const parityRows = (text: string): ParityRow[] => {
  const rows: ParityRow[] = [];
  let inTable = false;
  for (const [offset, line] of splitLines(text).entries()) {
    const cells = line
      .split("|")
      .slice(1, -1)
      .map((cell) => cell.trim());
    if (!line.startsWith("|")) {
      inTable = false;
    } else if (cells.join("|") === "Rust|Blood|Status|Notes") {
      inTable = true;
    } else if (inTable && !/^\|[\s:|-]+$/u.test(line)) {
      const [rust = "", blood = "", status = "", note = ""] = cells;
      if (cells.length !== 4) {
        fail(`blood-parity: ${PARITY_FILE}:${offset + 1} needs four cells`);
      }
      rows.push({
        blood: namesIn(blood),
        line: offset + 1,
        note,
        rust: namesIn(rust),
        status,
      });
    }
  }
  return rows;
};

const METHOD = /^Endpoint(?:Builder)?(?:<\w+>)?::(?<name>\w+)$/u;
const EVENT = /^EndpointEvent::\w+$/u;

/**
 * Whether the native library's source calls the method or names the event
 * `name`, as it must for Blood to reach it. Other names count as used.
 */
const isUsed = (name: string, cabi: string): boolean => {
  const method = METHOD.exec(name)?.groups?.name;
  if (method !== undefined) {
    return new RegExp(
      String.raw`(?:\.|\bEndpoint(?:Builder)?::)${method}\s*\(`,
      "u"
    ).test(cabi);
  }
  return (
    !EVENT.test(name) || new RegExp(String.raw`\b${name}\b`, "u").test(cabi)
  );
};

const rowErrors = (
  row: ParityRow,
  blood: BloodSurface,
  cabi: string
): string[] => {
  const { note, status } = row;
  if (!STATUSES.has(status)) {
    return [`unknown status \`${status}\``];
  }
  const errors = row.blood
    .filter((name) => !blood.all.has(name))
    .map((name) => `Blood has no public \`${name}\``);
  if ((row.rust.length === 0) !== (status === "blood-only")) {
    errors.push("exactly the `blood-only` rows name no Rust item");
  }
  if ((status === "gap" || status === "n/a") === row.blood.length > 0) {
    errors.push(
      `a \`${status}\` row must name ${row.blood.length > 0 ? "no" : "a"} Blood item`
    );
  }
  if (status !== "covered" && status !== "gap" && note === "") {
    errors.push(`a \`${status}\` row needs a note`);
  }
  if (BOUND.has(status)) {
    errors.push(
      ...row.rust
        .filter((name) => !isUsed(name, cabi))
        .map((name) => `crates/blood-cabi never uses \`${name}\``)
    );
  }
  return errors;
};

/**
 * Every Rust name that needs a row. A type's fields and variants do once Blood
 * has the type, and a variant's fields once Blood has the variant.
 */
const expectedNames = (
  rust: RustSurface,
  isBound: (name: string) => boolean
): Set<string> =>
  new Set([
    ...rust.exports,
    ...rust.methods,
    ...[...rust.members].flatMap(([type, members]) =>
      members.filter(
        (member) =>
          isBound(type) &&
          (!member.includes(".") || isBound(member.split(".", 1)[0] ?? ""))
      )
    ),
  ]);

/** Every way `rows` disagrees with the two surfaces. */
export const parityErrors = (
  rows: readonly ParityRow[],
  rust: RustSurface,
  blood: BloodSurface,
  cabi: string
): string[] => {
  const errors = rows.flatMap((row) =>
    rowErrors(row, blood, cabi).map(
      (error) => `blood-parity: ${PARITY_FILE}:${row.line} ${error}`
    )
  );
  const listed = new Map<string, ParityRow>();
  for (const row of rows) {
    for (const name of row.rust) {
      const earlier = listed.get(name);
      if (earlier) {
        errors.push(
          `blood-parity: ${PARITY_FILE}:${row.line} \`${name}\` is already on line ${earlier.line}`
        );
      }
      listed.set(name, row);
    }
  }
  const expected = expectedNames(rust, (name) =>
    BOUND.has(listed.get(name)?.status ?? "")
  );
  for (const name of sortedStrings(expected)) {
    if (!listed.has(name)) {
      errors.push(
        `blood-parity: public Rust \`${name}\` has no row in ${PARITY_FILE}; decide what Blood does about it`
      );
    }
  }
  for (const [name, row] of listed) {
    if (!expected.has(name)) {
      errors.push(
        `blood-parity: ${PARITY_FILE}:${row.line} \`${name}\` is not public Rust, or belongs to a type or variant that is not covered or partial`
      );
    }
  }
  const cited = new Set(rows.flatMap((row) => row.blood));
  for (const name of sortedStrings(blood.required)) {
    if (!cited.has(name)) {
      errors.push(
        `blood-parity: Blood \`${name}\` is in no row of ${PARITY_FILE}`
      );
    }
  }
  return errors;
};

const TEXTS =
  /\bpub const (?<name>\w+)\s*:\s*(?:&(?:'static )?str|&?\[&?str(?:; \d+)?\])\s*=(?:\s*&?(?<list>\[))?/gu;

/**
 * The public constants of `source` that hold one text or a list of them, each
 * as the expressions in it. `bare` is the stripped source, which finds them.
 */
export const textConstants = (
  source: string,
  bare: string
): Map<string, string[]> =>
  new Map(
    [...bare.matchAll(TEXTS)].map((found) => {
      const start = found.index + found[0].length;
      const items = found.groups?.list
        ? splitCommas(source.slice(start, closeOf(bare, start - 1) - 1))
        : [source.slice(start, bare.indexOf(";", start))];
      return [
        found.groups?.name ?? "",
        items.map((item) => item.trim()).filter((item) => item !== ""),
      ];
    })
  );

/** Every list in `blood` that differs from the Rust constant of its name. */
export const protocolListErrors = (
  blood: ReadonlyMap<string, readonly string[]>,
  rust: ReadonlyMap<string, readonly string[]>
): string[] => {
  const literal = (item: string): string =>
    item.startsWith('"')
      ? item
      : (rust.get(item.split("::").at(-1) ?? "")?.join(", ") ??
        fail(`blood-parity: can't find the Rust constant ${item}`));
  return [...blood].flatMap(([name, ids]) => {
    const wanted = rust.get(name)?.map(literal).join(", ") ?? "no such list";
    return wanted === ids.join(", ")
      ? []
      : [`blood-parity: Blood \`${name}\` must be Rust's: ${wanted}`];
  });
};

/** The public protocol id constants of every crate. */
const rustProtocolIds = (
  root: string,
  crates: readonly CrateDir[],
  strip: StripSource
): Effect.Effect<Map<string, string[]>, FileError | ParityError> =>
  Effect.gen(function* protocolIds() {
    const ids = new Map<string, string[]>();
    for (const { dir } of crates) {
      const cwd = path.join(root, dir);
      for (const file of new Bun.Glob("src/**/*.rs").scanSync({ cwd })) {
        const source = yield* readText(path.join(cwd, file));
        if (!/\bpub const \w*PROTOCOL_ID/u.test(source)) {
          continue;
        }
        const found = yield* attempt(() =>
          textConstants(source, strip(source))
        );
        for (const [name, items] of found) {
          if (ids.has(name)) {
            return yield* new ParityError({
              message: `blood-parity: two Rust constants are named ${name}`,
            });
          }
          ids.set(name, items);
        }
      }
    }
    return ids;
  });

const bloodSources = (root: string): string[] =>
  [...new Bun.Glob("*.blood").scanSync({ cwd: path.join(root, BLOOD_DIR) })]
    .filter(
      (file) => !file.endsWith("_tests.blood") && file !== "package.blood"
    )
    .map((file) => path.join(root, BLOOD_DIR, file));

/** Checks the mapping in the repository at `root`. */
export const checkBloodParity = (
  root: string,
  crates: readonly CrateDir[],
  strip: StripSource
): Effect.Effect<string[], FileError | ParityError> =>
  Effect.gen(function* parity() {
    const rust = yield* rustSurface(root, crates, strip);
    const surfaces: BloodSurface[] = [];
    const lists = new Map<string, string[]>();
    for (const file of bloodSources(root)) {
      const source = yield* readText(file);
      const bare = strip(source);
      surfaces.push(yield* attempt(() => bloodSurface(bare)));
      for (const [name, ids] of yield* attempt(() =>
        textConstants(source, bare)
      )) {
        if (name.endsWith("_PROTOCOL_IDS")) {
          lists.set(name, ids);
        }
      }
    }
    const blood = {
      all: new Set(surfaces.flatMap((surface) => [...surface.all])),
      required: new Set(surfaces.flatMap((surface) => [...surface.required])),
    };
    const native = yield* crateModules(path.join(root, CABI_ROOT), strip);
    const cabi = [...native.values()].map(({ source }) => source).join("\n");
    const text = yield* readText(path.join(root, PARITY_FILE));
    const ids = yield* rustProtocolIds(root, crates, strip);
    return yield* attempt(() => [
      ...parityErrors(parityRows(text), rust, blood, cabi),
      ...protocolListErrors(lists, ids),
    ]);
  });
