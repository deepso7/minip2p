/**
 * Check that the Gungraun bench ids in the `ir` targets of bench/targets match
 * `GUNGRAUN_NAMES` in scripts/bench-results.ts, so a new or renamed IR bench
 * fails CI instead of the results merge on the bench instance.
 *
 * @module
 */

import path from "node:path";

import { Console, Data, Effect } from "effect";
import type { Schema } from "effect";

import { GUNGRAUN_NAMES } from "./bench-results.ts";
import {
  compareStrings,
  loadCargoMetadata,
  readText,
  runMain,
  sortedStrings,
  splitLines,
} from "./runtime.ts";
import type { CommandError, FileError } from "./runtime.ts";

const ROOT = path.resolve(import.meta.dir, "..");

const ATTRIBUTE = /#\[\s*(?<kind>bench|benches)::(?<id>\w+)/gu;
const FUNCTION = /\bfn\s+(?<name>\w+)/u;

/** A bench source uses a form this check does not understand. */
class BenchIdError extends Data.TaggedError("BenchIdError")<{
  readonly message: string;
}> {}

const benchIds = (
  source: string,
  file: string
): Effect.Effect<string[], BenchIdError> =>
  Effect.gen(function* ids() {
    const found: string[] = [];
    for (const block of source.split("#[library_benchmark]").slice(1)) {
      const fn = FUNCTION.exec(block);
      if (!fn) {
        return yield* new BenchIdError({
          message: `${file}: \`#[library_benchmark]\` without a function`,
        });
      }
      const attributes = [...block.slice(0, fn.index).matchAll(ATTRIBUTE)];
      if (attributes.some((match) => match.groups?.kind === "benches")) {
        return yield* new BenchIdError({
          message: `${file}: \`#[benches::...]\` ids are not supported by this check; extend it`,
        });
      }
      found.push(
        ...(attributes.length > 0
          ? attributes.map((match) => match.groups?.id ?? "")
          : [fn.groups?.name ?? ""])
      );
    }
    return found;
  });

const pairKey = (pkg: string, target: string): string => `${pkg}\0${target}`;

const describeKey = (key: string): readonly [string, string] => {
  const [pkg = "", target = ""] = key.split("\0");
  return [pkg, target];
};

const quotedList = (items: readonly string[]): string =>
  `[${items.map((item) => `'${item}'`).join(", ")}]`;

const main: Effect.Effect<
  number,
  BenchIdError | CommandError | FileError | Schema.SchemaError
> = Effect.gen(function* cli() {
  const targets = new Set(
    splitLines(yield* readText(path.join(ROOT, "bench/targets"))).flatMap(
      (line) => {
        const fields = line.trim().split(/\s+/u);
        return fields[0] === "ir"
          ? [pairKey(fields[1] ?? "", fields[3] ?? "")]
          : [];
      }
    )
  );
  const metadata = yield* loadCargoMetadata(ROOT);
  const sources = new Map(
    metadata.packages.flatMap((pkg) =>
      pkg.targets
        .filter((target) => target.kind.includes("bench"))
        .map(
          (target) => [pairKey(pkg.name, target.name), target.src_path] as const
        )
    )
  );
  const errors: string[] = [];
  for (const key of sortedStrings(sources.keys())) {
    const source = yield* readText(sources.get(key) ?? "");
    if (source.includes("gungraun::main!") && !targets.has(key)) {
      const [pkg, target] = describeKey(key);
      errors.push(
        `${pkg} bench ${target} uses Gungraun but is not an \`ir\` line in bench/targets`
      );
    }
  }
  const ids: string[] = [];
  for (const key of [...targets].toSorted(compareStrings)) {
    const file = sources.get(key);
    if (file === undefined) {
      const [pkg, target] = describeKey(key);
      errors.push(`bench/targets: ${pkg} has no bench target ${target}`);
      continue;
    }
    ids.push(...(yield* benchIds(yield* readText(file), file)));
  }
  const counts = new Map<string, number>();
  for (const id of ids) {
    counts.set(id, (counts.get(id) ?? 0) + 1);
  }
  const duplicates = sortedStrings(
    [...counts].filter(([, count]) => count > 1).map(([id]) => id)
  );
  const missing = sortedStrings(
    new Set(ids.filter((id) => !Object.hasOwn(GUNGRAUN_NAMES, id)))
  );
  const stale = sortedStrings(
    Object.keys(GUNGRAUN_NAMES).filter((id) => !counts.has(id))
  );
  if (duplicates.length > 0) {
    errors.push(`duplicate Gungraun ids: ${quotedList(duplicates)}`);
  }
  if (missing.length > 0) {
    errors.push(
      `Gungraun ids missing from GUNGRAUN_NAMES in scripts/bench-results.ts: ${quotedList(missing)}`
    );
  }
  if (stale.length > 0) {
    errors.push(
      `GUNGRAUN_NAMES entries no IR bench defines: ${quotedList(stale)}`
    );
  }
  if (errors.length > 0) {
    yield* Console.error(errors.map((error) => `error: ${error}`).join("\n"));
    return 1;
  }
  yield* Console.log(`${ids.length} Gungraun ids match GUNGRAUN_NAMES`);
  return 0;
});

if (import.meta.main) {
  process.exitCode = await runMain(main);
}
