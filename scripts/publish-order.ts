/**
 * Print the workspace's publishable crates in crates.io publish order.
 *
 * Reads `cargo metadata` and sorts topologically over normal and build
 * dependencies, optional ones included: crates.io resolves those at publish
 * time. Dev dependencies are left out because `cargo publish` strips
 * unversioned ones, so they are never a prerequisite. Ties break
 * alphabetically, so the order only changes when the dependency graph does.
 * publish.yml publishes in this order.
 *
 * @module
 */

import { Console, Data, Effect } from "effect";
import type { Schema } from "effect";

import { loadCargoMetadata, runMain, sortedStrings } from "./runtime.ts";
import type { CargoPackage, CommandError } from "./runtime.ts";

/** The publishable crates cannot be ordered. */
export class PublishOrderError extends Data.TaggedError("PublishOrderError")<{
  readonly message: string;
}> {}

/** Publishable crates of `packages`, each after every crate it depends on. */
export const publishOrder = (
  packages: readonly CargoPackage[]
): Effect.Effect<string[], PublishOrderError> =>
  Effect.gen(function* order() {
    const workspace = new Map(packages.map((pkg) => [pkg.name, pkg]));
    const publishable = new Set(
      packages
        .filter((pkg) => pkg.publish === null || pkg.publish.length > 0)
        .map((pkg) => pkg.name)
    );
    const prerequisites = new Map<string, Set<string>>();
    for (const name of publishable) {
      const deps = new Set<string>();
      for (const dep of workspace.get(name)?.dependencies ?? []) {
        if (dep.kind === "dev" || !workspace.has(dep.name)) {
          continue;
        }
        if (!publishable.has(dep.name)) {
          return yield* new PublishOrderError({
            message: `${name} depends on ${dep.name}, which is not published`,
          });
        }
        deps.add(dep.name);
      }
      prerequisites.set(name, deps);
    }
    const published: string[] = [];
    const done = new Set<string>();
    while (prerequisites.size > 0) {
      const [next] = sortedStrings(
        [...prerequisites]
          .filter(([, deps]) => [...deps].every((dep) => done.has(dep)))
          .map(([name]) => name)
      );
      if (next === undefined) {
        const cycle = sortedStrings(prerequisites.keys())
          .map((name) => `'${name}'`)
          .join(", ");
        return yield* new PublishOrderError({
          message: `dependency cycle among [${cycle}]`,
        });
      }
      published.push(next);
      done.add(next);
      prerequisites.delete(next);
    }
    return published;
  });

const main: Effect.Effect<number, CommandError | Schema.SchemaError> =
  Effect.gen(function* cli() {
    const metadata = yield* loadCargoMetadata(process.cwd());
    const order = yield* publishOrder(metadata.packages);
    yield* Console.log(order.join("\n"));
    return 0;
  }).pipe(
    Effect.catchTag("PublishOrderError", (failure) =>
      Effect.as(Console.error(failure.message), 1)
    )
  );

if (import.meta.main) {
  process.exitCode = await runMain(main);
}
