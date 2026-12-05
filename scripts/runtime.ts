/* oxlint-disable max-classes-per-file -- The tagged errors shared by every script live together. */
/**
 * Shared Effect plumbing for the repository scripts: subprocesses, file reads,
 * and a CLI entry point that turns typed failures into exit codes.
 *
 * @module
 */

import { appendFileSync, readFileSync, statSync } from "node:fs";

import { Cause, Console, Data, Effect, Exit, Schema } from "effect";

/** A subprocess could not start or exited non-zero. */
export class CommandError extends Data.TaggedError("CommandError")<{
  readonly message: string;
}> {}

/** The command line was not understood. */
export class UsageError extends Data.TaggedError("UsageError")<{
  readonly message: string;
}> {}

/** A file could not be read or written. */
export class FileError extends Data.TaggedError("FileError")<{
  readonly message: string;
}> {}

/** Captured output of a finished subprocess. */
export interface CommandOutput {
  readonly exitCode: number;
  readonly stderr: string;
  readonly stdout: string;
}

const describeCause = (cause: unknown): string =>
  cause instanceof Error ? cause.message : String(cause);

/** Runs `command` in `cwd` and returns its output whatever its exit code. */
export const runCommandOutput = (
  command: readonly string[],
  cwd: string
): Effect.Effect<CommandOutput, CommandError> =>
  Effect.tryPromise({
    catch: (cause) =>
      new CommandError({
        message: `${command.join(" ")}: ${describeCause(cause)}`,
      }),
    try: async (signal) => {
      const child = Bun.spawn([...command], {
        cwd,
        signal,
        stderr: "pipe",
        stdin: "ignore",
        stdout: "pipe",
      });
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ]);
      return { exitCode, stderr, stdout };
    },
  });

/** Runs `command` in `cwd` and returns its stdout, failing on a non-zero exit. */
export const runCommand = (
  command: readonly string[],
  cwd: string
): Effect.Effect<string, CommandError> =>
  Effect.flatMap(runCommandOutput(command, cwd), (output) =>
    output.exitCode === 0
      ? Effect.succeed(output.stdout)
      : Effect.fail(
          new CommandError({
            message: `${command.join(" ")} exited with ${output.exitCode}${
              output.stderr.trim() ? `:\n${output.stderr.trimEnd()}` : ""
            }`,
          })
        )
  );

const CargoDependencySchema = Schema.Struct({
  features: Schema.Array(Schema.String),
  kind: Schema.NullOr(Schema.String),
  name: Schema.String,
  optional: Schema.Boolean,
  rename: Schema.NullOr(Schema.String),
  uses_default_features: Schema.Boolean,
});

const CargoTargetSchema = Schema.Struct({
  doctest: Schema.Boolean,
  kind: Schema.Array(Schema.String),
  name: Schema.String,
  src_path: Schema.String,
});

const CargoPackageSchema = Schema.Struct({
  dependencies: Schema.Array(CargoDependencySchema),
  features: Schema.Record(Schema.String, Schema.Array(Schema.String)),
  manifest_path: Schema.String,
  name: Schema.String,
  publish: Schema.NullOr(Schema.Array(Schema.String)),
  targets: Schema.Array(CargoTargetSchema),
});

const CargoMetadataSchema = Schema.Struct({
  packages: Schema.Array(CargoPackageSchema),
});

/** A dependency edge from `cargo metadata`. */
export type CargoDependency = typeof CargoDependencySchema.Type;

/** A workspace member from `cargo metadata --no-deps`. */
export type CargoPackage = typeof CargoPackageSchema.Type;

/** The part of `cargo metadata --no-deps` the scripts read. */
export type CargoMetadata = typeof CargoMetadataSchema.Type;

/** Workspace members from `cargo metadata --no-deps` run in `root`. */
export const loadCargoMetadata = (
  root: string
): Effect.Effect<CargoMetadata, CommandError | Schema.SchemaError> =>
  Effect.flatMap(
    runCommand(
      ["cargo", "metadata", "--no-deps", "--format-version", "1"],
      root
    ),
    Schema.decodeUnknownEffect(Schema.fromJsonString(CargoMetadataSchema))
  );

/** `text` with `\r\n` and lone `\r` line breaks turned into `\n`. */
export const normalizeNewlines = (text: string): string =>
  text.replaceAll(/\r\n?/gu, "\n");

/**
 * Reads `path` as UTF-8, replacing invalid sequences and normalizing line
 * breaks to `\n`.
 */
export const readText = (path: string): Effect.Effect<string, FileError> =>
  Effect.try({
    catch: (cause) =>
      new FileError({
        message: `cannot read ${path}: ${describeCause(cause)}`,
      }),
    try: () => normalizeNewlines(readFileSync(path, "utf-8")),
  });

/** Appends `text` to `path`. */
export const appendText = (
  path: string,
  text: string
): Effect.Effect<void, FileError> =>
  Effect.try({
    catch: (cause) =>
      new FileError({
        message: `cannot write ${path}: ${describeCause(cause)}`,
      }),
    try: () => appendFileSync(path, text, "utf-8"),
  });

/** Whether `path` names an existing regular file, following symlinks. */
export const isFile = (path: string): boolean =>
  statSync(path, { throwIfNoEntry: false })?.isFile() ?? false;

/** Whether `path` names an existing directory, following symlinks. */
export const isDirectory = (path: string): boolean =>
  statSync(path, { throwIfNoEntry: false })?.isDirectory() ?? false;

const LINE_BREAKS: ReadonlySet<string> = new Set(
  [10, 11, 12, 13, 28, 29, 30, 133, 8232, 8233].map((code) =>
    String.fromCodePoint(code)
  )
);

/**
 * Splits `text` into lines like Python's `str.splitlines`: every line
 * terminator ends a line, and a trailing terminator adds no empty line.
 */
export const splitLines = (text: string): string[] => {
  const lines: string[] = [];
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    if (LINE_BREAKS.has(text.charAt(index))) {
      lines.push(text.slice(start, index));
      if (text.startsWith("\r\n", index)) {
        index += 1;
      }
      start = index + 1;
    }
  }
  if (start < text.length) {
    lines.push(text.slice(start));
  }
  return lines;
};

/** Escapes `text` for literal use inside a regular expression. */
export const escapeRegExp = (text: string): string =>
  text.replaceAll(/[.*+?^${}()|[\]\\/]/gu, String.raw`\$&`);

/** Compares strings by UTF-16 code unit (matches Python for ASCII/BMP names). */
export const compareStrings = (left: string, right: string): number => {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
};

/** `values` sorted by UTF-16 code unit, as a new array. */
export const sortedStrings = (values: Iterable<string>): string[] =>
  [...values].toSorted(compareStrings);

/**
 * Runs a script's program and resolves to its exit code: the program's own
 * code on success, or 1 after printing the failure to stderr.
 */
export const runMain = async (
  program: Effect.Effect<number, { readonly message: string }>
): Promise<number> => {
  const exit = await Effect.runPromiseExit(program);
  if (Exit.isSuccess(exit)) {
    return exit.value;
  }
  const failure = Cause.findError(exit.cause);
  const message =
    failure._tag === "Success"
      ? failure.success.message
      : Cause.pretty(exit.cause);
  await Effect.runPromise(Console.error(message));
  return 1;
};
