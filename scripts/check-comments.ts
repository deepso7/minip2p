/**
 * Ratchet check against implementation comments.
 *
 * The codebase bans implementation comments: `//` and `/* *\/` in Rust and
 * TS/JS, `#` in shell. A decision belongs in commit history, an explanation in
 * a clearer name or type, and a workaround in an issue. Rustdoc (`///`, `//!`,
 * `/** *\/`, `/*! *\/`), JSDoc (`/** *\/`), and tool directives (`SAFETY:`,
 * `oxlint-disable`, `@ts-expect-error`, `shellcheck`, ...) are not counted; a
 * `//` directive's following `//` lines count as part of it.
 *
 * `scripts/comment-baseline.json` records how many comment lines each file
 * still has. A file may only go down: more comments than its baseline fails,
 * and so does a file that dropped below its baseline without updating it.
 *
 * @module
 */

import { existsSync, writeFileSync } from "node:fs";
import path from "node:path";

import { Console, Effect } from "effect";

import {
  FileError,
  isFile,
  readText,
  runCommandOutput,
  runCommand,
  runMain,
  sortedStrings,
} from "./runtime.ts";
import type { CommandError } from "./runtime.ts";

const ROOT = path.resolve(import.meta.dir, "..");
const BASELINE = path.join(ROOT, "scripts", "comment-baseline.json");

const USAGE = `Ratchet check against implementation comments.

  bun scripts/check-comments.ts              check the ratchet
  bun scripts/check-comments.ts --base REF   also fail if the baseline allows
                                             more than it did at REF (CI, on
                                             pull requests)
  bun scripts/check-comments.ts --update     lower the baseline to the current
                                             counts
  bun scripts/check-comments.ts --list [P..] print every counted comment,
                                             optionally under the given paths`;

const C_LIKE: ReadonlySet<string> = new Set([
  ".rs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);
const HASH: ReadonlySet<string> = new Set([".sh"]);
const EXCLUDED_DIRS = [
  ".agents/",
  ".claude/",
  "code-ref/",
  "fuzz/corpus/",
  "bindings/ts/react-native/src/generated/",
  "bindings/ts/web/wasm/",
] as const;
const EXCLUDED_FILES: ReadonlySet<string> = new Set([
  "bindings/ts/react-native/src/NativeMinip2p.ts",
  "bindings/ts/react-native/src/native.tsx",
  "bindings/ts/node/src/addon.d.ts",
]);
const TS_TRIPLE_SLASH = /^\/\s*<(?:reference|amd-module|amd-dependency)\b/u;
const DIRECTIVE =
  /^(?:SAFETY:|(?:ox|es)lint-(?:disable|enable)|@ts-|@vitest-|noqa|type:\s*ignore|shellcheck|pragma|prettier-ignore|biome-ignore|istanbul|c8 |v8 |@jsx|#region|#endregion|-\*-)/u;
const RUST_RAW_STRING = /^(?:b|c)?r(?<hashes>#*)"/u;
const RUST_CHAR = /^'(?:\\.[^']*|[^\\'\n])'/u;
const REGEX_KEYWORD =
  /(?<!\.\s*)\b(?:return|typeof|case|in|of|delete|void|throw|new|yield|await)\s*$/u;
const REGEX_PREV = "(,=:[!&|?{;+-*%<>~^";
const HEREDOC =
  /<<(?<dash>-?)\s*(?:'(?<single>[^']+)'|"(?<double>[^"]+)"|(?<bare>[^\s'"<>;|&()]+))/uy;
const WORD_CHAR = /^[\p{L}\p{N}_]$/u;
const SPACE = /^\s$/u;

/** A counted comment line: 1-based line number and its trimmed text. */
export type CommentLine = readonly [line: number, text: string];

const suffixOf = (file: string): string => {
  const name = file.slice(file.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 && dot < name.length - 1 ? name.slice(dot) : "";
};

const isDirective = (body: string): boolean => DIRECTIVE.test(body.trim());

const countNewlines = (text: string, start: number, end: number): number => {
  let count = 0;
  for (let index = start; index < end && index < text.length; index += 1) {
    if (text[index] === "\n") {
      count += 1;
    }
  }
  return count;
};

const scanTemplate = (
  text: string,
  start: number
): readonly [number, boolean] => {
  let index = start;
  while (index < text.length) {
    if (text[index] === "\\") {
      index += 2;
    } else if (text[index] === "`") {
      return [index + 1, false];
    } else if (text.startsWith("${", index)) {
      return [index + 2, true];
    } else {
      index += 1;
    }
  }
  return [index, false];
};

const blockComment = (text: string, start: number, rust: boolean): number => {
  let depth = 1;
  let index = start + 2;
  while (index < text.length && depth > 0) {
    if (rust && text.startsWith("/*", index)) {
      depth += 1;
      index += 2;
    } else if (text.startsWith("*/", index)) {
      depth -= 1;
      index += 2;
    } else {
      index += 1;
    }
  }
  return index;
};

const regexLiteralEnd = (text: string, start: number): number => {
  let index = start + 1;
  let inClass = false;
  while (index < text.length && text[index] !== "\n") {
    const char = text[index];
    if (char === "\\") {
      index += 2;
      continue;
    }
    if (char === "[") {
      inClass = true;
    } else if (char === "]") {
      inClass = false;
    } else if (char === "/" && !inClass) {
      break;
    }
    index += 1;
  }
  return index;
};

const stringLiteralEnd = (
  text: string,
  start: number,
  quote: string,
  rust: boolean
): number => {
  let index = start + 1;
  while (index < text.length && text[index] !== quote) {
    if (text[index] === "\\") {
      index += 1;
    } else if (text[index] === "\n" && !rust) {
      break;
    }
    index += 1;
  }
  return index;
};

interface CLexer {
  directiveUntil: number | undefined;
  readonly found: CommentLine[];
  index: number;
  line: number;
  readonly openBraces: ("brace" | "template")[];
  prev: string;
  readonly rust: boolean;
  readonly text: string;
}

const lineComment = (lexer: CLexer): boolean => {
  const { index, line, rust, text } = lexer;
  if (!text.startsWith("//", index)) {
    return false;
  }
  const newline = text.indexOf("\n", index);
  const end = newline === -1 ? text.length : newline;
  const body = text.slice(index + 2, end);
  const doc = rust
    ? (body.startsWith("/") && !body.startsWith("//")) || body.startsWith("!")
    : TS_TRIPLE_SLASH.test(body);
  const lineStart = index === 0 ? 0 : text.lastIndexOf("\n", index - 1) + 1;
  const wholeLine = text.slice(lineStart, index).trim() === "";
  const continues = wholeLine && lexer.directiveUntil === line - 1;
  if (doc) {
    lexer.index = end;
    return true;
  }
  if (isDirective(body) || continues) {
    if (wholeLine) {
      lexer.directiveUntil = line;
    }
  } else {
    lexer.found.push([line, text.slice(index, end).trim()]);
  }
  lexer.index = end;
  return true;
};

const blockCommentLines = (lexer: CLexer): boolean => {
  const { index, line, rust, text } = lexer;
  if (!text.startsWith("/*", index)) {
    return false;
  }
  const end = blockComment(text, index, rust);
  const raw = text.slice(index, end);
  const doc =
    (raw.startsWith("/**") && !raw.startsWith("/***") && raw !== "/**/") ||
    (rust && raw.startsWith("/*!"));
  if (!doc && !isDirective(raw.slice(2))) {
    for (const [offset, part] of raw.split("\n").entries()) {
      lexer.found.push([line + offset, part.trim()]);
    }
  }
  lexer.line += countNewlines(raw, 0, raw.length);
  lexer.index = end;
  return true;
};

const rustLiteral = (lexer: CLexer, char: string): boolean => {
  const { index, text } = lexer;
  const rawString =
    "bcr".includes(char) &&
    (index === 0 || !WORD_CHAR.test(text.charAt(index - 1)))
      ? RUST_RAW_STRING.exec(text.slice(index, index + 260))
      : null;
  if (rawString) {
    const close = `"${rawString.groups?.hashes ?? ""}`;
    const closeAt = text.indexOf(close, index + rawString[0].length);
    const end = closeAt === -1 ? text.length : closeAt + close.length;
    lexer.line += countNewlines(text, index, end);
    lexer.index = end;
    lexer.prev = '"';
    return true;
  }
  if (char !== "'") {
    return false;
  }
  const literal = RUST_CHAR.exec(text.slice(index, index + 12));
  if (literal) {
    lexer.index += literal[0].length;
    lexer.prev = "'";
  } else {
    lexer.index += 1;
  }
  return true;
};

const startsRegex = (lexer: CLexer): boolean =>
  lexer.prev === "" ||
  REGEX_PREV.includes(lexer.prev) ||
  REGEX_KEYWORD.test(
    lexer.text.slice(Math.max(0, lexer.index - 20), lexer.index)
  );

const jsLexeme = (lexer: CLexer, char: string): boolean => {
  const { index, openBraces, text } = lexer;
  if (char === "`" || (char === "}" && openBraces.at(-1) === "template")) {
    if (char === "}") {
      openBraces.pop();
    }
    const [end, expression] = scanTemplate(text, index + 1);
    if (expression) {
      openBraces.push("template");
    }
    lexer.line += countNewlines(text, index, end);
    lexer.index = end;
    lexer.prev = expression ? "{" : "`";
    return true;
  }
  if (char === "{") {
    openBraces.push("brace");
  } else if (char === "}" && openBraces.length > 0) {
    openBraces.pop();
  }
  if (char === "/" && startsRegex(lexer)) {
    lexer.index = regexLiteralEnd(text, index) + 1;
    lexer.prev = "/";
    return true;
  }
  return false;
};

const quotedString = (lexer: CLexer, char: string): boolean => {
  if (char !== '"' && char !== "'") {
    return false;
  }
  const end = stringLiteralEnd(lexer.text, lexer.index, char, lexer.rust);
  lexer.line += countNewlines(lexer.text, lexer.index, end);
  lexer.index = end + 1;
  lexer.prev = char;
  return true;
};

/**
 * Every counted line of every `//` or `/* *\/` comment in `text`. Lexes
 * strings, raw strings, char literals, template literals and (for TS/JS)
 * regex literals, guessed from the previous significant character, so `//`
 * inside them is not mistaken for a comment.
 */
export const cLikeComments = (text: string, rust: boolean): CommentLine[] => {
  const lexer: CLexer = {
    directiveUntil: undefined,
    found: [],
    index: 0,
    line: 1,
    openBraces: [],
    prev: "",
    rust,
    text,
  };
  while (lexer.index < text.length) {
    const char = text.charAt(lexer.index);
    if (char === "\n") {
      lexer.line += 1;
      lexer.index += 1;
    } else if (
      !lineComment(lexer) &&
      !blockCommentLines(lexer) &&
      !(rust ? rustLiteral(lexer, char) : jsLexeme(lexer, char)) &&
      !quotedString(lexer, char)
    ) {
      if (!SPACE.test(char)) {
        lexer.prev = char;
      }
      lexer.index += 1;
    }
  }
  return lexer.found;
};

interface ShellState {
  readonly found: CommentLine[];
  readonly heredocs: (readonly [string, boolean])[];
  quote: string | undefined;
}

const heredocAt = (
  raw: string,
  index: number,
  state: ShellState
): number | undefined => {
  HEREDOC.lastIndex = index;
  const heredoc = HEREDOC.exec(raw);
  if (!heredoc) {
    return undefined;
  }
  const { bare, dash, double, single } = heredoc.groups ?? {};
  const word = single ?? double ?? bare ?? "";
  state.heredocs.push([word.replaceAll("\\", ""), dash === "-"]);
  return HEREDOC.lastIndex;
};

const scanShellLine = (
  raw: string,
  number: number,
  state: ShellState
): void => {
  let index = 0;
  let boundary = true;
  while (index < raw.length) {
    const char = raw.charAt(index);
    const heredocEnd =
      state.quote || char === "\\" || raw.startsWith("<<<", index)
        ? undefined
        : heredocAt(raw, index, state);
    if (state.quote) {
      if (char === "\\" && state.quote === '"') {
        index += 1;
      } else if (char === state.quote) {
        state.quote = undefined;
      }
    } else if (char === "'" || char === '"') {
      state.quote = char;
    } else if (char === "\\" || heredocEnd !== undefined) {
      index = heredocEnd ?? index + 2;
      boundary = false;
      continue;
    } else if (raw.startsWith("<<<", index)) {
      index += 2;
    } else if (char === "#" && boundary) {
      if (!isDirective(raw.slice(index + 1))) {
        state.found.push([number, raw.slice(index).trim()]);
      }
      return;
    }
    boundary = !state.quote && " \t;|&()".includes(char);
    index += 1;
  }
};

const endsWithLineContinuation = (line: string): boolean => {
  let backslashes = 0;
  for (
    let index = line.length - 1;
    index >= 0 && line[index] === "\\";
    index -= 1
  ) {
    backslashes += 1;
  }
  return backslashes % 2 === 1;
};

/**
 * Every `#` comment in shell `text`. Quotes carry across lines, a heredoc body
 * is skipped up to its full delimiter (tabs stripped for `<<-`), and `#`
 * starts a comment only at a token boundary, so `$#` and `${#var}` are not
 * comments.
 */
export const shellComments = (text: string): CommentLine[] => {
  const state: ShellState = { found: [], heredocs: [], quote: undefined };
  let bodyOf: readonly [string, boolean] | undefined;
  for (const [offset, raw] of text.split("\n").entries()) {
    if (bodyOf) {
      const [delimiter, stripTabs] = bodyOf;
      if ((stripTabs ? raw.replace(/^\t+/u, "") : raw) === delimiter) {
        bodyOf = state.heredocs.shift();
      }
      continue;
    }
    if (offset > 0 || !raw.startsWith("#!")) {
      scanShellLine(raw, offset + 1, state);
      if (
        state.heredocs.length > 0 &&
        !state.quote &&
        !endsWithLineContinuation(raw)
      ) {
        bodyOf = state.heredocs.shift();
      }
    }
  }
  return state.found;
};

const trackedFiles = (): Effect.Effect<string[], CommandError> =>
  Effect.map(runCommand(["git", "ls-files", "-z"], ROOT), (out) =>
    out
      .split("\0")
      .filter(
        (name) =>
          name &&
          !EXCLUDED_DIRS.some((dir) => name.startsWith(dir)) &&
          !EXCLUDED_FILES.has(name) &&
          (C_LIKE.has(suffixOf(name)) || HASH.has(suffixOf(name))) &&
          isFile(path.join(ROOT, name))
      )
  );

const comments = (file: string): Effect.Effect<CommentLine[], FileError> =>
  Effect.map(readText(path.join(ROOT, file)), (text) =>
    suffixOf(file) === ".sh"
      ? shellComments(text)
      : cLikeComments(text, suffixOf(file) === ".rs")
  );

const countComments = (
  files: readonly string[]
): Effect.Effect<Map<string, number>, FileError> =>
  Effect.gen(function* count() {
    const counts = new Map<string, number>();
    for (const file of files) {
      const found = (yield* comments(file)).length;
      if (found > 0) {
        counts.set(file, found);
      }
    }
    return counts;
  });

const parseBaseline = (text: string): Map<string, number> =>
  new Map(
    Object.entries(JSON.parse(text) as Record<string, unknown>).map(
      ([file, count]) => [file, Number(count)]
    )
  );

const sum = (values: Iterable<number>): number => {
  let total = 0;
  for (const value of values) {
    total += value;
  }
  return total;
};

const list = (
  prefixes: readonly string[]
): Effect.Effect<number, CommandError | FileError> =>
  Effect.gen(function* listComments() {
    for (const file of yield* trackedFiles()) {
      if (
        prefixes.length > 0 &&
        !prefixes.some((prefix) => file.startsWith(prefix))
      ) {
        continue;
      }
      for (const [number, body] of yield* comments(file)) {
        yield* Console.log(`${file}:${number}: ${body}`);
      }
    }
    return 0;
  });

const update = (
  counts: ReadonlyMap<string, number>,
  baseline: ReadonlyMap<string, number>
): Effect.Effect<number, FileError> =>
  Effect.gen(function* updateBaseline() {
    const raised = sortedStrings(
      [...counts]
        .filter(([file, count]) => count > (baseline.get(file) ?? 0))
        .map(([file]) => file)
    );
    if (raised.length > 0 && existsSync(BASELINE)) {
      yield* Console.log(
        "--update only lowers the baseline; these files gained comments:"
      );
      for (const file of raised) {
        yield* Console.log(
          `  ${file}: ${baseline.get(file) ?? 0} -> ${counts.get(file) ?? 0}`
        );
      }
      return 1;
    }
    const ordered = Object.fromEntries(
      sortedStrings(counts.keys()).map((file) => [file, counts.get(file)])
    );
    yield* Effect.try({
      catch: () => new FileError({ message: `cannot write ${BASELINE}` }),
      try: () =>
        writeFileSync(BASELINE, `${JSON.stringify(ordered, null, 2)}\n`),
    });
    yield* Console.log(
      `baseline: ${sum(counts.values())} comment lines in ${counts.size} files`
    );
    return 0;
  });

const raisedSince = (
  baseRef: string,
  baseline: ReadonlyMap<string, number>
): Effect.Effect<string[] | undefined, CommandError> =>
  Effect.gen(function* raised() {
    const resolved = yield* runCommandOutput(
      ["git", "rev-parse", "--verify", "--quiet", `${baseRef}^{commit}`],
      ROOT
    );
    if (resolved.exitCode !== 0) {
      return;
    }
    const shown = yield* runCommandOutput(
      ["git", "show", `${baseRef}:scripts/comment-baseline.json`],
      ROOT
    );
    if (shown.exitCode !== 0) {
      return [];
    }
    const base = parseBaseline(shown.stdout);
    return sortedStrings(baseline.keys()).flatMap((file) => {
      const allowed = baseline.get(file) ?? 0;
      const before = base.get(file) ?? 0;
      return allowed > before
        ? [`${file}: baseline raised from ${before} to ${allowed}`]
        : [];
    });
  });

const check = (
  counts: ReadonlyMap<string, number>,
  baseline: ReadonlyMap<string, number>,
  baseRef: string | undefined
): Effect.Effect<number, CommandError> =>
  Effect.gen(function* checkRatchet() {
    const problems: string[] = [];
    if (baseRef !== undefined) {
      const raised = yield* raisedSince(baseRef, baseline);
      if (raised === undefined) {
        yield* Console.log(`--base ${baseRef}: not a commit`);
        return 2;
      }
      problems.push(...raised);
    }
    for (const file of sortedStrings(counts.keys())) {
      const found = counts.get(file) ?? 0;
      const allowed = baseline.get(file) ?? 0;
      if (found > allowed) {
        problems.push(
          `${file}: ${found} comment lines, baseline allows ${allowed}`
        );
      }
    }
    const stale = sortedStrings(baseline.keys()).filter(
      (file) => (counts.get(file) ?? 0) < (baseline.get(file) ?? 0)
    );
    if (stale.length > 0) {
      problems.push(
        "These files lost comments; lock that in with `bun scripts/check-comments.ts --update`:",
        ...stale.map(
          (file) =>
            `  ${file}: ${baseline.get(file) ?? 0} -> ${counts.get(file) ?? 0}`
        )
      );
    }
    if (problems.length > 0) {
      yield* Console.log(
        [
          ...problems,
          "",
          "Implementation comments are banned (put rationale in rustdoc, clear names/types, or commit history):",
          "record decisions in commit history, workarounds in an issue, and let the code say the rest.",
          "`bun scripts/check-comments.ts --list <path>` prints the offending comments.",
        ].join("\n")
      );
      return 1;
    }
    yield* Console.log(
      `comments ratchet ok: ${sum(counts.values())} lines left in ${counts.size} files`
    );
    return 0;
  });

const main = (
  argv: readonly string[]
): Effect.Effect<number, CommandError | FileError> =>
  Effect.gen(function* cli() {
    let baseRef: string | undefined;
    let args = argv;
    const [first, ...rest] = argv;
    if (first === "--base" && rest.length === 1) {
      [baseRef] = rest;
      args = [];
    } else if (
      first !== undefined &&
      first !== "--list" &&
      !(first === "--update" && rest.length === 0)
    ) {
      yield* Console.log(USAGE);
      return 2;
    }
    if (args[0] === "--list") {
      return yield* list(args.slice(1));
    }
    const counts = yield* countComments(yield* trackedFiles());
    const baseline = existsSync(BASELINE)
      ? parseBaseline(yield* readText(BASELINE))
      : new Map<string, number>();
    if (args[0] === "--update") {
      return yield* update(counts, baseline);
    }
    return yield* check(counts, baseline, baseRef);
  });

if (import.meta.main) {
  process.exitCode = await runMain(main(Bun.argv.slice(2)));
}
