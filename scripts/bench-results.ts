/**
 * Normalize benchmark output, and compare a head result with its base's from
 * the same run.
 *
 * ```sh
 * bun scripts/bench-results.ts start --output MARKER
 * bun scripts/bench-results.ts criterion --since MARKER --output OUT --git-sha SHA [--root DIR]
 * bun scripts/bench-results.ts gungraun --since MARKER --output OUT --git-sha SHA [--root DIR]
 * bun scripts/bench-results.ts custom --since MARKER --output OUT --git-sha SHA [--root DIR]
 * bun scripts/bench-results.ts vitest --report REPORT --output OUT --git-sha SHA
 * bun scripts/bench-results.ts merge INPUT... --output OUT [--git-sha SHA]
 * bun scripts/bench-results.ts compare --base BASE --head HEAD --output OUT
 *     [--base-source DIR --head-source DIR] [--base-ref REF] [--run-url URL]
 * ```
 *
 * @module
 */

import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  existsSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import { Console, Data, Effect } from "effect";

import { compareStrings, runMain, UsageError } from "./runtime.ts";

const SCHEMA_VERSION = 1;
const TIERS = ["rust-micro", "rust-wall", "node-ffi"] as const;

const METRICS: ReadonlySet<string> = new Set([
  "Ir",
  "median_ns",
  "mb_per_s",
  "wakeups_per_s",
  "cpu_ms_per_s",
  "allocs_per_mb",
  "bytes_allocated_per_mb",
  "datagrams_per_mb",
  "avg_datagram_bytes",
  "datagrams_per_receive_call",
  "allocs_per_msg",
  "bytes_allocated_per_msg",
  "rtt_us_p50",
  "rtt_us_p99",
]);

const BANDS: ReadonlyMap<string, readonly [changed: number, notable: number]> =
  new Map([
    ["Ir", [1, 2]],
    ["allocs_per_msg", [1, 2]],
    ["bytes_allocated_per_msg", [1, 2]],
  ]);

/** Every Criterion benchmark id a `wall` run must produce. */
export const EXPECTED_CRITERION: ReadonlySet<string> = new Set([
  "quic/idle_poll/1",
  "quic/idle_poll/64",
  "quic/idle_poll/256",
  "quic/idle_poll/512",
  ...[
    "readiness_poll",
    "readiness_poll_sparse",
    "transport_poll_idle",
    "transport_poll_sparse",
  ].flatMap((group) =>
    [1, 64, 256, 512].map((count) => `tcp/${group}/${count}`)
  ),
  "e2e/tcp/setup",
  "e2e/tcp/ping",
  "e2e/tcp/echo_64b",
  "e2e/tcp/echo_64b_crossed_4x4",
  "e2e/tcp/transfer_1mib",
  "e2e/quic/setup",
  "e2e/quic/ping",
  "e2e/quic/echo_64b",
  "e2e/quic/echo_64b_crossed_4x4",
  "e2e/quic/transfer_1mib",
]);

const RELAY_CASES = [
  "next_deadline",
  "tick_idle",
  "tick_expire_100",
  "reserve_new_peer",
  "connect_new_peer",
  "hop_admission",
  "close_connection_100_circuits",
  "close_destination_connection",
  "reset_holding_full_tails",
] as const;

/** Gungraun benchmark id to result name, for every IR bench. */
export const GUNGRAUN_NAMES: Readonly<Record<string, string>> = {
  decode_binary: "multiaddr/decode_binary",
  encode_binary: "multiaddr/encode_binary",
  gossipsub_forward_1_kib_128: "pubsub/gossipsub_forward_1KiB/128",
  gossipsub_forward_1_kib_32: "pubsub/gossipsub_forward_1KiB/32",
  gossipsub_forward_1_kib_8: "pubsub/gossipsub_forward_1KiB/8",
  gossipsub_heartbeat_1000_peers_100_topics:
    "pubsub/gossipsub_heartbeat_1000_peers_100_topics",
  gossipsub_publish_32x60_kib: "pubsub/gossipsub_publish_32x60KiB",
  next_deadline: "peer_book_128_peers_16_addrs/next_deadline",
  parse_text: "multiaddr/parse_text",
  queued_send_16kib_window_updates:
    "yamux/256KiB/queued_send_16KiB_window_updates",
  relay_handle_event_same_now_128_pending_hops:
    "relay_handle_event_same_now_128_pending_hops",
  session_receive_and_drain: "yamux/64KiB/session_receive_and_drain",
  session_send_and_drain: "yamux/64KiB/session_send_and_drain",
  sparse_send_8_of_1024_streams: "yamux/1024_streams/sparse_send_8_streams",
  tick_active: "peer_book_128_peers_16_addrs/tick_active",
  tick_expire: "peer_book_128_peers_16_addrs/tick_expire",
  tick_expire_sparse: "peer_book_128_peers_16_addrs/tick_expire_sparse_4",
  ...Object.fromEntries(
    ["100", "1k", "10k"].flatMap((size) =>
      RELAY_CASES.map((name) => [
        `relay_${size}_${name}`,
        `relay_server_${size}/${name}`,
      ])
    )
  ),
};

const EXPECTED_VITEST: ReadonlySet<string> = new Set([
  "sdk_drain_flood",
  "sdk_stream_transfer",
  "raw_drain_events",
  "connected_peers_sync",
]);

/** A `(tier, name, metric)` row key. */
export type RowKey = readonly [tier: string, name: string, metric: string];

const keyString = (key: RowKey): string => JSON.stringify(key);

const QUIC_RELAYED_ENDPOINTS = [
  ["quic", ["client", "target"]],
  ["relayed", ["client", "target", "relay"]],
] as const;

/** Every row the `custom` benches must write. */
export const EXPECTED_CUSTOM: readonly RowKey[] = [
  ...["quic_only", "quic_dual_stack", "full", "full_no_mdns"].flatMap(
    (variant) =>
      ["wakeups_per_s", "cpu_ms_per_s"].map(
        (metric) => ["rust-wall", `endpoint_idle/${variant}`, metric] as const
      )
  ),
  ...["tcp", "quic", "relayed"].flatMap((name) =>
    ["mb_per_s", "allocs_per_mb", "bytes_allocated_per_mb"].map(
      (metric) => ["rust-wall", `endpoint_throughput/${name}`, metric] as const
    )
  ),
  ...QUIC_RELAYED_ENDPOINTS.flatMap(([name, endpoints]) =>
    endpoints.flatMap((endpoint) =>
      ["sent", "received"].flatMap((direction) =>
        ["datagrams_per_mb", "avg_datagram_bytes"].map(
          (metric) =>
            [
              "rust-wall",
              `endpoint_throughput/${name}/${endpoint}/${direction}`,
              metric,
            ] as const
        )
      )
    )
  ),
  ...QUIC_RELAYED_ENDPOINTS.flatMap(([name, endpoints]) =>
    endpoints.map(
      (endpoint) =>
        [
          "rust-wall",
          `endpoint_throughput/${name}/${endpoint}/received`,
          "datagrams_per_receive_call",
        ] as const
    )
  ),
  ...["quic", "tcp"].map(
    (name) =>
      ["rust-wall", `endpoint_rtt/${name}/100m_100ms`, "mb_per_s"] as const
  ),
  ...["idle", "relay", "pubsub"].flatMap((load) =>
    ["tcp", "quic"].flatMap((transport) =>
      ["rtt_us_p50", "rtt_us_p99"].map(
        (metric) =>
          [
            "rust-wall",
            `endpoint_ping_load/${load}/${transport}`,
            metric,
          ] as const
      )
    )
  ),
  ...[8, 32, 128].flatMap((count) =>
    ["allocs_per_msg", "bytes_allocated_per_msg"].map(
      (metric) =>
        [
          "rust-micro",
          `pubsub/gossipsub_forward_1KiB/${count}`,
          metric,
        ] as const
    )
  ),
];

/** `bench/pins.json` keys whose change makes `Ir` counts incomparable. */
export const IR_PINS: Readonly<Record<string, string>> = {
  gungraun: "Gungraun version",
  profile: "optimization profile",
  rust: "Rust toolchain",
  valgrind: "Valgrind version",
  valgrind_sha256: "Valgrind archive digest",
};

/** Invalid benchmark input. */
export class BenchError extends Data.TaggedError("BenchError")<{
  readonly message: string;
}> {}

/** One measured value. */
export interface ResultRow {
  readonly metric: string;
  readonly name: string;
  readonly tier: string;
  readonly value: number;
}

/** A validated result document. */
export interface ResultDocument {
  readonly git_sha: string;
  readonly rows: readonly ResultRow[];
  readonly schema_version: 1;
}

type Json = Readonly<Record<string, unknown>>;

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Json)
    : {};

const quoteValue = (value: unknown): string => {
  if (value === undefined || value === null) {
    return "None";
  }
  return typeof value === "string" ? `'${value}'` : JSON.stringify(value);
};

const describe = (cause: unknown): string =>
  cause instanceof Error ? cause.message : String(cause);

/** Parses the JSON file at `file`. */
export const loadJson = (file: string): Effect.Effect<unknown, BenchError> =>
  Effect.try({
    catch: (cause) =>
      new BenchError({ message: `cannot read ${file}: ${describe(cause)}` }),
    try: () => JSON.parse(readFileSync(file, "utf-8")) as unknown,
  });

const isNonEmptyString = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0;

/**
 * Checks a result document. `strict` also requires every tier and metric to be
 * registered; a comparison reads the measured side's rows unstrictly, since a
 * PR may add tiers or metrics this checkout does not know yet.
 */
export const validate = (
  document: unknown,
  strict = true
): Effect.Effect<ResultDocument, BenchError> =>
  Effect.gen(function* check() {
    const doc = object(document);
    if (doc.schema_version !== SCHEMA_VERSION) {
      return yield* new BenchError({
        message: "results must use schema_version 1",
      });
    }
    if (!isNonEmptyString(doc.git_sha)) {
      return yield* new BenchError({
        message: "results require a non-empty git_sha",
      });
    }
    if (!Array.isArray(doc.rows)) {
      return yield* new BenchError({ message: "results require a rows array" });
    }
    const seen = new Set<string>();
    const rows: ResultRow[] = [];
    for (const [index, raw] of (doc.rows as unknown[]).entries()) {
      if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
        return yield* new BenchError({
          message: `row ${index} must be an object`,
        });
      }
      const row = object(raw);
      const { tier, name, metric, value } = row;
      if (
        !isNonEmptyString(tier) ||
        (strict && !(TIERS as readonly string[]).includes(tier))
      ) {
        return yield* new BenchError({
          message: `row ${index} has unknown tier ${quoteValue(tier)}`,
        });
      }
      if (!isNonEmptyString(name)) {
        return yield* new BenchError({
          message: `row ${index} requires a non-empty name`,
        });
      }
      if (!isNonEmptyString(metric) || (strict && !METRICS.has(metric))) {
        return yield* new BenchError({
          message: `row ${index} has unknown metric ${quoteValue(metric)}`,
        });
      }
      if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
        return yield* new BenchError({
          message: `row ${index} requires a finite non-negative value`,
        });
      }
      const key = keyString([tier, name, metric]);
      if (seen.has(key)) {
        return yield* new BenchError({
          message: `duplicate row: ${tier}/${name}/${metric}`,
        });
      }
      seen.add(key);
      rows.push(raw as ResultRow);
    }
    return {
      ...(document as Json),
      git_sha: doc.git_sha,
      rows,
      schema_version: SCHEMA_VERSION,
    } as ResultDocument;
  });

/** A result document in its canonical key order. */
const resultDocument = (
  gitSha: string,
  rows: readonly unknown[]
): Readonly<Record<string, unknown>> =>
  Object.fromEntries([
    ["schema_version", SCHEMA_VERSION],
    ["git_sha", gitSha],
    ["rows", rows],
  ]);

/** A result row in its canonical key order. */
const resultRow = (
  tier: string,
  name: string,
  metric: string,
  value: number
): ResultRow =>
  Object.fromEntries([
    ["tier", tier],
    ["name", name],
    ["metric", metric],
    ["value", value],
  ]) as unknown as ResultRow;

const tierOrder = (tier: string): number => {
  const index = (TIERS as readonly string[]).indexOf(tier);
  return index === -1 ? TIERS.length : index;
};

const compareRowKeys = (left: RowKey, right: RowKey): number =>
  tierOrder(left[0]) - tierOrder(right[0]) ||
  compareStrings(left[1], right[1]) ||
  compareStrings(left[2], right[2]);

const writeFile = (
  file: string,
  text: string
): Effect.Effect<void, BenchError> =>
  Effect.try({
    catch: (cause) =>
      new BenchError({ message: `cannot write ${file}: ${describe(cause)}` }),
    try: () => {
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, text);
    },
  });

/** Validates `rows` and writes them, sorted, as a result document. */
export const writeResults = (
  gitSha: string,
  rows: readonly unknown[],
  output: string
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* write() {
    const document = yield* validate(resultDocument(gitSha, rows));
    const sorted = document.rows.toSorted((left, right) =>
      compareRowKeys(
        [left.tier, left.name, left.metric],
        [right.tier, right.name, right.metric]
      )
    );
    yield* writeFile(
      output,
      `${JSON.stringify(resultDocument(gitSha, sorted), null, 2)}\n`
    );
  });

/** Merges validated result files that share one `git_sha`. */
export const merge = (
  inputs: readonly string[],
  output: string,
  gitSha: string | undefined
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* mergeResults() {
    const documents: ResultDocument[] = [];
    for (const input of inputs) {
      documents.push(yield* validate(yield* loadJson(input)));
    }
    const shas = new Set(documents.map((document) => document.git_sha));
    let sha = gitSha;
    if (sha === undefined) {
      if (shas.size !== 1) {
        return yield* new BenchError({
          message: "input files have different git_sha values",
        });
      }
      [sha] = shas;
    } else if ([...shas].some((value) => value !== gitSha)) {
      return yield* new BenchError({
        message: "an input git_sha does not match --git-sha",
      });
    }
    yield* writeResults(
      sha ?? "",
      documents.flatMap((document) => document.rows),
      output
    );
  });

const mtimeNs = (file: string): bigint =>
  statSync(file, { bigint: true }).mtimeNs;

const markerTime = (
  since: string,
  label: string
): Effect.Effect<bigint, BenchError> =>
  Effect.try({
    catch: (cause) =>
      new BenchError({
        message: `cannot read ${label} run marker ${since}: ${describe(cause)}`,
      }),
    try: () => mtimeNs(since),
  });

const glob = (root: string, pattern: string): string[] =>
  existsSync(root)
    ? [
        ...new Bun.Glob(pattern).scanSync({
          cwd: root,
          dot: true,
          onlyFiles: true,
        }),
      ]
        .toSorted(compareStrings)
        .map((rel) => path.join(root, rel))
    : [];

const setMismatch = (
  label: string,
  expected: ReadonlySet<string>,
  actual: ReadonlySet<string>
): string => {
  const missing = [...expected].filter((item) => !actual.has(item));
  const unexpected = [...actual].filter((item) => !expected.has(item));
  return `${label} row set mismatch; missing=${JSON.stringify(
    missing.toSorted(compareStrings)
  )}, unexpected=${JSON.stringify(unexpected.toSorted(compareStrings))}`;
};

const sameSet = (
  left: ReadonlySet<string>,
  right: ReadonlySet<string>
): boolean =>
  left.size === right.size && [...left].every((item) => right.has(item));

/** Collects Criterion medians written after the `since` marker. */
export const collectCriterion = (
  root: string,
  output: string,
  gitSha: string,
  since: string
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* criterion() {
    const startedAt = yield* markerTime(since, "Criterion");
    const rows: ResultRow[] = [];
    for (const estimate of glob(root, "**/new/estimates.json")) {
      if (mtimeNs(estimate) <= startedAt) {
        continue;
      }
      const benchmarkFile = path.join(path.dirname(estimate), "benchmark.json");
      const name = object(yield* loadJson(benchmarkFile)).full_id;
      if (!isNonEmptyString(name)) {
        return yield* new BenchError({
          message: `missing full_id in ${benchmarkFile}`,
        });
      }
      const point = object(
        object(yield* loadJson(estimate)).median
      ).point_estimate;
      if (point === undefined || point === null) {
        return yield* new BenchError({
          message: `missing median.point_estimate in ${estimate}`,
        });
      }
      rows.push(resultRow("rust-wall", name, "median_ns", point as number));
    }
    const names = new Set(rows.map((row) => row.name));
    if (!sameSet(names, EXPECTED_CRITERION)) {
      return yield* new BenchError({
        message: setMismatch("Criterion", EXPECTED_CRITERION, names),
      });
    }
    yield* writeResults(gitSha, rows, output);
  });

const arrayOf = (value: unknown): readonly unknown[] =>
  Array.isArray(value) ? value : [];

/** Collects Vitest benchmark medians from its JSON report. */
export const collectVitest = (
  report: string,
  output: string,
  gitSha: string
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* vitest() {
    const document = object(yield* loadJson(report));
    if (document.success !== true) {
      return yield* new BenchError({
        message: `Vitest benchmark run did not succeed: ${report}`,
      });
    }
    const tasks = arrayOf(document.testResults).flatMap((file) =>
      arrayOf(object(file).assertionResults).flatMap((assertion) =>
        arrayOf(object(assertion).benchmarks).flatMap((benchmark) =>
          arrayOf(object(benchmark).tasks)
        )
      )
    );
    const rows: ResultRow[] = [];
    for (const task of tasks) {
      const medianMs = object(object(task).latency).p50;
      const { name } = object(task);
      if (typeof name !== "string" || typeof medianMs !== "number") {
        return yield* new BenchError({
          message: `invalid Vitest benchmark in ${report}`,
        });
      }
      rows.push(resultRow("node-ffi", name, "median_ns", medianMs * 1_000_000));
    }
    const names = new Set(rows.map((row) => row.name));
    if (
      !sameSet(names, EXPECTED_VITEST) ||
      rows.length !== EXPECTED_VITEST.size
    ) {
      return yield* new BenchError({
        message: setMismatch("Vitest", EXPECTED_VITEST, names),
      });
    }
    yield* writeResults(gitSha, rows, output);
  });

const callgrindIr = (summary: Json): unknown => {
  let ir: unknown;
  for (const profile of arrayOf(summary.profiles)) {
    const record = object(profile);
    if (record.tool !== "Callgrind") {
      continue;
    }
    const metrics = object(
      object(
        object(object(object(object(record.summaries).total).summary).Callgrind)
          .Ir
      ).metrics
    );
    ir = metrics.Left;
    if (ir === undefined || ir === null) {
      const both = arrayOf(metrics.Both);
      ir = both.length > 0 ? both[0] : undefined;
    }
    if (typeof ir === "object" && ir !== null) {
      ir = object(ir).Int;
    }
  }
  return ir;
};

/** Collects Gungraun `Ir` counts written after the `since` marker. */
export const collectGungraun = (
  root: string,
  output: string,
  gitSha: string,
  since: string
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* gungraun() {
    const startedAt = yield* markerTime(since, "Gungraun");
    const rows: ResultRow[] = [];
    for (const file of glob(root, "**/summary.json")) {
      if (mtimeNs(file) <= startedAt) {
        continue;
      }
      const summary = object(yield* loadJson(file));
      const identifier = summary.id || summary.function_name;
      const name =
        typeof identifier === "string" &&
        Object.hasOwn(GUNGRAUN_NAMES, identifier)
          ? GUNGRAUN_NAMES[identifier]
          : undefined;
      if (name === undefined) {
        return yield* new BenchError({
          message: `unexpected Gungraun benchmark ${quoteValue(identifier)} in ${file}`,
        });
      }
      const ir = callgrindIr(summary);
      if (typeof ir !== "number") {
        return yield* new BenchError({
          message: `missing Callgrind Ir in ${file}`,
        });
      }
      rows.push(resultRow("rust-micro", name, "Ir", ir));
    }
    const names = new Set(rows.map((row) => row.name));
    const expected = new Set(Object.values(GUNGRAUN_NAMES));
    if (!sameSet(names, expected) || rows.length !== expected.size) {
      return yield* new BenchError({
        message: setMismatch("Gungraun", expected, names),
      });
    }
    yield* writeResults(gitSha, rows, output);
  });

/**
 * Merges the row arrays that benches wrote into `root` after `since`,
 * requiring exactly `expected`.
 */
export const collectCustom = (
  root: string,
  output: string,
  gitSha: string,
  since: string,
  expected: readonly RowKey[] = EXPECTED_CUSTOM
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* custom() {
    const startedAt = yield* markerTime(since, "custom");
    const rows: unknown[] = [];
    for (const file of glob(root, "*.json")) {
      if (mtimeNs(file) <= startedAt) {
        continue;
      }
      const document = yield* loadJson(file);
      if (!Array.isArray(document)) {
        return yield* new BenchError({
          message: `custom rows file must hold a JSON array: ${file}`,
        });
      }
      rows.push(...(document as unknown[]));
    }
    const validated = yield* validate(resultDocument(gitSha, rows));
    const keys = new Set(
      validated.rows.map((row) => keyString([row.tier, row.name, row.metric]))
    );
    const wanted = new Set(expected.map(keyString));
    if (!sameSet(keys, wanted)) {
      return yield* new BenchError({
        message: setMismatch("custom", wanted, keys),
      });
    }
    yield* writeResults(gitSha, rows, output);
  });

/** The packages of the `ir` lines in `bench/targets`. */
export const irSeeds = (targets: string): Set<string> =>
  new Set(
    targets.split(/\r\n|\n|\r/u).flatMap((line) => {
      const fields = line.trim().split(/\s+/u);
      return fields[0] === "ir" && fields[1] !== undefined ? [fields[1]] : [];
    })
  );

interface LockPackage {
  readonly checksum?: string;
  readonly dependencies?: readonly string[];
  readonly name: string;
  readonly source?: string;
  readonly version: string;
}

type Identity = readonly [string, string | null, string | null];

const identity = (pkg: LockPackage): Identity =>
  pkg.source === undefined
    ? [pkg.name, null, null]
    : [pkg.name, pkg.version, pkg.source];

/**
 * The `Cargo.lock` entries reachable from `seeds` by any dependency edge, each
 * as a JSON `[identity, checksum, dependency identities]`, so a change outside
 * the IR benches' graph (an example's or a binding's dependency) does not make
 * instruction counts incomparable. Edges carry no feature, kind or target, so
 * this is a superset of what the benches build. A path package (no `source`,
 * a workspace crate) is identified by name alone, so a release's version bump
 * does not count as a change; external packages keep version and source.
 */
export const reachableLock = (
  lock: string,
  seeds: ReadonlySet<string>
): Effect.Effect<Set<string>, BenchError> =>
  Effect.gen(function* reachable() {
    const parsed = yield* Effect.try({
      catch: (cause) =>
        new BenchError({ message: `invalid Cargo.lock: ${describe(cause)}` }),
      try: () => object(Bun.TOML.parse(lock)),
    });
    const packages = arrayOf(parsed.package) as readonly LockPackage[];
    const byName = new Map<string, LockPackage[]>();
    for (const pkg of packages) {
      byName.set(pkg.name, [...(byName.get(pkg.name) ?? []), pkg]);
    }
    const resolve = (
      reference: string
    ): Effect.Effect<LockPackage, BenchError> => {
      const [name = "", version = "", ...rest] = reference.split(" ");
      const source = rest.join(" ");
      const matches = (byName.get(name) ?? []).filter(
        (pkg) =>
          (!version || pkg.version === version) &&
          (!source || `(${pkg.source ?? "None"})` === source)
      );
      const [only] = matches;
      return matches.length === 1 && only
        ? Effect.succeed(only)
        : Effect.fail(
            new BenchError({
              message: `Cargo.lock dependency ${quoteValue(reference)} matches ${matches.length} packages`,
            })
          );
    };
    const pending: LockPackage[] = [];
    for (const seed of seeds) {
      const found = byName.get(seed);
      if (!found) {
        return yield* new BenchError({
          message: `Cargo.lock has no package ${seed}`,
        });
      }
      pending.push(...found);
    }
    const entries = new Set<string>();
    const seen = new Set<string>();
    for (let pkg = pending.pop(); pkg; pkg = pending.pop()) {
      const key = JSON.stringify(identity(pkg));
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      const dependencies: LockPackage[] = [];
      for (const reference of pkg.dependencies ?? []) {
        dependencies.push(yield* resolve(reference));
      }
      entries.add(
        JSON.stringify([
          identity(pkg),
          pkg.checksum ?? null,
          dependencies
            .map((dependency) => JSON.stringify(identity(dependency)))
            .toSorted(compareStrings),
        ])
      );
      pending.push(...dependencies);
    }
    return entries;
  });

/** Renders an untrusted value inside a Markdown table code span. */
export const markdownCode = (value: string): string =>
  `\`${value
    .replaceAll("\\", "&#92;")
    .replaceAll("|", "&#124;")
    .replaceAll("\r\n", "<br>")
    .replaceAll("\r", "<br>")
    .replaceAll("\n", "<br>")
    .replaceAll("`", "&#96;")}\``;

const readSource = (
  source: string,
  file: string
): Effect.Effect<string, BenchError> =>
  Effect.try({
    catch: () => new BenchError({ message: `cannot read ${file}` }),
    try: () => readFileSync(path.join(source, file), "utf-8"),
  });

const parseJson = (text: string): Effect.Effect<Json, BenchError> =>
  Effect.try({
    catch: (cause) => new BenchError({ message: describe(cause) }),
    try: () => object(JSON.parse(text)),
  });

/**
 * Why the two source trees' instruction counts are not like for like, or
 * `undefined`: `bench/pins.json` or the IR benches' part of `Cargo.lock`
 * differs. The comparison still classifies the `Ir` rows and shows this as a
 * note.
 */
export const irPinsNote = (
  baseSource: string,
  headSource: string
): Effect.Effect<string | undefined> =>
  Effect.gen(function* note() {
    const seeds = irSeeds(yield* readSource(headSource, "bench/targets"));
    const baseLock = yield* reachableLock(
      yield* readSource(baseSource, "Cargo.lock"),
      seeds
    );
    const headLock = yield* reachableLock(
      yield* readSource(headSource, "Cargo.lock"),
      seeds
    );
    if (!sameSet(baseLock, headLock)) {
      return "`Cargo.lock` differs between base and head for the IR benches";
    }
    const before = yield* parseJson(
      yield* readSource(baseSource, "bench/pins.json")
    );
    const after = yield* parseJson(
      yield* readSource(headSource, "bench/pins.json")
    );
    const changed = Object.entries(IR_PINS)
      .filter(
        ([key]) => JSON.stringify(before[key]) !== JSON.stringify(after[key])
      )
      .map(([, label]) => label);
    if (changed.length === 0) {
      return;
    }
    return `${changed.join(", ")} ${changed.length === 1 ? "differs" : "differ"} between base and head`;
  }).pipe(
    Effect.catchTag("BenchError", (failure) =>
      Effect.succeed(
        `could not compare base and head (${markdownCode(failure.message)})`
      )
    )
  );

/** How a compared row changed. */
export type Classification =
  | "changed"
  | "informational"
  | "negligible"
  | "new"
  | "notable"
  | "removed";

/** One row of a base/head comparison. */
export interface ComparedRow {
  readonly base: number | undefined;
  readonly classification: Classification;
  readonly delta: number | undefined;
  readonly direction: "" | "improved" | "regressed";
  readonly head: number | undefined;
  readonly metric: string;
  readonly name: string;
  readonly tier: string;
}

const classify = (magnitude: number, metric: string): Classification => {
  const [changed, notable] = BANDS.get(metric) ?? [0, 0];
  if (magnitude >= notable) {
    return "notable";
  }
  return magnitude >= changed ? "changed" : "negligible";
};

const directionOf = (
  classification: Classification,
  old: number,
  next: number
): ComparedRow["direction"] => {
  if (classification === "negligible") {
    return "";
  }
  return next > old ? "regressed" : "improved";
};

const compareOne = (
  key: RowKey,
  old: number | undefined,
  next: number | undefined
): ComparedRow => {
  const [tier, name, metric] = key;
  if (old === undefined || next === undefined) {
    return {
      base: old,
      classification: old === undefined ? "new" : "removed",
      delta: undefined,
      direction: "",
      head: next,
      metric,
      name,
      tier,
    };
  }
  const delta = old === 0 ? undefined : ((next - old) / old) * 100;
  if (!BANDS.has(metric)) {
    return {
      base: old,
      classification: "informational",
      delta,
      direction: "",
      head: next,
      metric,
      name,
      tier,
    };
  }
  let magnitude = Number.POSITIVE_INFINITY;
  if (delta !== undefined) {
    magnitude = Math.abs(delta);
  } else if (next === old) {
    magnitude = 0;
  }
  const classification = classify(magnitude, metric);
  return {
    base: old,
    classification,
    delta,
    direction: directionOf(classification, old, next),
    head: next,
    metric,
    name,
    tier,
  };
};

/**
 * Head's rows against base's, matched by `(tier, name, metric)`. Only metrics
 * in `BANDS` get a class and direction.
 */
export const compareRows = (
  base: ResultDocument,
  head: ResultDocument
): ComparedRow[] => {
  const index = (document: ResultDocument): Map<string, number> =>
    new Map(
      document.rows.map((row) => [
        keyString([row.tier, row.name, row.metric]),
        row.value,
      ])
    );
  const before = index(base);
  const after = index(head);
  const keys = new Set([...before.keys(), ...after.keys()]);
  return [...keys]
    .map((key) => JSON.parse(key) as RowKey)
    .toSorted(compareRowKeys)
    .map((key) =>
      compareOne(key, before.get(keyString(key)), after.get(keyString(key)))
    );
};

const groupThousands = (digits: string): string =>
  digits.replaceAll(/\B(?=(?:\d{3})+(?!\d))/gu, ",");

/** `value` to two decimals, rounding exact ties to even like Python. */
const fixed2 = (value: number): string => {
  const isTie = Number.isInteger(value * 8) && !Number.isInteger(value * 4);
  if (!isTie) {
    return value.toFixed(2);
  }
  const floor = Math.floor(Math.abs(value) * 100);
  const even = floor % 2 === 0 ? floor : floor + 1;
  return `${value < 0 ? "-" : ""}${(even / 100).toFixed(2)}`;
};

/** `value` grouped by thousands: integers bare, others to two decimals. */
export const displayValue = (value: number | undefined): string => {
  if (value === undefined) {
    return "—";
  }
  if (Number.isInteger(value)) {
    const digits = BigInt(value).toString();
    return digits.startsWith("-")
      ? `-${groupThousands(digits.slice(1))}`
      : groupThousands(digits);
  }
  const [whole = "", fraction = ""] = fixed2(Math.abs(value)).split(".");
  return `${value < 0 ? "-" : ""}${groupThousands(whole)}.${fraction}`;
};

/** `delta` as a signed percentage to two decimals. */
export const formatDelta = (delta: number | undefined): string => {
  if (delta === undefined) {
    return "—";
  }
  const text = fixed2(delta);
  return `${text.startsWith("-") ? "" : "+"}${text}%`;
};

const rowTable = (rows: readonly ComparedRow[], labeled: boolean): string[] => {
  let header = "| tier | benchmark | metric | base | head | Δ% |";
  let rule = "| --- | --- | --- | ---: | ---: | ---: |";
  if (labeled) {
    header += " class | direction |";
    rule += " --- | --- |";
  }
  return [
    header,
    rule,
    ...rows.map((row) => {
      const line = `| ${markdownCode(row.tier)} | ${markdownCode(row.name)} | ${markdownCode(row.metric)} | ${displayValue(row.base)} | ${displayValue(row.head)} | ${formatDelta(row.delta)} |`;
      return labeled
        ? `${line} ${row.classification} | ${row.direction} |`
        : line;
    }),
  ];
};

const details = (
  summary: string,
  rows: readonly ComparedRow[],
  labeled: boolean
): string[] =>
  rows.length > 0
    ? [
        "",
        `<details><summary>${summary} (${rows.length})</summary>`,
        "",
        ...rowTable(rows, labeled),
        "",
        "</details>",
      ]
    : [];

/** Options for {@link render}. */
export interface RenderOptions {
  readonly baseRef?: string | undefined;
  readonly pinsNote?: string | undefined;
  readonly runUrl?: string | undefined;
}

const TOP_CLASSES: ReadonlySet<Classification> = new Set([
  "notable",
  "changed",
  "new",
  "removed",
]);

/**
 * The sticky PR comment: changed deterministic rows and rows only one side
 * has up top, negligible and informational rows collapsed below.
 */
export const render = (
  base: ResultDocument,
  head: ResultDocument,
  rows: readonly ComparedRow[],
  options: RenderOptions = {}
): string => {
  const { baseRef, pinsNote, runUrl } = options;
  const run = runUrl === undefined ? "" : ` ([run](${runUrl}))`;
  const mergeBase =
    baseRef === undefined
      ? ""
      : `, the merge-base with ${markdownCode(baseRef)}`;
  const classified = [...BANDS.keys()]
    .map((metric) => `\`${metric}\``)
    .join(", ");
  const top = rows.filter((row) => TOP_CLASSES.has(row.classification));
  const lines = [
    "<!-- bench-comment -->",
    "## Benchmark comparison",
    "",
    `- Head: ${markdownCode(head.git_sha.slice(0, 12))}${run}`,
    `- Base: ${markdownCode(base.git_sha.slice(0, 12))}${mergeBase}, measured in the same run.`,
    `- Only ${classified} rows are classified; wall-clock and other timing rows are informational.`,
    ...(pinsNote
      ? [
          "",
          `> [!NOTE]\n> Ir pins: ${pinsNote}, so \`Ir\` deltas may include that change.`,
        ]
      : []),
    "",
    "### Changed",
    "",
    ...(top.length > 0 ? rowTable(top, true) : ["None."]),
    ...details(
      "Negligible",
      rows.filter((row) => row.classification === "negligible"),
      false
    ),
    ...details(
      "Informational",
      rows.filter((row) => row.classification === "informational"),
      false
    ),
  ];
  return `${lines.join("\n")}\n`;
};

/** Options of the `compare` subcommand. */
export interface CompareOptions {
  readonly base: string;
  readonly baseRef?: string | undefined;
  readonly baseSource?: string | undefined;
  readonly head: string;
  readonly headSource?: string | undefined;
  readonly output: string;
  readonly runUrl?: string | undefined;
}

/** Compares two result files and writes the PR comment. */
export const compare = (
  options: CompareOptions
): Effect.Effect<void, BenchError> =>
  Effect.gen(function* compareCommand() {
    const base = yield* validate(yield* loadJson(options.base), false);
    const head = yield* validate(yield* loadJson(options.head), false);
    const pinsNote =
      options.baseSource !== undefined && options.headSource !== undefined
        ? yield* irPinsNote(options.baseSource, options.headSource)
        : undefined;
    yield* writeFile(
      options.output,
      render(base, head, compareRows(base, head), {
        baseRef: options.baseRef,
        pinsNote,
        runUrl: options.runUrl,
      })
    );
  });

const touch = (file: string): Effect.Effect<void, BenchError> =>
  Effect.try({
    catch: (cause) =>
      new BenchError({ message: `cannot touch ${file}: ${describe(cause)}` }),
    try: () => {
      mkdirSync(path.dirname(file), { recursive: true });
      closeSync(openSync(file, "a"));
      const now = new Date();
      utimesSync(file, now, now);
    },
  });

interface ParsedArgs {
  readonly flags: ReadonlyMap<string, string>;
  readonly positionals: readonly string[];
}

const USAGE = `usage: bench-results.ts {merge,criterion,start,vitest,gungraun,custom,compare} ...`;

const FLAGS: Readonly<Record<string, readonly string[]>> = {
  compare: [
    "--base",
    "--head",
    "--output",
    "--base-source",
    "--head-source",
    "--base-ref",
    "--run-url",
  ],
  criterion: ["--root", "--output", "--git-sha", "--since"],
  custom: ["--root", "--output", "--git-sha", "--since"],
  gungraun: ["--root", "--output", "--git-sha", "--since"],
  merge: ["--output", "--git-sha"],
  start: ["--output"],
  vitest: ["--report", "--output", "--git-sha"],
};

const REQUIRED: Readonly<Record<string, readonly string[]>> = {
  compare: ["--base", "--head", "--output"],
  criterion: ["--output", "--git-sha", "--since"],
  custom: ["--output", "--git-sha", "--since"],
  gungraun: ["--output", "--git-sha", "--since"],
  merge: ["--output"],
  start: ["--output"],
  vitest: ["--report", "--output", "--git-sha"],
};

const parseArgs = (
  command: string,
  argv: readonly string[]
): Effect.Effect<ParsedArgs, UsageError> => {
  const known = FLAGS[command];
  if (!known) {
    return Effect.fail(new UsageError({ message: USAGE }));
  }
  const flags = new Map<string, string>();
  const positionals: string[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] ?? "";
    const equals = arg.indexOf("=");
    const flag = equals === -1 ? arg : arg.slice(0, equals);
    const inline = equals === -1 ? undefined : arg.slice(equals + 1);
    if (!arg.startsWith("--")) {
      positionals.push(arg);
      continue;
    }
    if (!known.includes(flag)) {
      return Effect.fail(
        new UsageError({ message: `${USAGE}\n\nunrecognized argument: ${arg}` })
      );
    }
    const value = inline ?? argv[index + 1];
    if (value === undefined) {
      return Effect.fail(
        new UsageError({ message: `${USAGE}\n\n${flag} expects a value` })
      );
    }
    if (inline === undefined) {
      index += 1;
    }
    flags.set(flag, value);
  }
  const missing = (REQUIRED[command] ?? []).filter((flag) => !flags.has(flag));
  if (missing.length > 0) {
    return Effect.fail(
      new UsageError({
        message: `${USAGE}\n\nthe following arguments are required: ${missing.join(", ")}`,
      })
    );
  }
  if (command === "merge" ? positionals.length === 0 : positionals.length > 0) {
    return Effect.fail(
      new UsageError({
        message: `${USAGE}\n\n${command === "merge" ? "merge needs at least one input" : `unrecognized arguments: ${positionals.join(" ")}`}`,
      })
    );
  }
  return Effect.succeed({ flags, positionals });
};

const commandUsage = (command: string): string => {
  const known = FLAGS[command] ?? [];
  const required = new Set(REQUIRED[command]);
  const rendered = known.map((flag) =>
    required.has(flag) ? `${flag} VALUE` : `[${flag} VALUE]`
  );
  const positionals = command === "merge" ? ["INPUT..."] : [];
  return `usage: bench-results.ts ${command} ${[...rendered, ...positionals].join(" ")}`.trimEnd();
};

const runCommandLine = (
  argv: readonly string[]
): Effect.Effect<void, BenchError | UsageError> =>
  Effect.gen(function* dispatch() {
    const [command = "", ...rest] = argv;
    if (command === "-h" || command === "--help") {
      yield* Console.log(USAGE);
      return;
    }
    if (
      Object.hasOwn(FLAGS, command) &&
      (rest.includes("-h") || rest.includes("--help"))
    ) {
      yield* Console.log(commandUsage(command));
      return;
    }
    const { flags, positionals } = yield* parseArgs(command, rest);
    const flag = (name: string): string => flags.get(name) ?? "";
    const optional = (name: string): string | undefined => flags.get(name);
    switch (command) {
      case "merge": {
        return yield* merge(
          positionals,
          flag("--output"),
          optional("--git-sha")
        );
      }
      case "criterion": {
        return yield* collectCriterion(
          optional("--root") ?? "target/criterion",
          flag("--output"),
          flag("--git-sha"),
          flag("--since")
        );
      }
      case "start": {
        return yield* touch(flag("--output"));
      }
      case "vitest": {
        return yield* collectVitest(
          flag("--report"),
          flag("--output"),
          flag("--git-sha")
        );
      }
      case "gungraun": {
        return yield* collectGungraun(
          optional("--root") ?? "target/gungraun",
          flag("--output"),
          flag("--git-sha"),
          flag("--since")
        );
      }
      case "custom": {
        return yield* collectCustom(
          optional("--root") ?? "target/bench-results/custom",
          flag("--output"),
          flag("--git-sha"),
          flag("--since")
        );
      }
      default: {
        return yield* compare({
          base: flag("--base"),
          baseRef: optional("--base-ref"),
          baseSource: optional("--base-source"),
          head: flag("--head"),
          headSource: optional("--head-source"),
          output: flag("--output"),
          runUrl: optional("--run-url"),
        });
      }
    }
  });

const main = (argv: readonly string[]): Effect.Effect<number> =>
  runCommandLine(argv).pipe(
    Effect.as(0),
    Effect.catchTags({
      BenchError: (failure) =>
        Effect.as(Console.error(`bench-results: ${failure.message}`), 2),
      UsageError: (failure) => Effect.as(Console.error(failure.message), 2),
    })
  );

if (import.meta.main) {
  process.exitCode = await runMain(main(Bun.argv.slice(2)));
}
