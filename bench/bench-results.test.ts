import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  test,
} from "bun:test";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { Effect } from "effect";

import {
  collectCriterion,
  collectCustom,
  collectGungraun,
  compareRows,
  EXPECTED_CRITERION,
  GUNGRAUN_NAMES,
  IR_PINS,
  irPinsNote,
  loadJson,
  merge,
  reachableLock,
  render,
  validate,
} from "../scripts/bench-results.ts";
import type { ResultDocument, RowKey } from "../scripts/bench-results.ts";

const ROOT = path.resolve(import.meta.dir, "..");
const SCRIPT = path.join(ROOT, "scripts/bench-results.ts");
const REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";

const run = <A, E>(effect: Effect.Effect<A, E>): Promise<A> =>
  Effect.runPromise(effect);

const lockPackage = (
  name: string,
  version: string,
  dependencies: readonly string[] = [],
  external = false
): string => {
  const lines = [
    "",
    "[[package]]",
    `name = "${name}"`,
    `version = "${version}"`,
  ];
  if (external) {
    lines.push(`source = "${REGISTRY}"`);
  }
  if (dependencies.length > 0) {
    lines.push(
      "dependencies = [",
      ...dependencies.map((dependency) => ` "${dependency}",`),
      "]"
    );
  }
  return `${lines.join("\n")}\n`;
};

const LOCK = `version = 4\n${lockPackage("minip2p-core", "0.10.5", [
  "aead",
])}${lockPackage("aead", "0.6.1", ["inout"], true)}${lockPackage(
  "inout",
  "0.2.0",
  [],
  true
)}`;

const reachable = async (lock: string): Promise<string[]> => {
  const entries = await run(reachableLock(lock, new Set(["minip2p-core"])));
  return [...entries].toSorted();
};

const readJson = (file: string): { rows: Record<string, unknown>[] } =>
  JSON.parse(readFileSync(file, "utf-8")) as {
    rows: Record<string, unknown>[];
  };

const writeJson = (file: string, value: unknown): void => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(value));
};

const MARKER_SECONDS = Math.floor(Date.now() / 1000) - 60;

/** Backdates `marker` and each of `stale` to the same whole second, so files written next are strictly newer. */
const backdate = (marker: string, ...stale: string[]): void => {
  for (const file of [marker, ...stale]) {
    utimesSync(file, MARKER_SECONDS, MARKER_SECONDS);
  }
};

let base: ResultDocument;
let head: ResultDocument;
let directory = "";

beforeAll(async () => {
  base = await run(
    validate(await run(loadJson(path.join(ROOT, "bench/fixtures/base.json"))))
  );
  head = await run(
    validate(
      await run(loadJson(path.join(ROOT, "bench/fixtures/head.json"))),
      false
    )
  );
});

beforeEach(() => {
  directory = mkdtempSync(path.join(tmpdir(), "bench-results-"));
});

afterEach(() => {
  rmSync(directory, { force: true, recursive: true });
});

const document = (
  metric: string,
  value: number,
  tier: string,
  name = "bench"
): ResultDocument => ({
  git_sha: "sha",
  rows: [{ metric, name, tier, value }],
  schema_version: 1,
});

const compareOne = (
  metric: string,
  before: number,
  after: number,
  tier = "rust-micro"
): readonly [string, string] => {
  const [row] = compareRows(
    document(metric, before, tier),
    document(metric, after, tier)
  );
  return [row?.classification ?? "", row?.direction ?? ""];
};

/** A minimal Gungraun v7 `summary.json` with one Callgrind profile. */
const gungraunSummary = (identifier: string, version: string) => ({
  function_name: "bench",
  id: identifier,
  profiles: [
    {
      data: {
        parts: [],
        total: {
          metrics: {
            EstimatedCycles: { values: { new: 99 } },
            Ir: { change: null, values: { new: 42, old: 40 } },
          },
          regressions: [],
        },
      },
      tool: "Callgrind",
    },
  ],
  version,
});

describe("bench results", () => {
  test("A/B rows match by key and tolerate unknown metrics", () => {
    const rows = new Map(
      compareRows(base, head).map((row) => [`${row.name} ${row.metric}`, row])
    );
    expect(
      Object.fromEntries(
        [...rows].map(([key, row]) => [
          key,
          [row.classification, row.direction],
        ])
      )
    ).toEqual({
      "micro/negligible Ir": ["negligible", ""],
      "micro/regressed Ir": ["notable", "regressed"],
      "node/new median_ns": ["new", ""],
      "wall/removed median_ns": ["removed", ""],
      "wall/slower furlongs": ["new", ""],
      "wall/slower median_ns": ["informational", ""],
    });
    expect(rows.get("wall/slower median_ns")?.delta).toBeCloseTo(50);
    expect(rows.get("wall/removed median_ns")?.head).toBeUndefined();
  });

  test("only deterministic metrics are labeled", () => {
    expect(compareOne("Ir", 1000, 1015)).toEqual(["changed", "regressed"]);
    expect(compareOne("allocs_per_msg", 100, 103)).toEqual([
      "notable",
      "regressed",
    ]);
    expect(compareOne("bytes_allocated_per_msg", 1000, 985)).toEqual([
      "changed",
      "improved",
    ]);
    expect(compareOne("Ir", 0, 5)).toEqual(["notable", "regressed"]);
    for (const metric of [
      "median_ns",
      "mb_per_s",
      "allocs_per_mb",
      "wakeups_per_s",
      "rtt_us_p99",
      "furlongs",
    ]) {
      expect(compareOne(metric, 100, 200, "rust-wall")).toEqual([
        "informational",
        "",
      ]);
    }
  });

  test("unstrict validation still rejects malformed rows", async () => {
    const row = {
      metric: "furlongs",
      name: "bench",
      tier: "rust-next",
      value: 1,
    };
    await run(
      validate({ git_sha: "sha", rows: [row], schema_version: 1 }, false)
    );
    await Promise.all(
      [{ metric: "" }, { value: -1 }, { tier: null }].map((bad) =>
        expect(
          run(
            validate(
              { git_sha: "sha", rows: [{ ...row, ...bad }], schema_version: 1 },
              false
            )
          )
        ).rejects.toThrow()
      )
    );
  });

  test("compare CLI sections", () => {
    const output = path.join(directory, "comparison.md");
    const result = Bun.spawnSync([
      process.execPath,
      SCRIPT,
      "compare",
      "--base",
      path.join(ROOT, "bench/fixtures/base.json"),
      "--head",
      path.join(ROOT, "bench/fixtures/head.json"),
      "--base-ref",
      "main",
      "--run-url",
      "https://run",
      "--output",
      output,
    ]);
    expect(result.exitCode).toBe(0);
    const markdown = readFileSync(output, "utf-8");
    expect(markdown).toContain("- Head: `head` ([run](https://run))");
    expect(markdown).toContain(
      "- Base: `base`, the merge-base with `main`, measured in the same run."
    );
    expect(markdown).not.toContain("[!NOTE]");
    const [changed = "", negligible = "", informational = ""] =
      markdown.split("<details>");
    expect(changed).toContain(
      "| `rust-micro` | `micro/regressed` | `Ir` | 1,000 | 1,020 | +2.00% | notable | regressed |"
    );
    expect(changed).toContain(
      "| `rust-wall` | `wall/removed` | `median_ns` | 10 | — | — | removed |"
    );
    expect(changed).toContain("`node/new`");
    expect(negligible).toContain("Negligible (1)");
    expect(negligible).toContain("`micro/negligible`");
    expect(informational).toContain("Informational (1)");
    expect(informational).toContain(
      "| `rust-wall` | `wall/slower` | `median_ns` | 100 | 150 | +50.00% |\n"
    );
  });

  test("Ir pins note", async () => {
    const tree = (
      root: string,
      options: { lock?: string; pins?: Record<string, string> | false } = {}
    ): string => {
      mkdirSync(path.join(root, "bench"), { recursive: true });
      writeFileSync(path.join(root, "Cargo.lock"), options.lock ?? LOCK);
      writeFileSync(
        path.join(root, "bench/targets"),
        "ir minip2p-core - multiaddr_ir\n"
      );
      if (options.pins !== false) {
        writeFileSync(
          path.join(root, "bench/pins.json"),
          JSON.stringify({
            ...Object.fromEntries(
              Object.keys(IR_PINS).map((key) => [key, "same"])
            ),
            ...options.pins,
          })
        );
      }
      return root;
    };
    const changes: readonly (readonly [
      string,
      { lock?: string; pins?: Record<string, string> | false },
      string | undefined,
    ])[] = [
      ["same", {}, undefined],
      [
        "toolchain",
        { pins: { rust: "changed" } },
        "Rust toolchain differs between base and head",
      ],
      [
        "two pins",
        { pins: { rust: "x", valgrind: "y" } },
        "Rust toolchain, Valgrind version differ between base and head",
      ],
      [
        "lock",
        { lock: LOCK.replace('"0.6.1"', '"0.6.2"') },
        "`Cargo.lock` differs between base and head for the IR benches",
      ],
      [
        "missing",
        { pins: false },
        "could not compare base and head (`cannot read bench/pins.json`)",
      ],
    ];
    const notes = await Promise.all(
      changes.map(([name, change]) =>
        run(
          irPinsNote(
            tree(path.join(directory, name, "base")),
            tree(path.join(directory, name, "head"), change)
          )
        )
      )
    );
    expect(notes).toEqual(changes.map((change) => change[2]));
    const markdown = render(base, head, compareRows(base, head), {
      pinsNote: "Rust toolchain differs between base and head",
    });
    expect(markdown).toContain(
      "> [!NOTE]\n> Ir pins: Rust toolchain differs between base and head, so `Ir` deltas may include that change."
    );
    expect(markdown).toContain("notable | regressed");
  });

  test("lock comparison covers only the IR benches' graph", async () => {
    expect(await reachable(LOCK)).toEqual(
      await reachable(LOCK.replace('"0.10.5"', '"0.10.6"'))
    );
    expect(await reachable(LOCK)).not.toEqual(
      await reachable(LOCK.replace('"0.6.1"', '"0.6.2"'))
    );
    expect(await reachable(LOCK)).not.toEqual(
      await reachable(LOCK.replace('"0.2.0"', '"0.2.1"'))
    );
    const exampleDependency = `${LOCK}${lockPackage(
      "mimalloc",
      "0.1.52",
      [],
      true
    )}${lockPackage("relay-example", "0.10.5", ["mimalloc"])}`;
    expect(await reachable(LOCK)).toEqual(await reachable(exampleDependency));
  });

  test("lock comparison resolves duplicate versions", async () => {
    const twoVersions = `${lockPackage("minip2p-core", "0.10.5", [
      "aead 0.6.1",
    ])}${lockPackage("aead", "0.6.1", [], true)}${lockPackage(
      "aead",
      "0.5.0",
      [],
      true
    )}`;
    const entries = await run(
      reachableLock(twoVersions, new Set(["minip2p-core"]))
    );
    const identities = [...entries].map((entry) =>
      JSON.stringify((JSON.parse(entry) as unknown[])[0])
    );
    expect(identities).toContain(JSON.stringify(["aead", "0.6.1", REGISTRY]));
    expect(identities).not.toContain(
      JSON.stringify(["aead", "0.5.0", REGISTRY])
    );
    await expect(
      run(
        reachableLock(
          twoVersions.replace('"aead 0.6.1"', '"aead"'),
          new Set(["minip2p-core"])
        )
      )
    ).rejects.toThrow("matches 2 packages");
  });

  test("merge writes a valid schema", async () => {
    const first = path.join(directory, "first.json");
    const second = path.join(directory, "second.json");
    const output = path.join(directory, "results.json");
    writeJson(first, {
      git_sha: "sha",
      rows: base.rows.slice(0, 2),
      schema_version: 1,
    });
    writeJson(second, {
      git_sha: "sha",
      rows: base.rows.slice(2),
      schema_version: 1,
    });
    await run(merge([first, second], output, undefined));
    const merged = await run(validate(readJson(output)));
    expect(merged.rows).toHaveLength(base.rows.length);
  });

  test("merge accepts registered metrics and rejects unregistered ones", async () => {
    const rows = [
      {
        metric: "mb_per_s",
        name: "throughput/tcp",
        tier: "rust-wall",
        value: 950.5,
      },
      {
        metric: "allocs_per_mb",
        name: "throughput/tcp",
        tier: "rust-wall",
        value: 12,
      },
      {
        metric: "allocs_per_msg",
        name: "pubsub/forward_8",
        tier: "rust-micro",
        value: 3,
      },
    ];
    const source = path.join(directory, "rows.json");
    const output = path.join(directory, "results.json");
    writeJson(source, { git_sha: "sha", rows, schema_version: 1 });
    await run(merge([source], output, undefined));
    expect(readJson(output).rows).toHaveLength(3);
    await Promise.all(
      ["furlongs", []].map((metric) =>
        expect(
          run(
            validate({
              git_sha: "sha",
              rows: [{ ...rows[0], metric }],
              schema_version: 1,
            })
          )
        ).rejects.toThrow("unknown metric")
      )
    );
  });

  test("Criterion collector requires a fresh complete manifest", async () => {
    const root = path.join(directory, "criterion");
    const marker = path.join(directory, "started");
    const output = path.join(directory, "results.json");
    const stale = path.join(root, "removed/benchmark/new/estimates.json");
    writeJson(stale, { median: { point_estimate: 1 } });
    writeFileSync(marker, "");
    backdate(marker, stale);
    for (const name of EXPECTED_CRITERION) {
      const estimate = path.join(
        root,
        ...name.split("/"),
        "new",
        "estimates.json"
      );
      writeJson(estimate, { median: { point_estimate: 10 } });
      writeJson(path.join(path.dirname(estimate), "benchmark.json"), {
        full_id: name,
      });
    }
    await run(collectCriterion(root, output, "sha", marker));
    expect(readJson(output).rows).toHaveLength(EXPECTED_CRITERION.size);

    const [missing = ""] = EXPECTED_CRITERION;
    unlinkSync(path.join(root, ...missing.split("/"), "new", "estimates.json"));
    await expect(
      run(collectCriterion(root, output, "sha", marker))
    ).rejects.toThrow("row set mismatch");
  });

  test("custom collector merges fresh registered rows", async () => {
    const expected: readonly RowKey[] = [
      ["rust-wall", "throughput/tcp", "mb_per_s"],
      ["rust-wall", "throughput/tcp", "allocs_per_mb"],
      ["rust-micro", "pubsub/forward_8", "allocs_per_msg"],
    ];
    const root = path.join(directory, "custom");
    const marker = path.join(directory, "started");
    const output = path.join(directory, "results.json");
    const stale = path.join(root, "removed.json");
    writeJson(stale, [
      { metric: "mb_per_s", name: "removed", tier: "rust-wall", value: 1 },
    ]);
    writeFileSync(marker, "");
    backdate(marker, stale);
    writeJson(path.join(root, "throughput.json"), [
      {
        metric: "mb_per_s",
        name: "throughput/tcp",
        tier: "rust-wall",
        value: 950.5,
      },
      {
        metric: "allocs_per_mb",
        name: "throughput/tcp",
        tier: "rust-wall",
        value: 12,
      },
    ]);
    const forward = path.join(root, "forward.json");
    writeJson(forward, [
      {
        metric: "allocs_per_msg",
        name: "pubsub/forward_8",
        tier: "rust-micro",
        value: 3,
      },
    ]);
    await run(collectCustom(root, output, "sha", marker, expected));
    const keys = readJson(output).rows.map((row) =>
      JSON.stringify([row.tier, row.name, row.metric])
    );
    expect(keys.toSorted()).toEqual(
      expected.map((key) => JSON.stringify(key)).toSorted()
    );

    unlinkSync(forward);
    await expect(
      run(collectCustom(root, output, "sha", marker, expected))
    ).rejects.toThrow("row set mismatch");
  });

  test("Gungraun collector reads v7 summary metrics", async () => {
    const root = path.join(directory, "gungraun");
    const marker = path.join(directory, "started");
    const output = path.join(directory, "results.json");
    writeFileSync(marker, "");
    backdate(marker);
    const identifiers = Object.keys(GUNGRAUN_NAMES);
    for (const identifier of identifiers) {
      writeJson(
        path.join(root, identifier, "summary.json"),
        gungraunSummary(identifier, "7")
      );
    }
    await run(collectGungraun(root, output, "sha", marker));
    const { rows } = readJson(output);
    expect(rows).toHaveLength(identifiers.length);
    expect(rows.every((row) => row.value === 42)).toBe(true);

    const [first = ""] = identifiers;
    writeJson(
      path.join(root, first, "summary.json"),
      gungraunSummary(first, "6")
    );
    await expect(
      run(collectGungraun(root, output, "sha", marker))
    ).rejects.toThrow("unsupported Gungraun summary version");
  });

  test("renderer escapes benchmark names", () => {
    const [first] = head.rows;
    const escaped: ResultDocument = {
      ...head,
      rows: first ? [{ ...first, name: "bad\\|`name\rrow\nnext" }] : [],
    };
    const markdown = render(base, escaped, compareRows(base, escaped));
    expect(markdown).toContain("`bad&#92;&#124;&#96;name<br>row<br>next`");
  });
});
