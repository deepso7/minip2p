/**
 * Compute diff-reachable CI targets for minip2p pull requests.
 *
 * Uses `cargo metadata --no-deps` and Cargo feature-activation rules to
 * determine which workspace crates, feature-matrix rows, benchmarks, fuzz
 * targets, docs, and TypeScript bindings a given set of changed files can
 * reach.
 *
 * Unknown or global files (root Cargo.toml, Cargo.lock, CI workflows/actions,
 * shared verification scripts) fail open and trigger the full suite.
 *
 * ```sh
 * bun scripts/affected.ts --base HEAD^1 [--github-output FILE]
 * bun scripts/affected.ts --files PATH... [--github-output FILE]
 * bun scripts/affected.ts --all [--github-output FILE]
 * ```
 *
 * @module
 */

import { realpathSync } from "node:fs";
import path from "node:path";

import { Console, Data, Effect } from "effect";
import type { Schema } from "effect";

import {
  appendText,
  UsageError,
  loadCargoMetadata,
  readText,
  runCommand,
  runMain,
  sortedStrings,
  splitLines,
} from "./runtime.ts";
import type { CargoDependency, CommandError, FileError } from "./runtime.ts";

/** Repository root. */
export const ROOT = path.resolve(import.meta.dir, "..");

const LIB_CHECK_ROWS = [
  "relay-server",
  "relay-relay-server",
  "relay-relay-server-tcp",
  "bare-tcp-relay-server",
] as const;

const FULL_TRIGGER_FILES: ReadonlySet<string> = new Set([
  "Cargo.toml",
  "Cargo.lock",
  ".config/nextest.toml",
  ".github/workflows/ci.yml",
  "scripts/affected.ts",
  "scripts/runtime.ts",
  "scripts/run-feature-matrix.sh",
  "scripts/check-targets.sh",
  "scripts/publish-order.ts",
]);

const FULL_TRIGGER_PREFIXES = [".cargo/", ".github/actions/"] as const;

const NOOP_META_FILES: ReadonlySet<string> = new Set([
  "AGENTS.md",
  "CHANGELOG.md",
  "GLOSSARY.md",
  "LICENSE",
  "README.md",
  "justfile",
  "skills-lock.json",
  ".github/dependabot.yml",
  "scripts/README.md",
  "scripts/affected.test.ts",
  "scripts/check-comments.ts",
  "scripts/check-invariants.test.ts",
  "scripts/check-invariants.ts",
  "scripts/clean.sh",
  "scripts/comment-baseline.json",
  "scripts/npm-trusted-publisher-web.sh",
  "scripts/prune-caches.sh",
  "scripts/release.sh",
  "scripts/start-bench-runner.sh",
  "scripts/tsconfig.json",
]);

const SCRIPT_TEST_FILES: ReadonlySet<string> = new Set([
  "bench/bench-results.test.ts",
  "docs/scripts/build-mascot.ts",
  "package.json",
  "pnpm-lock.yaml",
  "scripts/affected.test.ts",
  "scripts/bench-results.ts",
  "scripts/check-bench-ids.ts",
  "scripts/check-comments.ts",
  "scripts/check-invariants.test.ts",
  "scripts/check-invariants.ts",
  "scripts/tsconfig.json",
]);

const NOOP_META_PREFIXES = [
  ".agents/",
  ".claude/",
  "docs/adr/",
  "docs/agents/",
  "docs/plans/",
  "docs/research/",
  "tests/interop/",
] as const;

const WORKFLOW_TEST_PATHS = [
  ".github/workflows/bindings-native.yml",
  ".github/workflows/publish.yml",
  ".github/workflows/relay-container.yml",
  ".github/workflows/bench.yml",
  "bindings/ts/tests/workflows/",
  "bindings/ts/scripts/node-platform-manifest.mjs",
  "bindings/ts/node-platforms/",
  "scripts/build-node-musl.sh",
  "scripts/publish-crates.sh",
  "scripts/publish-npm-packages.sh",
  "scripts/verify-release-versions.sh",
] as const;

const RELAY_CONTAINER_FILES: ReadonlySet<string> = new Set([
  "scripts/build-relay-release.sh",
  "scripts/check-relay-image.sh",
  "scripts/package-relay-server.sh",
  "scripts/relay-builder.Dockerfile",
  "scripts/test-relay-container.sh",
]);

const RELAY_INSTALLER_FILES: ReadonlySet<string> = new Set([
  "docs/public/install/relay.sh",
  "scripts/test-relay-installer.sh",
]);

const BLOOD_PACKAGE_PATHS = [
  "bindings/blood/",
  "scripts/build-blood-macos.sh",
  "scripts/package-blood.sh",
  "scripts/publish-blood.sh",
  "scripts/test-blood-package.sh",
] as const;

const BENCH_FILES: ReadonlySet<string> = new Set([
  "scripts/bench-results.ts",
  "scripts/build-benches.sh",
  "scripts/check-bench-ids.ts",
  "scripts/rtt-sweep.sh",
  "scripts/run-bench-container.sh",
  "scripts/run-benches.sh",
  "scripts/run-container-benches.sh",
]);

const TS_CONFIG_FILES: ReadonlySet<string> = new Set([
  "package.json",
  "pnpm-lock.yaml",
  "pnpm-workspace.yaml",
  "turbo.json",
]);

const LINT_CONFIG_FILES: ReadonlySet<string> = new Set([
  "oxfmt.config.ts",
  "oxlint.config.ts",
]);

const ULTRACITE_SUFFIXES: ReadonlySet<string> = new Set([
  ".cjs",
  ".css",
  ".html",
  ".js",
  ".json",
  ".jsonc",
  ".jsx",
  ".md",
  ".mdx",
  ".mjs",
  ".mts",
  ".ts",
  ".tsx",
  ".yaml",
  ".yml",
]);

const ULTRACITE_IGNORED_PREFIXES = [
  ".agents/",
  ".claude/",
  "code-ref/",
  "bindings/ts/react-native/src/generated/",
  "bindings/ts/react-native/lib/",
  "bindings/ts/web/wasm/",
  "examples/react-native/android/",
  "examples/react-native/ios/",
] as const;

const ULTRACITE_IGNORED_FILES: ReadonlySet<string> = new Set([
  "bindings/ts/react-native/src/NativeMinip2p.ts",
  "bindings/ts/react-native/src/native.tsx",
  "bindings/ts/node/src/addon.d.ts",
]);

/** A crate, whether its default features are on, and its extra features. */
export type FeatureRoot = readonly [
  name: string,
  useDefault: boolean,
  features: readonly string[],
];

/** Every `no_std` library root checked by `check-targets.sh nostd`. */
export const NOSTD_ROOTS: readonly FeatureRoot[] = [
  ["minip2p-core", false, []],
  ["minip2p-identity", false, []],
  ["minip2p-transport", false, []],
  ["minip2p-tls", false, []],
  ["minip2p-secure-mux", false, []],
  ["minip2p-smoltcp", false, []],
  ["minip2p-tcp", false, ["smoltcp"]],
  ["minip2p-circuit", false, []],
  ["minip2p-identify", false, []],
  ["minip2p-multistream-select", false, []],
  ["minip2p-ping", false, []],
  ["minip2p-pubsub", false, []],
  ["minip2p-discovery", false, []],
  ["minip2p-mdns", false, ["smoltcp"]],
  ["minip2p-relay", false, []],
  ["minip2p-relay-server", false, []],
  ["minip2p-swarm", false, []],
  ["minip2p-nat", false, []],
  ["minip2p-webtransport", false, []],
  [
    "minip2p-rs",
    false,
    [
      "smoltcp",
      "pubsub",
      "autonat",
      "relay",
      "discovery",
      "mdns",
      "relay-server",
    ],
  ],
];

const WASM_ROOTS: readonly FeatureRoot[] = [
  ["minip2p-ffi-core", false, ["serde"]],
  ["minip2p-rs", false, ["pubsub"]],
  ["minip2p-webtransport", false, []],
  ["minip2p-web", true, []],
];

/** A workspace crate as the planner sees it. */
export interface WorkspacePackage {
  readonly dependencies: readonly CargoDependency[];
  readonly dir: string;
  readonly features: Readonly<Record<string, readonly string[]>>;
  readonly hasDoctest: boolean;
  readonly name: string;
}

/** Workspace crates indexed by name. */
export type Packages = ReadonlyMap<string, WorkspacePackage>;

interface MatrixRow {
  readonly defaultFeatures: boolean;
  readonly features: readonly string[];
  readonly name: string;
  readonly package: string;
  readonly tier: string;
}

interface BenchTarget {
  readonly features: readonly string[];
  readonly package: string;
  readonly target: string;
  readonly tier: string;
}

/** A required input file did not have the expected shape. */
export class PlanError extends Data.TaggedError("PlanError")<{
  readonly message: string;
}> {}

/** Anything that can stop the planner. */
export type AffectedError =
  | CommandError
  | FileError
  | PlanError
  | Schema.SchemaError;

/** The CI execution plan, one GitHub Actions output per key. */
export interface Plan {
  readonly bench_build: boolean;
  readonly bench_targets: string;
  readonly bindings_node_native: boolean;
  readonly bindings_rn_gen: boolean;
  readonly bindings_ts: boolean;
  readonly bindings_ts_packages: string;
  readonly bindings_web: boolean;
  readonly bindings_web_e2e: boolean;
  readonly blood_package: boolean;
  readonly check_docs: boolean;
  readonly check_lib_rows: string;
  readonly check_nostd: boolean;
  readonly check_wasm: boolean;
  readonly docs_site: boolean;
  readonly docs_snippets_custom_stream: boolean;
  readonly docs_snippets_quickstart: boolean;
  readonly doctest_tcp_smoltcp: boolean;
  readonly doctest_workspace: boolean;
  readonly full: boolean;
  readonly fuzz_clippy: boolean;
  readonly fuzz_fmt: boolean;
  readonly fuzz_smoke: boolean;
  readonly matrix_clippy_rows: string;
  readonly matrix_test_rows: string;
  readonly msrv: boolean;
  readonly package_check: boolean;
  readonly relay_container: boolean;
  readonly relay_installer: boolean;
  readonly rust_fmt: boolean;
  readonly rust_has_packages: boolean;
  readonly rust_packages: string;
  readonly script_tests: boolean;
  readonly summary: string;
  readonly ts_lint: boolean;
  readonly workflow_tests: boolean;
}

/** Workspace package records indexed by crate name. */
export const loadWorkspaceMetadata = (
  root: string = ROOT
): Effect.Effect<Packages, CommandError | Schema.SchemaError> =>
  Effect.map(loadCargoMetadata(root), (metadata) => {
    const realRoot = realpathSync(root);
    const packages = new Map<string, WorkspacePackage>();
    for (const pkg of metadata.packages) {
      const dir = path
        .relative(realRoot, realpathSync(path.dirname(pkg.manifest_path)))
        .split(path.sep)
        .join("/");
      packages.set(pkg.name, {
        dependencies: pkg.dependencies,
        dir,
        features: pkg.features,
        hasDoctest: pkg.targets.some((target) => target.doctest),
        name: pkg.name,
      });
    }
    return packages;
  });

const MATRIX_TABLE = /matrix=\$\(cat <<'EOF'\n(?<rows>.*?)\nEOF\n\)/su;

const parseFeatureMatrix = (
  root: string
): Effect.Effect<MatrixRow[], FileError | PlanError> =>
  Effect.gen(function* parseMatrix() {
    const text = yield* readText(
      path.join(root, "scripts", "run-feature-matrix.sh")
    );
    const table = MATRIX_TABLE.exec(text)?.groups?.rows;
    if (table === undefined) {
      return yield* new PlanError({
        message: "could not find matrix table in scripts/run-feature-matrix.sh",
      });
    }
    const rows: MatrixRow[] = [];
    for (const raw of splitLines(table)) {
      const line = raw.trim();
      if (!line) {
        continue;
      }
      const fields = line.split("|");
      const [name, pkg, defaults, featuresCsv, tier] = fields;
      if (
        fields.length !== 5 ||
        name === undefined ||
        pkg === undefined ||
        defaults === undefined ||
        featuresCsv === undefined ||
        tier === undefined
      ) {
        return yield* new PlanError({
          message: `malformed feature-matrix row: ${line}`,
        });
      }
      rows.push({
        defaultFeatures: defaults !== "no-default",
        features: featuresCsv.split(",").filter(Boolean),
        name,
        package: pkg,
        tier,
      });
    }
    return rows;
  });

const parseBenchTargets = (
  root: string
): Effect.Effect<BenchTarget[], FileError | PlanError> =>
  Effect.gen(function* parseTargets() {
    const text = yield* readText(path.join(root, "bench", "targets"));
    const rows: BenchTarget[] = [];
    for (const raw of splitLines(text)) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) {
        continue;
      }
      const fields = line.split(/\s+/u);
      const [tier, pkg, featuresCsv, target] = fields;
      if (
        fields.length !== 4 ||
        tier === undefined ||
        pkg === undefined ||
        featuresCsv === undefined ||
        target === undefined
      ) {
        return yield* new PlanError({
          message: `malformed bench/targets line: ${line}`,
        });
      }
      rows.push({
        features:
          featuresCsv === "-" ? [] : featuresCsv.split(",").filter(Boolean),
        package: pkg,
        target,
        tier,
      });
    }
    return rows;
  });

const depKey = (dep: CargoDependency): string => dep.rename || dep.name;

const pairKey = (left: string, right: string): string => `${left}\0${right}`;

const splitOnce = (
  text: string,
  separator: string
): readonly [string, string] => {
  const index = text.indexOf(separator);
  return [text.slice(0, index), text.slice(index + separator.length)];
};

const addToSetMap = (
  map: Map<string, Set<string>>,
  key: string,
  value: string
): void => {
  const existing = map.get(key);
  if (existing) {
    existing.add(value);
  } else {
    map.set(key, new Set([value]));
  }
};

const packageOf = (packages: Packages, name: string): WorkspacePackage => {
  const pkg = packages.get(name);
  if (!pkg) {
    throw new Error(`unknown workspace package ${name}`);
  }
  return pkg;
};

/** Feature-activation state shared by the closure resolvers. */
interface FeatureOps {
  readonly activateFeat: (pkgName: string, feat: string) => void;
  readonly activateOptDep: (pkgName: string, key: string) => void;
  readonly activeOptDeps: ReadonlySet<string>;
  readonly matchingDeps: (pkgName: string, key: string) => CargoDependency[];
  readonly weakDepFeats: Map<string, Set<string>>;
}

/** Applies one `[features]` entry of `pkgName`, as Cargo's resolver does. */
const applyFeatureEntry = (
  ops: FeatureOps,
  pkgName: string,
  entry: string
): void => {
  if (entry.startsWith("dep:")) {
    ops.activateOptDep(pkgName, entry.slice(4));
  } else if (entry.includes("?/")) {
    const [depName, subfeat] = splitOnce(entry, "?/");
    const pair = pairKey(pkgName, depName);
    addToSetMap(ops.weakDepFeats, pair, subfeat);
    for (const dep of ops.matchingDeps(pkgName, depName)) {
      if (!dep.optional || ops.activeOptDeps.has(pair)) {
        ops.activateFeat(dep.name, subfeat);
      }
    }
  } else if (entry.includes("/")) {
    const [depName, subfeat] = splitOnce(entry, "/");
    const deps = ops.matchingDeps(pkgName, depName);
    if (deps.some((dep) => dep.optional)) {
      ops.activateOptDep(pkgName, depName);
    }
    for (const dep of deps) {
      ops.activateFeat(dep.name, subfeat);
    }
  } else {
    ops.activateFeat(pkgName, entry);
  }
};

/** Applies feature `feat` of `pkgName`; an unknown name enables that optional dependency. */
const applyFeature = (
  ops: FeatureOps,
  packages: Packages,
  pkgName: string,
  feat: string
): void => {
  const entries = packageOf(packages, pkgName).features[feat];
  if (entries === undefined) {
    ops.activateOptDep(pkgName, feat);
    return;
  }
  for (const entry of entries) {
    applyFeatureEntry(ops, pkgName, entry);
  }
};

const depsMatching = (
  packages: Packages,
  pkgName: string,
  key: string,
  allowDev: boolean
): CargoDependency[] =>
  packageOf(packages, pkgName).dependencies.filter(
    (dep) =>
      packages.has(dep.name) &&
      (dep.kind !== "dev" || allowDev) &&
      depKey(dep) === key
  );

type Activation =
  | { readonly kind: "pkg"; readonly pkg: string }
  | { readonly feat: string; readonly kind: "feat"; readonly pkg: string };

/** Workspace crates activated by `rootPkg` under the given features. */
export const resolveFeatureClosure = (
  packages: Packages,
  rootPkg: string,
  useDefault = true,
  extraFeatures: readonly string[] = [],
  includeDev = false
): Set<string> => {
  const activePkgs = new Set<string>();
  if (!packages.has(rootPkg)) {
    return activePkgs;
  }
  const activeFeats = new Set<string>();
  const activeOptDeps = new Set<string>();
  const weakDepFeats = new Map<string, Set<string>>();
  const queue: Activation[] = [];
  const allowDev = (pkgName: string): boolean =>
    includeDev && pkgName === rootPkg;

  const activatePkg = (pkgName: string): void => {
    if (!activePkgs.has(pkgName)) {
      activePkgs.add(pkgName);
      queue.push({ kind: "pkg", pkg: pkgName });
    }
  };
  const activateFeat = (pkgName: string, feat: string): void => {
    const pair = pairKey(pkgName, feat);
    if (!activeFeats.has(pair)) {
      activeFeats.add(pair);
      queue.push({ feat, kind: "feat", pkg: pkgName });
    }
  };
  const activateDep = (dep: CargoDependency): void => {
    activatePkg(dep.name);
    if (
      dep.uses_default_features &&
      "default" in packageOf(packages, dep.name).features
    ) {
      activateFeat(dep.name, "default");
    }
    for (const feat of dep.features) {
      activateFeat(dep.name, feat);
    }
  };
  const ops: FeatureOps = {
    activateFeat,
    activateOptDep: (pkgName, key) => {
      const pair = pairKey(pkgName, key);
      if (activeOptDeps.has(pair)) {
        return;
      }
      activeOptDeps.add(pair);
      for (const dep of depsMatching(
        packages,
        pkgName,
        key,
        allowDev(pkgName)
      )) {
        activateDep(dep);
        for (const subfeat of weakDepFeats.get(pair) ?? []) {
          activateFeat(dep.name, subfeat);
        }
      }
    },
    activeOptDeps,
    matchingDeps: (pkgName, key) =>
      depsMatching(packages, pkgName, key, allowDev(pkgName)),
    weakDepFeats,
  };
  const activateRequiredDeps = (pkgName: string): void => {
    for (const dep of packageOf(packages, pkgName).dependencies) {
      if (
        packages.has(dep.name) &&
        (dep.kind !== "dev" || allowDev(pkgName)) &&
        !dep.optional
      ) {
        activateDep(dep);
        for (const subfeat of weakDepFeats.get(pairKey(pkgName, depKey(dep))) ??
          []) {
          activateFeat(dep.name, subfeat);
        }
      }
    }
  };

  activatePkg(rootPkg);
  if (useDefault && "default" in packageOf(packages, rootPkg).features) {
    activateFeat(rootPkg, "default");
  }
  for (const feat of extraFeatures) {
    activateFeat(rootPkg, feat);
  }
  for (let item = queue.pop(); item; item = queue.pop()) {
    if (item.kind === "pkg") {
      activateRequiredDeps(item.pkg);
    } else {
      applyFeature(ops, packages, item.pkg, item.feat);
    }
  }
  return activePkgs;
};

const recordOf = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};

/** Workspace crates reachable from an out-of-workspace `Cargo.toml`. */
export const resolveExternalManifestDeps = (
  packages: Packages,
  manifestPath: string
): Effect.Effect<Set<string>, FileError> =>
  Effect.map(readText(manifestPath), (text) => {
    const data = recordOf(Bun.TOML.parse(text));
    const closure = new Set<string>();
    for (const section of [
      "dependencies",
      "build-dependencies",
      "dev-dependencies",
    ]) {
      for (const [key, raw] of Object.entries(recordOf(data[section]))) {
        const spec = recordOf(raw);
        if (typeof raw !== "object" || !("path" in spec)) {
          continue;
        }
        const crateName = typeof spec.package === "string" ? spec.package : key;
        if (!packages.has(crateName)) {
          continue;
        }
        const useDefault = spec["default-features"] !== false;
        const features = Array.isArray(spec.features)
          ? spec.features.filter(
              (feature): feature is string => typeof feature === "string"
            )
          : [];
        for (const name of resolveFeatureClosure(
          packages,
          crateName,
          useDefault,
          features
        )) {
          closure.add(name);
        }
      }
    }
    return closure;
  });

const workspaceUnifiedDirectDeps = (
  packages: Packages
): Map<string, Set<string>> => {
  const activeFeats = new Set<string>();
  const activeOptDeps = new Set<string>();
  const weakDepFeats = new Map<string, Set<string>>();
  const queue: (readonly [string, string])[] = [];

  const enqueueFeat = (pkgName: string, feat: string): void => {
    const pair = pairKey(pkgName, feat);
    if (!activeFeats.has(pair)) {
      activeFeats.add(pair);
      queue.push([pkgName, feat]);
    }
  };
  const activateDep = (dep: CargoDependency): void => {
    if (
      dep.uses_default_features &&
      "default" in packageOf(packages, dep.name).features
    ) {
      enqueueFeat(dep.name, "default");
    }
    for (const feat of dep.features) {
      enqueueFeat(dep.name, feat);
    }
  };
  const ops: FeatureOps = {
    activateFeat: enqueueFeat,
    activateOptDep: (pkgName, key) => {
      const pair = pairKey(pkgName, key);
      if (activeOptDeps.has(pair)) {
        return;
      }
      activeOptDeps.add(pair);
      for (const dep of depsMatching(packages, pkgName, key, true)) {
        activateDep(dep);
        for (const subfeat of weakDepFeats.get(pair) ?? []) {
          enqueueFeat(dep.name, subfeat);
        }
      }
    },
    activeOptDeps,
    matchingDeps: (pkgName, key) => depsMatching(packages, pkgName, key, true),
    weakDepFeats,
  };

  for (const [name, pkg] of packages) {
    if ("default" in pkg.features) {
      enqueueFeat(name, "default");
    }
    for (const dep of pkg.dependencies) {
      if (packages.has(dep.name) && !dep.optional) {
        activateDep(dep);
      }
    }
  }
  for (let item = queue.pop(); item; item = queue.pop()) {
    applyFeature(ops, packages, item[0], item[1]);
  }

  const direct = new Map<string, Set<string>>();
  for (const [name, pkg] of packages) {
    direct.set(
      name,
      new Set(
        pkg.dependencies
          .filter(
            (dep) =>
              packages.has(dep.name) &&
              (!dep.optional || activeOptDeps.has(pairKey(name, depKey(dep))))
          )
          .map((dep) => dep.name)
      )
    );
  }
  return direct;
};

const intersects = (
  left: ReadonlySet<string>,
  right: ReadonlySet<string>
): boolean => [...left].some((item) => right.has(item));

/** Every workspace crate reachable from `changedCrates` under workspace unification. */
export const reverseDepClosure = (
  packages: Packages,
  changedCrates: ReadonlySet<string>
): Set<string> => {
  const direct = workspaceUnifiedDirectDeps(packages);
  const affected = new Set(changedCrates);
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, deps] of direct) {
      if (!affected.has(name) && intersects(deps, affected)) {
        affected.add(name);
        changed = true;
      }
    }
  }
  return affected;
};

const startsWithAny = (text: string, prefixes: readonly string[]): boolean =>
  prefixes.some((prefix) => text.startsWith(prefix));

const suffixOf = (file: string): string => {
  const name = file.slice(file.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 && dot < name.length - 1 ? name.slice(dot) : "";
};

/** Whether ultracite (oxfmt/oxlint) formats or lints `file`. */
export const pathTriggersUltracite = (file: string): boolean => {
  if (LINT_CONFIG_FILES.has(file)) {
    return true;
  }
  if (
    ULTRACITE_IGNORED_FILES.has(file) ||
    startsWithAny(file, ULTRACITE_IGNORED_PREFIXES)
  ) {
    return false;
  }
  return ULTRACITE_SUFFIXES.has(suffixOf(file).toLowerCase());
};

const mapFileToCrate = (
  file: string,
  dirToCrate: readonly (readonly [string, string])[]
): string | undefined =>
  dirToCrate.find(
    ([crateDir]) => file === crateDir || file.startsWith(`${crateDir}/`)
  )?.[1];

const FULL_PLAN: Plan = {
  bench_build: true,
  bench_targets: "all",
  bindings_node_native: true,
  bindings_rn_gen: true,
  bindings_ts: true,
  bindings_ts_packages:
    "@minip2p/core @minip2p/node @minip2p/test-fixtures @minip2p/web",
  bindings_web: true,
  bindings_web_e2e: true,
  blood_package: true,
  check_docs: true,
  check_lib_rows: LIB_CHECK_ROWS.join(","),
  check_nostd: true,
  check_wasm: true,
  docs_site: true,
  docs_snippets_custom_stream: true,
  docs_snippets_quickstart: true,
  doctest_tcp_smoltcp: true,
  doctest_workspace: true,
  full: true,
  fuzz_clippy: true,
  fuzz_fmt: true,
  fuzz_smoke: true,
  matrix_clippy_rows: "full",
  matrix_test_rows: "ci",
  msrv: true,
  package_check: true,
  relay_container: true,
  relay_installer: true,
  rust_fmt: true,
  rust_has_packages: true,
  rust_packages: "--workspace",
  script_tests: true,
  summary: "full suite",
  ts_lint: true,
  workflow_tests: true,
};

interface Direct {
  benchAll: boolean;
  bindingsNode: boolean;
  bindingsRn: boolean;
  bindingsWeb: boolean;
  bloodPackage: boolean;
  changedCrates: Set<string>;
  docsCustomStream: boolean;
  docsQuickstart: boolean;
  docsSite: boolean;
  fuzzFmt: boolean;
  fuzzTouched: boolean;
  packageCheck: boolean;
  relayContainer: boolean;
  relayInstaller: boolean;
  rustFmt: boolean;
  scriptTests: boolean;
  tsLint: boolean;
  workflowTests: boolean;
}

const isWorkflowTestPath = (file: string): boolean =>
  WORKFLOW_TEST_PATHS.some(
    (prefix) => file === prefix || file.startsWith(prefix)
  );

const classifyBindings = (file: string, direct: Direct): void => {
  if (file.startsWith("bindings/ts/tests/workflows/")) {
    return;
  }
  if (file.startsWith("bindings/ts/web/")) {
    direct.bindingsWeb = true;
  } else if (file.startsWith("bindings/ts/react-native/")) {
    direct.bindingsRn = true;
  } else if (
    startsWithAny(file, ["bindings/ts/node/", "bindings/ts/node-platforms/"])
  ) {
    direct.bindingsNode = true;
  } else {
    direct.bindingsNode = true;
    direct.bindingsRn = true;
    direct.bindingsWeb = true;
  }
};

const markChecks = (file: string, direct: Direct): void => {
  if (pathTriggersUltracite(file)) {
    direct.tsLint = true;
  }
  if (file.endsWith(".rs")) {
    if (file.startsWith("fuzz/")) {
      direct.fuzzFmt = true;
    } else {
      direct.rustFmt = true;
    }
  }
  if (
    file.endsWith("/Cargo.toml") ||
    file.endsWith("/README.md") ||
    file === "README.md"
  ) {
    direct.packageCheck = true;
  }
  if (isWorkflowTestPath(file)) {
    direct.workflowTests = true;
  }
  if (SCRIPT_TEST_FILES.has(file)) {
    direct.scriptTests = true;
  }
};

/** Records a fuzz, bench, relay, Blood, or docs-snippet path; `false` if `file` is none of these. */
const classifyTooling = (file: string, direct: Direct): boolean => {
  if (file.startsWith("fuzz/")) {
    direct.fuzzTouched = true;
  } else if (
    file.startsWith("bench/") ||
    BENCH_FILES.has(file) ||
    file.startsWith("infra/bench/")
  ) {
    direct.benchAll = true;
  } else if (RELAY_INSTALLER_FILES.has(file)) {
    direct.relayInstaller = true;
    direct.docsSite ||= file.startsWith("docs/");
  } else if (
    file.startsWith("infra/relay/") ||
    RELAY_CONTAINER_FILES.has(file)
  ) {
    direct.relayContainer = true;
  } else if (startsWithAny(file, BLOOD_PACKAGE_PATHS)) {
    direct.bloodPackage = true;
  } else if (file.startsWith("docs/snippets/quickstart/")) {
    direct.docsQuickstart = true;
    direct.docsSite = true;
  } else if (file.startsWith("docs/snippets/custom-stream/")) {
    direct.docsCustomStream = true;
    direct.docsSite = true;
  } else {
    return false;
  }
  return true;
};

/** Records a docs, config, or bindings path; `false` if `file` is unknown. */
const classifyProject = (file: string, direct: Direct): boolean => {
  if (NOOP_META_FILES.has(file) || startsWithAny(file, NOOP_META_PREFIXES)) {
    return true;
  }
  if (file.startsWith("docs/")) {
    direct.docsSite = true;
    return true;
  }
  if (TS_CONFIG_FILES.has(file)) {
    direct.bindingsNode = true;
    direct.bindingsRn = true;
    direct.bindingsWeb = true;
    direct.docsSite = true;
    return true;
  }
  if (file.startsWith("bindings/ts/")) {
    classifyBindings(file, direct);
    return true;
  }
  return LINT_CONFIG_FILES.has(file) || isWorkflowTestPath(file);
};

/**
 * Records what `file` touches in `direct`; `false` means the file is unknown
 * or global and the full suite must run.
 */
const classifyPath = (
  file: string,
  dirToCrate: readonly (readonly [string, string])[],
  direct: Direct
): boolean => {
  if (
    FULL_TRIGGER_FILES.has(file) ||
    startsWithAny(file, FULL_TRIGGER_PREFIXES)
  ) {
    return false;
  }
  markChecks(file, direct);
  const crate = mapFileToCrate(file, dirToCrate);
  if (crate !== undefined) {
    direct.changedCrates.add(crate);
    return true;
  }
  return classifyTooling(file, direct) || classifyProject(file, direct);
};

const unionClosures = (
  packages: Packages,
  roots: readonly FeatureRoot[]
): Set<string> => {
  const crates = new Set<string>();
  for (const [name, useDefault, features] of roots) {
    for (const crate of resolveFeatureClosure(
      packages,
      name,
      useDefault,
      features
    )) {
      crates.add(crate);
    }
  }
  return crates;
};

const tsPackages = (nodeTests: boolean, web: boolean): string => {
  if (nodeTests && web) {
    return "@minip2p/core @minip2p/node @minip2p/test-fixtures @minip2p/web";
  }
  if (nodeTests) {
    return "@minip2p/node";
  }
  return web ? "@minip2p/web" : "";
};

const rustPackagesFor = (
  affectedCrates: ReadonlySet<string>,
  allCrateCount: number
): string => {
  if (affectedCrates.size === 0) {
    return "";
  }
  if (affectedCrates.size === allCrateCount) {
    return "--workspace";
  }
  return sortedStrings(affectedCrates)
    .map((name) => `-p ${name}`)
    .join(" ");
};

interface MatrixSelection {
  readonly checkLib: string[];
  readonly clippy: string[];
  readonly test: string[];
}

const selectMatrixRows = (
  packages: Packages,
  matrixRows: readonly MatrixRow[],
  changedCrates: ReadonlySet<string>
): MatrixSelection => {
  const selection: MatrixSelection = { checkLib: [], clippy: [], test: [] };
  for (const row of matrixRows) {
    const rowCrates = resolveFeatureClosure(
      packages,
      row.package,
      row.defaultFeatures,
      row.features,
      true
    );
    if (intersects(rowCrates, changedCrates)) {
      selection.clippy.push(row.name);
      if (row.tier === "ci") {
        selection.test.push(row.name);
      }
      if ((LIB_CHECK_ROWS as readonly string[]).includes(row.name)) {
        selection.checkLib.push(row.name);
      }
    }
  }
  return selection;
};

const selectBenches = (
  packages: Packages,
  benchTargets: readonly BenchTarget[],
  changedCrates: ReadonlySet<string>,
  benchAll: boolean
): string[] =>
  benchTargets
    .filter(
      (bench) =>
        benchAll ||
        intersects(
          resolveFeatureClosure(
            packages,
            bench.package,
            true,
            bench.features,
            true
          ),
          changedCrates
        )
    )
    .map((bench) => bench.target);

interface BindingsPlan {
  readonly bindings_node_native: boolean;
  readonly bindings_rn_gen: boolean;
  readonly bindings_ts: boolean;
  readonly bindings_ts_packages: string;
  readonly bindings_web: boolean;
  readonly bindings_web_e2e: boolean;
}

const planBindings = (
  packages: Packages,
  direct: Direct,
  relayExampleCrates: ReadonlySet<string>
): BindingsPlan => {
  const { changedCrates } = direct;
  const nodejsCrates = resolveFeatureClosure(packages, "minip2p-nodejs");
  const ffiCrates = resolveFeatureClosure(packages, "minip2p-ffi");
  const webCrates = resolveFeatureClosure(
    packages,
    "minip2p-web",
    true,
    [],
    true
  );
  const nodeTests =
    direct.bindingsNode ||
    intersects(
      new Set([...nodejsCrates, ...relayExampleCrates]),
      changedCrates
    );
  const rnGen = direct.bindingsRn || intersects(ffiCrates, changedCrates);
  const web = direct.bindingsWeb || intersects(webCrates, changedCrates);
  const webE2e = web || nodeTests;
  const nodeNative = nodeTests || webE2e;
  return {
    bindings_node_native: nodeNative,
    bindings_rn_gen: rnGen,
    bindings_ts: nodeNative || rnGen || web,
    bindings_ts_packages: tsPackages(nodeTests, web),
    bindings_web: web,
    bindings_web_e2e: webE2e,
  };
};

interface SummaryCounts {
  readonly affectedCrates: number;
  readonly allBenches: number;
  readonly allCiRows: number;
  readonly allCrates: number;
  readonly benches: number;
  readonly matrixTest: number;
}

const summarize = (
  counts: SummaryCounts,
  labels: readonly (readonly [string, boolean])[]
): string => {
  const parts: string[] = [];
  if (counts.affectedCrates > 0) {
    parts.push(`crates=${counts.affectedCrates}/${counts.allCrates}`);
  }
  if (counts.matrixTest > 0) {
    parts.push(`matrix_test=${counts.matrixTest}/${counts.allCiRows}`);
  }
  if (counts.benches > 0) {
    parts.push(`benches=${counts.benches}/${counts.allBenches}`);
  }
  for (const [label, enabled] of labels) {
    if (enabled) {
      parts.push(label);
    }
  }
  return parts.length > 0 ? parts.join(", ") : "comments-only";
};

const allOr = (
  selected: readonly string[],
  total: number,
  all: string
): string => (selected.length === total ? all : selected.join(","));

const newDirect = (): Direct => ({
  benchAll: false,
  bindingsNode: false,
  bindingsRn: false,
  bindingsWeb: false,
  bloodPackage: false,
  changedCrates: new Set(),
  docsCustomStream: false,
  docsQuickstart: false,
  docsSite: false,
  fuzzFmt: false,
  fuzzTouched: false,
  packageCheck: false,
  relayContainer: false,
  relayInstaller: false,
  rustFmt: false,
  scriptTests: false,
  tsLint: false,
  workflowTests: false,
});

/** Classifies `changedFiles`, or returns `undefined` if any needs the full suite. */
const classifyAll = (
  packages: Packages,
  changedFiles: readonly string[]
): Direct | undefined => {
  const dirToCrate = [...packages.values()]
    .map((info) => [info.dir, info.name] as const)
    .toSorted((left, right) => right[0].length - left[0].length);
  const direct = newDirect();
  for (const raw of changedFiles) {
    const file = raw.trim();
    if (file && !classifyPath(file, dirToCrate, direct)) {
      return undefined;
    }
  }
  return direct;
};

const externalDeps = (
  packages: Packages,
  root: string
): Effect.Effect<readonly [Set<string>, Set<string>, Set<string>], FileError> =>
  Effect.all([
    resolveExternalManifestDeps(
      packages,
      path.join(root, "fuzz", "Cargo.toml")
    ),
    resolveExternalManifestDeps(
      packages,
      path.join(root, "docs", "snippets", "quickstart", "Cargo.toml")
    ),
    resolveExternalManifestDeps(
      packages,
      path.join(root, "docs", "snippets", "custom-stream", "Cargo.toml")
    ),
  ]);

/** The full CI execution plan for `changedFiles`. */
export const computePlan = (
  changedFiles: readonly string[],
  forceFull = false,
  root: string = ROOT
): Effect.Effect<Plan, AffectedError> =>
  Effect.gen(function* plan() {
    const packages = yield* loadWorkspaceMetadata(root);
    const matrixRows = yield* parseFeatureMatrix(root);
    const benchTargets = yield* parseBenchTargets(root);
    const direct = forceFull ? undefined : classifyAll(packages, changedFiles);
    if (direct === undefined) {
      return FULL_PLAN;
    }
    const { changedCrates } = direct;
    const affectedCrates = reverseDepClosure(packages, changedCrates);
    const rustHasPackages = affectedCrates.size > 0;
    const matrix = selectMatrixRows(packages, matrixRows, changedCrates);
    const [fuzzDeps, quickstartDeps, customStreamDeps] = yield* externalDeps(
      packages,
      root
    );
    const fuzzNeeded =
      direct.fuzzTouched || intersects(fuzzDeps, changedCrates);
    const selectedBenches = selectBenches(
      packages,
      benchTargets,
      changedCrates,
      direct.benchAll
    );
    const relayExampleCrates = resolveFeatureClosure(
      packages,
      "minip2p-relay-server-example"
    );
    const relayContainer =
      direct.relayContainer || intersects(relayExampleCrates, changedCrates);
    const bloodPackage =
      direct.bloodPackage ||
      intersects(
        resolveFeatureClosure(packages, "minip2p-blood-cabi"),
        changedCrates
      );
    const bindings = planBindings(packages, direct, relayExampleCrates);
    const allCiRows = matrixRows.filter((row) => row.tier === "ci").length;

    return {
      ...bindings,
      bench_build: selectedBenches.length > 0,
      bench_targets: allOr(selectedBenches, benchTargets.length, "all"),
      blood_package: bloodPackage,
      check_docs: rustHasPackages,
      check_lib_rows: matrix.checkLib.join(","),
      check_nostd: intersects(
        unionClosures(packages, NOSTD_ROOTS),
        changedCrates
      ),
      check_wasm: intersects(
        unionClosures(packages, WASM_ROOTS),
        changedCrates
      ),
      docs_site: direct.docsSite,
      docs_snippets_custom_stream:
        direct.docsCustomStream || intersects(customStreamDeps, changedCrates),
      docs_snippets_quickstart:
        direct.docsQuickstart || intersects(quickstartDeps, changedCrates),
      doctest_tcp_smoltcp: intersects(
        resolveFeatureClosure(packages, "minip2p-tcp", true, ["smoltcp"], true),
        changedCrates
      ),
      doctest_workspace: [...affectedCrates].some(
        (name) => packages.get(name)?.hasDoctest === true
      ),
      full: false,
      fuzz_clippy: fuzzNeeded,
      fuzz_fmt: direct.fuzzFmt,
      fuzz_smoke: fuzzNeeded,
      matrix_clippy_rows: allOr(matrix.clippy, matrixRows.length, "full"),
      matrix_test_rows: allOr(matrix.test, allCiRows, "ci"),
      msrv: rustHasPackages,
      package_check: direct.packageCheck,
      relay_container: relayContainer,
      relay_installer: direct.relayInstaller,
      rust_fmt: direct.rustFmt,
      rust_has_packages: rustHasPackages,
      rust_packages: rustPackagesFor(affectedCrates, packages.size),
      script_tests: direct.scriptTests,
      summary: summarize(
        {
          affectedCrates: affectedCrates.size,
          allBenches: benchTargets.length,
          allCiRows,
          allCrates: packages.size,
          benches: selectedBenches.length,
          matrixTest: matrix.test.length,
        },
        [
          ["fuzz", fuzzNeeded],
          ["relay-container", relayContainer],
          ["blood-package", bloodPackage],
          ["docs-site", direct.docsSite],
          ["ts-bindings", bindings.bindings_web_e2e],
          ["rn-bindings", bindings.bindings_rn_gen],
          ["ts-lint", direct.tsLint],
        ]
      ),
      ts_lint: direct.tsLint,
      workflow_tests: direct.workflowTests,
    };
  });

/** Paths changed between `base` and HEAD. */
export const gitChangedFiles = (
  base: string,
  root: string = ROOT
): Effect.Effect<string[], CommandError> =>
  Effect.map(
    runCommand(
      [
        "git",
        "diff",
        "--name-only",
        "--no-renames",
        base === "HEAD^1" ? `${base}..HEAD` : `${base}...HEAD`,
      ],
      root
    ),
    (out) => splitLines(out).filter((line) => line.trim())
  );

const GITHUB_OUTPUT_ORDER: readonly (keyof Plan)[] = [
  "full",
  "rust_fmt",
  "fuzz_fmt",
  "rust_packages",
  "rust_has_packages",
  "matrix_clippy_rows",
  "matrix_test_rows",
  "check_lib_rows",
  "fuzz_clippy",
  "fuzz_smoke",
  "check_nostd",
  "check_wasm",
  "check_docs",
  "package_check",
  "doctest_workspace",
  "doctest_tcp_smoltcp",
  "msrv",
  "bench_targets",
  "bench_build",
  "relay_container",
  "relay_installer",
  "blood_package",
  "docs_site",
  "docs_snippets_quickstart",
  "docs_snippets_custom_stream",
  "ts_lint",
  "workflow_tests",
  "script_tests",
  "bindings_ts",
  "bindings_ts_packages",
  "bindings_node_native",
  "bindings_rn_gen",
  "bindings_web",
  "bindings_web_e2e",
  "summary",
];

/** Lines for `$GITHUB_OUTPUT`, one `key=value` per plan entry. */
export const formatGithubOutput = (plan: Plan): string =>
  GITHUB_OUTPUT_ORDER.map((key) => `${key}=${String(plan[key])}\n`).join("");

/** The plan as sorted-key, two-space-indented JSON. */
export const formatPlanJson = (plan: Plan): string =>
  JSON.stringify(
    Object.fromEntries(
      sortedStrings(Object.keys(plan)).map((key) => [
        key,
        plan[key as keyof Plan],
      ])
    ),
    null,
    2
  );

const USAGE = `usage: affected.ts (--base REF | --files [PATH ...] | --all) [--github-output FILE]

Compute diff-reachable CI targets.`;

type Mode =
  | { readonly kind: "all" }
  | { readonly kind: "base"; readonly ref: string }
  | { readonly files: readonly string[]; readonly kind: "files" };

/** Parsed command line. */
interface Args {
  readonly githubOutput: string | undefined;
  readonly mode: Mode;
}

const usage = (problem: string): UsageError =>
  new UsageError({ message: `${USAGE}\n\n${problem}` });

const parseArgs = (
  argv: readonly string[]
): Effect.Effect<Args, UsageError> => {
  const modes: Mode[] = [];
  let githubOutput: string | undefined;
  let index = 0;
  const value = (flag: string): string | UsageError => {
    const next = argv[index + 1];
    index += 1;
    return next ?? usage(`${flag} expects a value`);
  };
  for (; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--all") {
      modes.push({ kind: "all" });
    } else if (arg === "--base" || arg === "--github-output") {
      const given = value(arg);
      if (given instanceof UsageError) {
        return Effect.fail(given);
      }
      if (arg === "--base") {
        modes.push({ kind: "base", ref: given });
      } else {
        githubOutput = given;
      }
    } else if (arg === "--files") {
      const rest = argv.slice(index + 1);
      const end = rest.findIndex((next) => next.startsWith("--"));
      const files = end === -1 ? rest : rest.slice(0, end);
      modes.push({ files, kind: "files" });
      index += files.length;
    } else {
      return Effect.fail(usage(`unrecognized argument: ${arg}`));
    }
  }
  const [mode, ...extra] = modes;
  if (mode === undefined) {
    return Effect.fail(usage("one of --base, --files or --all is required"));
  }
  if (extra.length > 0) {
    return Effect.fail(
      usage("--base, --files and --all are mutually exclusive")
    );
  }
  return Effect.succeed({ githubOutput, mode });
};

const planFor = (mode: Mode): Effect.Effect<Plan, AffectedError> => {
  if (mode.kind === "all") {
    return computePlan([], true);
  }
  if (mode.kind === "base") {
    return Effect.flatMap(gitChangedFiles(mode.ref), (files) =>
      computePlan(files)
    );
  }
  return computePlan(mode.files);
};

const main = (argv: readonly string[]): Effect.Effect<number, AffectedError> =>
  Effect.gen(function* cli() {
    if (argv.includes("-h") || argv.includes("--help")) {
      yield* Console.log(USAGE);
      return 0;
    }
    const args = yield* parseArgs(argv);
    const plan = yield* planFor(args.mode);
    if (args.githubOutput !== undefined) {
      yield* appendText(args.githubOutput, formatGithubOutput(plan));
    }
    yield* Console.log(formatPlanJson(plan));
    return 0;
  }).pipe(
    Effect.catchTag("UsageError", (failure) =>
      Effect.as(Console.error(failure.message), 2)
    )
  );

if (import.meta.main) {
  process.exitCode = await runMain(main(Bun.argv.slice(2)));
}
