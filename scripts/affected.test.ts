import { describe, expect, test } from "bun:test";

import { Effect } from "effect";

import {
  computePlan,
  loadWorkspaceMetadata,
  resolveFeatureClosure,
  ROOT,
} from "./affected.ts";
import type { Plan } from "./affected.ts";
import { runCommand, sortedStrings, splitLines } from "./runtime.ts";

const plan = (...files: string[]): Promise<Plan> =>
  Effect.runPromise(computePlan(files));

const cargoTreeWorkspaceCrates = async (
  pkg: string,
  useDefault: boolean,
  features: readonly string[]
): Promise<Set<string>> => {
  const command = [
    "cargo",
    "tree",
    "-p",
    pkg,
    "--edges",
    "normal,build",
    "--prefix",
    "none",
    "--format",
    "{p}",
  ];
  if (!useDefault) {
    command.push("--no-default-features");
  }
  if (features.length > 0) {
    command.push("--features", features.join(","));
  }
  const [out, packages] = await Promise.all([
    Effect.runPromise(runCommand(command, ROOT)),
    Effect.runPromise(loadWorkspaceMetadata(ROOT)),
  ]);
  const found = new Set<string>();
  for (const line of splitLines(out)) {
    const name = line.trim().split(" ", 1)[0] ?? "";
    if (packages.has(name)) {
      found.add(name);
    }
  }
  return found;
};

describe("affected plan", () => {
  test("docs markdown skips rust and bindings", async () => {
    const result = await plan("docs/md/index.mdx");
    expect(result.full).toBe(false);
    expect(result.docs_site).toBe(true);
    expect(result.ts_lint).toBe(true);
    expect(result.docs_snippets_quickstart).toBe(false);
    expect(result.docs_snippets_custom_stream).toBe(false);
    expect(result.rust_has_packages).toBe(false);
    expect(result.msrv).toBe(false);
    expect(result.relay_container).toBe(false);
    expect(result.fuzz_smoke).toBe(false);
    expect(result.bench_build).toBe(false);
    expect(result.bindings_ts).toBe(false);
  });

  test("ADR only skips blume and rust", async () => {
    const result = await plan("docs/adr/0120-std-tcp-yamux-receive-window.md");
    expect(result.docs_site).toBe(false);
    expect(result.ts_lint).toBe(true);
    expect(result.rust_has_packages).toBe(false);
    expect(result.bindings_ts).toBe(false);
  });

  test("single leaf example only tests itself", async () => {
    const result = await plan("examples/mdns/src/main.rs");
    expect(result.rust_packages).toBe("-p minip2p-mdns-demo");
    expect(result.rust_fmt).toBe(true);
    expect(result.msrv).toBe(true);
    expect(result.matrix_test_rows).toBe("");
    expect(result.matrix_clippy_rows).toBe("");
    expect(result.fuzz_smoke).toBe(false);
    expect(result.relay_container).toBe(false);
    expect(result.bench_build).toBe(false);
    expect(result.bindings_ts).toBe(false);
    expect(result.check_nostd).toBe(false);
    expect(result.check_wasm).toBe(false);
    expect(result.doctest_workspace).toBe(false);
  });

  test("cdylib-only nodejs crate skips workspace doctests", async () => {
    const result = await plan("crates/nodejs/src/lib.rs");
    expect(result.rust_packages).toBe("-p minip2p-nodejs");
    expect(result.rust_has_packages).toBe(true);
    expect(result.doctest_workspace).toBe(false);
    expect(result.bindings_node_native).toBe(true);
  });

  test("tcp transport skips web, fuzz and quic snippets", async () => {
    const result = await plan("transports/tcp/src/lib.rs");
    expect(result.rust_has_packages).toBe(true);
    expect(result.rust_packages).toContain("-p minip2p-tcp");
    expect(result.rust_packages).not.toContain("-p minip2p-quic");
    expect(result.relay_container).toBe(true);
    expect(result.bench_build).toBe(true);
    expect(result.fuzz_smoke).toBe(false);
    expect(result.check_wasm).toBe(false);
    expect(result.bindings_web).toBe(false);
    expect(result.bindings_node_native).toBe(true);
    expect(result.docs_snippets_quickstart).toBe(false);
    expect(result.doctest_workspace).toBe(true);
    expect(result.doctest_tcp_smoltcp).toBe(true);
  });

  test("discovery skips relay container and web", async () => {
    const result = await plan("crates/discovery/src/lib.rs");
    expect(result.rust_packages).toContain("-p minip2p-discovery");
    expect(result.fuzz_smoke).toBe(true);
    expect(result.bench_build).toBe(true);
    expect(result.bench_targets.split(",")).toContain("peer_book_ir");
    expect(result.relay_container).toBe(false);
    expect(result.bindings_web).toBe(false);
    expect(result.check_wasm).toBe(false);
    expect(result.check_nostd).toBe(true);
  });

  test("Blood sources and scripts only run the Blood package job", async () => {
    const files = [
      "bindings/blood/setup.sh",
      "bindings/blood/minip2p/endpoint.blood",
      "scripts/build-blood-macos.sh",
      "scripts/package-blood.sh",
      "scripts/publish-blood.sh",
      "scripts/test-blood-package.sh",
    ];
    const plans = await Promise.all(files.map((file) => plan(file)));
    for (const result of plans) {
      expect(result.full).toBe(false);
      expect(result.blood_package).toBe(true);
      expect(result.rust_has_packages).toBe(false);
      expect(result.bindings_ts).toBe(false);
    }
  });

  test("crates linked into the Blood package run its job", async () => {
    const [cabi, quic, web] = await Promise.all([
      plan("crates/blood-cabi/src/lib.rs"),
      plan("transports/quic/src/lib.rs"),
      plan("crates/web/src/lib.rs"),
    ]);
    expect(cabi.blood_package).toBe(true);
    expect(quic.blood_package).toBe(true);
    expect(web.blood_package).toBe(false);
  });

  test("web binding only runs web and skips rust and react native", async () => {
    const result = await plan("bindings/ts/web/src/index.ts");
    expect(result.rust_has_packages).toBe(false);
    expect(result.bindings_ts).toBe(true);
    expect(result.bindings_ts_packages).toBe("@minip2p/web");
    expect(result.bindings_web).toBe(true);
    expect(result.bindings_web_e2e).toBe(true);
    expect(result.bindings_node_native).toBe(true);
    expect(result.bindings_rn_gen).toBe(false);
    expect(result.relay_container).toBe(false);
    expect(result.fuzz_smoke).toBe(false);
  });

  test("relay server reaches minip2p-rs in workspace tests", async () => {
    const result = await plan("crates/relay-server/src/lib.rs");
    expect(result.rust_packages).toContain("-p minip2p-relay-server");
    expect(result.rust_packages).toContain("-p minip2p-rs");
    expect(result.rust_packages).toContain("-p minip2p-relay-server-example");
    expect(result.rust_packages).not.toContain("-p minip2p-quic");
    expect(result.relay_container).toBe(true);
    expect(result.bindings_web).toBe(false);
  });

  test("react native TypeScript skips playwright", async () => {
    const result = await plan("bindings/ts/react-native/src/index.ts");
    expect(result.bindings_ts).toBe(true);
    expect(result.bindings_ts_packages).toBe("");
    expect(result.bindings_rn_gen).toBe(true);
    expect(result.bindings_web).toBe(false);
    expect(result.bindings_web_e2e).toBe(false);
    expect(result.bindings_node_native).toBe(false);
    expect(result.rust_has_packages).toBe(false);
  });

  test("TypeScript scripts enable full binding prerequisites", async () => {
    const result = await plan("bindings/ts/scripts/module-exports.mjs");
    expect(result.bindings_ts_packages).toBe(
      "@minip2p/core @minip2p/node @minip2p/test-fixtures @minip2p/web"
    );
    expect(result.bindings_node_native).toBe(true);
    expect(result.bindings_web).toBe(true);
    expect(result.bindings_web_e2e).toBe(true);
    expect(result.bindings_rn_gen).toBe(true);
  });

  test("node platform manifest triggers workflow tests", async () => {
    const result = await plan(
      "bindings/ts/node-platforms/x86_64-unknown-linux-gnu/package.json"
    );
    expect(result.workflow_tests).toBe(true);
    expect(result.bindings_ts).toBe(true);
    expect(result.bindings_rn_gen).toBe(false);
  });

  test("root manifest, shared scripts and unknown paths fail open", async () => {
    const files = [
      "Cargo.lock",
      "scripts/affected.ts",
      "scripts/runtime.ts",
      "scripts/publish-order.ts",
      ".github/actions/setup-bun/action.yml",
      "some-new-top-level/file.txt",
    ];
    const plans = await Promise.all(files.map((file) => plan(file)));
    expect(plans.map((result) => result.full)).toEqual(files.map(() => true));
  });

  test("script sources, tests and dependencies run the script tests", async () => {
    const files = [
      "scripts/check-invariants.ts",
      "scripts/check-comments.ts",
      "scripts/check-bench-ids.ts",
      "scripts/bench-results.ts",
      "scripts/affected.test.ts",
      "scripts/check-invariants.test.ts",
      "scripts/tsconfig.json",
      "bench/bench-results.test.ts",
      "docs/scripts/build-mascot.ts",
      "package.json",
      "pnpm-lock.yaml",
    ];
    const plans = await Promise.all(files.map((file) => plan(file)));
    for (const result of plans) {
      expect(result.full).toBe(false);
      expect(result.script_tests).toBe(true);
    }
  });

  test("feature resolver matches cargo tree", async () => {
    const packages = await Effect.runPromise(loadWorkspaceMetadata(ROOT));
    const cases: readonly (readonly [string, boolean, readonly string[]])[] = [
      ["minip2p-relay-server-example", true, []],
      ["minip2p-web", true, []],
      ["minip2p-web", false, []],
      ["minip2p-nodejs", true, []],
      ["minip2p-ffi", true, []],
      ["minip2p-rs", false, ["smoltcp", "pubsub"]],
      ["minip2p-rs", false, ["std", "tcp", "relay-server"]],
    ];
    const expected = await Promise.all(
      cases.map(([pkg, useDefault, features]) =>
        cargoTreeWorkspaceCrates(pkg, useDefault, features)
      )
    );
    for (const [index, [pkg, useDefault, features]] of cases.entries()) {
      const resolved = resolveFeatureClosure(
        packages,
        pkg,
        useDefault,
        features
      );
      expect(sortedStrings(resolved)).toEqual(
        sortedStrings(expected[index] ?? [])
      );
    }
  }, 300_000);
});
