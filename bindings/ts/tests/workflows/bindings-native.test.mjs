import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { parse } from "yaml";

const workflowPath = new URL(
  "../../../../.github/workflows/bindings-native.yml",
  import.meta.url
);
const setupAndroidPath = new URL(
  "../../../../.github/actions/setup-android/action.yml",
  import.meta.url
);
const setupNodePath = new URL(
  "../../../../.github/actions/setup-node/action.yml",
  import.meta.url
);
const muslScriptPath = new URL(
  "../../../../scripts/build-node-musl.sh",
  import.meta.url
);

const workflow = parse(await readFile(workflowPath, "utf-8"));
const setupAndroid = parse(await readFile(setupAndroidPath, "utf-8"));
const setupNode = parse(await readFile(setupNodePath, "utf-8"));
const muslScript = await readFile(muslScriptPath, "utf-8");

test("native workflow runs weekly and on manual dispatch", () => {
  assert.ok(workflow.on.workflow_dispatch !== undefined);
  assert.equal(workflow.on.schedule[0].cron, "17 4 * * 1");
});

test("weekly workflow builds all seven Node targets", () => {
  const targets = [
    ...workflow.jobs["node-native"].strategy.matrix.include,
    ...workflow.jobs["node-musl"].strategy.matrix.include,
  ].map(({ target }) => target);

  assert.deepEqual(targets.toSorted(), [
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
  ]);
});

test("weekly workflow executes the suite on native runners and musl containers", () => {
  const nativeJob = workflow.jobs["node-native"];
  const runners = Object.fromEntries(
    nativeJob.strategy.matrix.include.map(({ runner, target }) => [
      target,
      runner,
    ])
  );
  assert.deepEqual(runners, {
    "aarch64-apple-darwin": "macos-26",
    "aarch64-unknown-linux-gnu": "ubuntu-24.04-arm",
    "x86_64-apple-darwin": "macos-26-intel",
    "x86_64-pc-windows-msvc": "windows-latest",
    "x86_64-unknown-linux-gnu": "ubuntu-24.04",
  });
  assert.ok(
    nativeJob.steps.some(
      ({ uses, with: inputs }) =>
        uses === "./.github/actions/setup-node" &&
        inputs?.["normalize-windows-patches"] === "true"
    )
  );
  assert.ok(nativeJob.steps.some(({ name }) => name === "Build relay fixture"));
  assert.ok(
    nativeJob.steps.some(
      ({ run, shell }) =>
        shell === "bash" &&
        run?.startsWith("pnpm --filter @minip2p/node exec vitest run")
    )
  );

  const muslStep = workflow.jobs["node-musl"].steps.find(
    ({ name }) => name === "Build and test musl addon"
  );
  assert.match(muslStep.run, /scripts\/build-node-musl\.sh .* --test/u);
  assert.match(muslScript, /PATH=\/opt\/pnpm\/bin:\/usr\/bin:/u);
  assert.match(
    muslScript,
    /--prefix \/opt\/pnpm "\$\(node -p "require\(\\"\/work\/package\.json\\"\)\.packageManager/u
  );
  assert.match(
    muslScript,
    /cargo build --release --locked -p minip2p-relay-server-example/u
  );
  assert.match(muslScript, /pnpm --filter @minip2p\/node exec vitest run/u);
});

test("weekly Android setup does not request the removed tools package", () => {
  assert.ok(
    workflow.jobs.android.steps.some(
      ({ uses }) => uses === "./.github/actions/setup-android"
    )
  );
  const androidAction = setupAndroid.runs.steps.find(({ uses }) =>
    uses?.startsWith("android-actions/setup-android@")
  );
  assert.equal(androidAction.with.packages, "platform-tools");
});

test("weekly iOS build warms the Intel macOS cache without ubrn", () => {
  const { ios } = workflow.jobs;
  assert.equal(ios["runs-on"], "macos-26-intel");
  const buildStep = ios.steps.find(({ name }) => name === "Build XCFramework");
  assert.equal(buildStep.env.IPHONEOS_DEPLOYMENT_TARGET, "15.1");
  assert.match(buildStep.run, /aarch64-apple-ios aarch64-apple-ios-sim/u);
  assert.match(buildStep.run, /xcodebuild -create-xcframework/u);
  assert.ok(
    ios.steps.every(
      ({ uses }) =>
        uses !== "./.github/actions/run-ubrn" &&
        uses !== "./.github/actions/setup-node"
    )
  );
});

test("weekly Windows setup keeps pnpm patches on LF line endings", () => {
  const normalizePatches = setupNode.runs.steps.find(
    ({ name }) => name === "Normalize pnpm patches on Windows"
  );

  assert.match(normalizePatches.if, /runner\.os == 'Windows'/u);
  assert.equal(normalizePatches.shell, "bash");
  assert.match(normalizePatches.run, /react-native\/patches\/\*\.patch/u);
});

const MOCK_DOCKER = `#!/usr/bin/env bash
set -euo pipefail
echo "$1" >> "$MOCK_DIR/calls"
case "$1" in
  image)
    [[ -f "$MOCK_DIR/cached" ]] && exit 0 || exit 1
    ;;
  pull)
    n=0
    [[ -f "$MOCK_DIR/pulls" ]] && n="$(cat "$MOCK_DIR/pulls")"
    n=$((n + 1))
    echo "$n" > "$MOCK_DIR/pulls"
    if [[ "$n" -le "\${MOCK_FAIL_PULLS:-0}" ]]; then
      exit 1
    fi
    exit 0
    ;;
  run)
    exit 0
    ;;
esac
`;

const MOCK_SLEEP = `#!/usr/bin/env bash
set -euo pipefail
echo "sleep $*" >> "$MOCK_DIR/calls"
`;

test(
  "musl build script retries transient docker pulls and skips cached images",
  { skip: process.platform === "win32" },
  async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "build-node-musl-"));
    const bin = path.join(dir, "bin");
    const scriptPath = fileURLToPath(muslScriptPath);
    const runCase = async (name, { cached = false, failPulls = 0 } = {}) => {
      const mockDir = path.join(dir, name);
      await mkdir(mockDir);
      if (cached) {
        await writeFile(path.join(mockDir, "cached"), "");
      }
      const result = spawnSync(
        "bash",
        [scriptPath, "x86_64-unknown-linux-musl"],
        {
          encoding: "utf-8",
          env: {
            ...process.env,
            MOCK_DIR: mockDir,
            MOCK_FAIL_PULLS: String(failPulls),
            PATH: `${bin}:${process.env.PATH ?? ""}`,
          },
        }
      );
      const rawCalls = await readFile(path.join(mockDir, "calls"), "utf-8");
      const calls = rawCalls.trim().split("\n");
      return { calls, result };
    };

    try {
      await mkdir(bin);
      await writeFile(path.join(bin, "docker"), MOCK_DOCKER);
      await writeFile(path.join(bin, "sleep"), MOCK_SLEEP);
      await chmod(path.join(bin, "docker"), 0o755);
      await chmod(path.join(bin, "sleep"), 0o755);

      const retried = await runCase("retried", { failPulls: 2 });
      assert.equal(retried.result.status, 0, retried.result.stderr);
      assert.deepEqual(retried.calls, [
        "image",
        "pull",
        "sleep 10",
        "pull",
        "sleep 20",
        "pull",
        "run",
      ]);

      const cached = await runCase("cached", { cached: true });
      assert.equal(cached.result.status, 0, cached.result.stderr);
      assert.deepEqual(cached.calls, ["image", "run"]);

      const exhausted = await runCase("exhausted", { failPulls: 3 });
      assert.notEqual(exhausted.result.status, 0);
      assert.deepEqual(exhausted.calls, [
        "image",
        "pull",
        "sleep 10",
        "pull",
        "sleep 20",
        "pull",
      ]);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  }
);
