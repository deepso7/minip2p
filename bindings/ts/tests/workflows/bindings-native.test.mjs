import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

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
  assert.match(muslScript, /docker image inspect "\$image"/u);
  assert.match(
    muslScript,
    /for attempt in 1 2 3; do[\s\S]*docker pull "\$image"/u
  );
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

test("weekly Windows setup keeps pnpm patches on LF line endings", () => {
  const normalizePatches = setupNode.runs.steps.find(
    ({ name }) => name === "Normalize pnpm patches on Windows"
  );

  assert.match(normalizePatches.if, /runner\.os == 'Windows'/u);
  assert.equal(normalizePatches.shell, "bash");
  assert.match(normalizePatches.run, /react-native\/patches\/\*\.patch/u);
});
