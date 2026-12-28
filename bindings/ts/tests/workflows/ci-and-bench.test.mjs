import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { parse } from "yaml";

const repoRoot = fileURLToPath(new URL("../../../../", import.meta.url));

const yamlFiles = async (dir) => {
  const entries = await readdir(dir, { withFileTypes: true });
  const nested = await Promise.all(
    entries.map((entry) => {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        return yamlFiles(full);
      }
      if (entry.name.endsWith(".yml") || entry.name.endsWith(".yaml")) {
        return [full];
      }
      return [];
    })
  );
  return nested.flat();
};

test("all third-party GitHub Actions are pinned to 40-character commit SHAs", async () => {
  const groups = await Promise.all([
    yamlFiles(path.join(repoRoot, ".github/workflows")),
    yamlFiles(path.join(repoRoot, ".github/actions")),
  ]);
  const files = groups.flat();
  assert.ok(files.length > 0);

  const docs = await Promise.all(
    files.map(async (file) => ({
      doc: parse(await readFile(file, "utf-8")),
      file,
    }))
  );

  for (const { doc, file } of docs) {
    const stepLists = [
      ...(doc.runs?.steps ? [doc.runs.steps] : []),
      ...Object.values(doc.jobs ?? {}).map((job) => job.steps ?? []),
    ];
    for (const steps of stepLists) {
      for (const step of steps) {
        if (typeof step.uses !== "string" || step.uses.startsWith("./")) {
          continue;
        }
        assert.match(
          step.uses,
          /@[0-9a-f]{40}$/u,
          `${path.relative(repoRoot, file)}: ${step.uses}`
        );
      }
    }
  }
});

test("CI gate job covers every verification job in ci.yml", async () => {
  const ci = parse(
    await readFile(path.join(repoRoot, ".github/workflows/ci.yml"), "utf-8")
  );
  const workerJobs = Object.keys(ci.jobs).filter(
    (name) => name !== "ci" && name !== "prune-caches"
  );
  assert.deepEqual([...ci.jobs.ci.needs].toSorted(), workerJobs.toSorted());
  assert.equal(ci.concurrency["cancel-in-progress"], true);
  assert.match(ci.concurrency.group, /chore: prepare v/u);
  assert.match(ci.concurrency.group, /ci-release-/u);
  for (const [name, job] of Object.entries(ci.jobs)) {
    assert.notEqual(
      job["runs-on"],
      "macos-26",
      `ci job ${name} must not block CI on starved macos-26 arm64 runners`
    );
  }
});

test("Bench workflow keeps self-hosted bench job read-only and comments on ubuntu-latest", async () => {
  const bench = parse(
    await readFile(path.join(repoRoot, ".github/workflows/bench.yml"), "utf-8")
  );
  assert.deepEqual(bench.jobs.bench.permissions, { contents: "read" });
  assert.equal(bench.jobs.comment["runs-on"], "ubuntu-latest");
  assert.equal(bench.jobs.comment.permissions["pull-requests"], "write");
  assert.deepEqual(bench.jobs.comment.needs, ["start-runner", "bench"]);
});

test("setup actions skip caches of paths outside the workspace on self-hosted runners", async () => {
  const [bun, node] = await Promise.all(
    ["setup-bun", "setup-node"].map(async (name) =>
      parse(
        await readFile(
          path.join(repoRoot, `.github/actions/${name}/action.yml`),
          "utf-8"
        )
      )
    )
  );
  const setupBun = bun.runs.steps.find(({ uses }) =>
    uses?.startsWith("oven-sh/setup-bun@")
  );
  assert.equal(setupBun?.with?.["no-cache"], true);

  const cacheSteps = node.runs.steps.filter(({ uses }) =>
    /^actions\/cache\/(?:restore|save)@/u.test(uses ?? "")
  );
  assert.equal(cacheSteps.length, 2);
  for (const step of cacheSteps) {
    assert.match(
      step.if ?? "",
      /runner\.environment != 'self-hosted'/u,
      step.uses
    );
  }
});

const readSetupBun = async () =>
  parse(
    await readFile(
      path.join(repoRoot, ".github/actions/setup-bun/action.yml"),
      "utf-8"
    )
  );

const readPins = async () =>
  JSON.parse(await readFile(path.join(repoRoot, "bench/pins.json"), "utf-8"));

test("setup-bun installs the Bun version pinned for the bench host", async () => {
  const [action, pins] = await Promise.all([readSetupBun(), readPins()]);
  const setupBun = action.runs.steps.find(({ uses }) =>
    uses?.startsWith("oven-sh/setup-bun@")
  );
  assert.equal(setupBun?.with?.["bun-version"], pins.bun);
});

test("bench host cloud-init installs unzip", async () => {
  const cloudInit = await readFile(
    path.join(repoRoot, "infra/bench/cloud-init.yaml"),
    "utf-8"
  );
  assert.match(cloudInit, /apt-get install -y [^\n]*\bunzip\b/u);
});

const FAKE_CURL = `#!/bin/bash
set -euo pipefail
printf '%s\\n' "\${@: -1}" >> "$FAKE_DIR/curl-calls"
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then cp "$FAKE_DIR/bun.zip" "$2"; fi
  shift
done
`;

const BUN_ARCH = { arm64: "aarch64", x64: "x64" }[process.arch];

const linkTools = (bin, tools) =>
  Promise.all(
    tools.map((tool) =>
      symlink(
        execFileSync("bash", ["-c", `command -v ${tool}`], {
          encoding: "utf-8",
        }).trim(),
        path.join(bin, tool)
      )
    )
  );

const preinstallFixture = async () => {
  const action = await readSetupBun();
  const step = action.runs.steps.find(
    ({ if: condition, run }) =>
      run !== undefined && /runner\.os == 'Linux'/u.test(condition ?? "")
  );
  assert.ok(step, "setup-bun has no Linux pre-install step");
  assert.equal(step.shell, "bash");
  const setupBunIndex = action.runs.steps.findIndex(({ uses }) =>
    uses?.startsWith("oven-sh/setup-bun@")
  );
  assert.ok(action.runs.steps.indexOf(step) < setupBunIndex);

  const pins = await readPins();
  const dir = await mkdtemp(path.join(tmpdir(), "setup-bun-"));
  const bin = path.join(dir, "bin");
  const home = path.join(dir, "home");
  const workspace = path.join(dir, "workspace");
  const staging = path.join(dir, "staging", `bun-linux-${BUN_ARCH}`);
  await Promise.all([
    mkdir(bin),
    mkdir(home),
    mkdir(path.join(workspace, "bench"), { recursive: true }),
    mkdir(staging, { recursive: true }),
  ]);
  await writeFile(path.join(staging, "bun"), `#!/bin/sh\necho ${pins.bun}\n`);
  execFileSync(
    "python3",
    ["-I", "-m", "zipfile", "-c", path.join(dir, "bun.zip"), staging],
    { cwd: path.dirname(staging) }
  );
  const zipSha = createHash("sha256")
    .update(await readFile(path.join(dir, "bun.zip")))
    .digest("hex");
  await writeFile(path.join(bin, "curl"), FAKE_CURL);
  await chmod(path.join(bin, "curl"), 0o755);
  await linkTools(bin, [
    "bash",
    "cp",
    "install",
    "jq",
    "mktemp",
    "python3",
    "rm",
    "sha256sum",
    "uname",
  ]);

  const run = (sha256) =>
    writeFile(
      path.join(workspace, "bench/pins.json"),
      JSON.stringify({ ...pins, bun_sha256: { [BUN_ARCH]: sha256 } })
    ).then(() =>
      spawnSync(path.join(bin, "bash"), ["-eo", "pipefail", "-c", step.run], {
        cwd: workspace,
        encoding: "utf-8",
        env: { FAKE_DIR: dir, HOME: home, PATH: bin },
      })
    );
  const curlCalls = async () => {
    if (!existsSync(path.join(dir, "curl-calls"))) {
      return [];
    }
    const calls = await readFile(path.join(dir, "curl-calls"), "utf-8");
    return calls.trim().split("\n");
  };
  return {
    curlCalls,
    dir,
    installed: path.join(home, ".bun/bin/bun"),
    pins,
    run,
    zipSha,
  };
};

test(
  "setup-bun Linux pre-install installs pinned Bun without unzip",
  { skip: process.platform !== "linux" },
  async () => {
    const { curlCalls, dir, installed, pins, run, zipSha } =
      await preinstallFixture();
    try {
      const first = await run(zipSha);
      assert.equal(first.status, 0, first.stderr);
      assert.equal(
        execFileSync(installed, ["--version"], { encoding: "utf-8" }).trim(),
        pins.bun
      );
      assert.deepEqual(await curlCalls(), [
        `https://github.com/oven-sh/bun/releases/download/bun-v${pins.bun}/bun-linux-${BUN_ARCH}.zip`,
      ]);

      const second = await run(zipSha);
      assert.equal(second.status, 0, second.stderr);
      const calls = await curlCalls();
      assert.equal(calls.length, 1);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  }
);

test(
  "setup-bun Linux pre-install rejects a Bun zip with the wrong SHA-256",
  { skip: process.platform !== "linux" },
  async () => {
    const { dir, installed, run } = await preinstallFixture();
    try {
      const result = await run("0".repeat(64));
      assert.notEqual(result.status, 0);
      assert.equal(existsSync(installed), false);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  }
);

test("publish and bindings-native match ci rust-cache env and package-typescript step order", async () => {
  const [ci, publish, bindingsNative] = await Promise.all([
    readFile(path.join(repoRoot, ".github/workflows/ci.yml"), "utf-8").then(
      parse
    ),
    readFile(
      path.join(repoRoot, ".github/workflows/publish.yml"),
      "utf-8"
    ).then(parse),
    readFile(
      path.join(repoRoot, ".github/workflows/bindings-native.yml"),
      "utf-8"
    ).then(parse),
  ]);
  assert.equal(
    publish.env.CARGO_PROFILE_DEV_DEBUG,
    ci.env.CARGO_PROFILE_DEV_DEBUG
  );
  assert.equal(
    bindingsNative.env.CARGO_PROFILE_DEV_DEBUG,
    ci.env.CARGO_PROFILE_DEV_DEBUG
  );
  for (const steps of [
    ci.jobs["ts-bindings"].steps,
    publish.jobs["package-typescript"].steps,
  ]) {
    const nodeIdx = steps.findIndex(
      ({ uses }) => uses === "./.github/actions/setup-node"
    );
    const rustIdx = steps.findIndex(
      ({ uses }) => uses === "./.github/actions/setup-rust"
    );
    assert.ok(nodeIdx !== -1 && rustIdx !== -1 && nodeIdx < rustIdx);
  }
});

test("jobs that run the Bun scripts set up Bun and their dependencies first", async () => {
  const runsBunScripts =
    /\bbun (?:test|scripts\/)|pnpm (?:test|typecheck):scripts|check-targets\.sh package-check|publish-crates\.sh/u;
  const files = await yamlFiles(path.join(repoRoot, ".github/workflows"));
  const docs = await Promise.all(
    files.map(async (file) => ({
      doc: parse(await readFile(file, "utf-8")),
      file,
    }))
  );
  let checked = 0;
  for (const { doc, file } of docs) {
    for (const [name, job] of Object.entries(doc.jobs ?? {})) {
      const steps = job.steps ?? [];
      const setup = steps.findIndex(
        ({ uses }) => uses === "./.github/actions/setup-bun"
      );
      const setupStep = setup === -1 ? undefined : steps[setup];
      const bunAlwaysInstalls =
        setupStep?.with?.install === undefined ||
        setupStep.with.install === "true" ||
        setupStep.with.install === true;
      const nodeInstall = steps.findIndex(
        ({ uses, with: inputs }) =>
          uses === "./.github/actions/setup-node" &&
          inputs?.install !== "false" &&
          inputs?.install !== false
      );
      for (const [index, step] of steps.entries()) {
        if (typeof step.run === "string" && runsBunScripts.test(step.run)) {
          checked += 1;
          assert.ok(
            setup !== -1 && setup < index,
            `${path.relative(repoRoot, file)}: job ${name} runs Bun scripts without ./.github/actions/setup-bun first`
          );
          assert.ok(
            bunAlwaysInstalls || (nodeInstall !== -1 && nodeInstall < index),
            `${path.relative(repoRoot, file)}: job ${name} skips setup-bun install without a preceding ./.github/actions/setup-node`
          );
        }
      }
    }
  }
  assert.ok(checked > 0);
});

const OLD_HEAD = "a".repeat(40);
const NEW_HEAD = "b".repeat(40);
const comparisonFor = (sha) =>
  `<!-- bench-comment -->\n## Benchmark comparison\n\n- Head: \`${sha.slice(0, 12)}\`\n`;

const FAKE_GH = `#!/usr/bin/env bash
set -euo pipefail
case "$2" in
  --method) printf '%s\\n' "$3" > "$FAKE_DIR/method"; cp "\${6#body=@}" "$FAKE_DIR/posted.md" ;;
  */pulls/*) printf '%s\\n' "$FAKE_HEAD_SHA" ;;
  */comments) cat "$FAKE_DIR/comments.json" ;;
esac
`;

const runCommentStep = async ({
  benchResult,
  comments,
  existingBody,
  headSha,
}) => {
  const bench = parse(
    await readFile(path.join(repoRoot, ".github/workflows/bench.yml"), "utf-8")
  );
  const step = bench.jobs.comment.steps.find(
    ({ name }) => name === "Upsert sticky comment"
  );
  const dir = await mkdtemp(path.join(tmpdir(), "bench-comment-"));
  try {
    await writeFile(path.join(dir, "gh"), FAKE_GH);
    await chmod(path.join(dir, "gh"), 0o755);
    const existingComments =
      comments ??
      (existingBody === undefined
        ? []
        : [
            {
              body: existingBody,
              id: 7,
              user: { login: "github-actions[bot]" },
            },
          ]);
    await writeFile(
      path.join(dir, "comments.json"),
      JSON.stringify(existingComments)
    );
    await writeFile(path.join(dir, "comparison.md"), comparisonFor(OLD_HEAD));
    execFileSync("bash", ["-c", step.run], {
      env: {
        ...process.env,
        ARTIFACT_DIR: dir,
        BENCH_RESULT: benchResult,
        EXPECTED_HEAD_SHA: OLD_HEAD,
        FAKE_DIR: dir,
        FAKE_HEAD_SHA: headSha,
        GITHUB_REPOSITORY: "owner/repo",
        PATH: `${dir}:${process.env.PATH}`,
        PR_NUMBER: "1",
        RUN_URL: "https://example.test/run",
        START_RESULT: "success",
        TARGET: path.join(dir, "target.md"),
      },
      stdio: ["ignore", "ignore", "ignore"],
    });
    if (!existsSync(path.join(dir, "method"))) {
      return;
    }
    const method = await readFile(path.join(dir, "method"), "utf-8");
    return {
      body: await readFile(path.join(dir, "posted.md"), "utf-8"),
      method: method.trim(),
    };
  } finally {
    await rm(dir, { force: true, recursive: true });
  }
};

test("Bench comment posts the comparison when the PR head did not move", async () => {
  const posted = await runCommentStep({
    benchResult: "success",
    headSha: OLD_HEAD,
  });
  assert.deepEqual(posted, {
    body: comparisonFor(OLD_HEAD),
    method: "POST",
  });
});

test("Bench comment warns when the PR head moved during the run", async () => {
  const posted = await runCommentStep({
    benchResult: "failure",
    existingBody: comparisonFor("c".repeat(40)),
    headSha: NEW_HEAD,
  });
  assert.equal(posted?.method, "PATCH");
  assert.match(
    posted.body,
    /^<!-- bench-comment -->\n<!-- bench-status-start -->\n> \[!WARNING\]\n/u
  );
  assert.match(posted.body, /`aaaaaaaaaaaa` \(\[failure\]/u);
  assert.match(posted.body, /moved to `bbbbbbbbbbbb`/u);
  assert.match(posted.body, /- Head: `cccccccccccc`/u);
});

test("Bench comment keeps a stale run's comparison below its warning", async () => {
  const posted = await runCommentStep({
    benchResult: "success",
    headSha: NEW_HEAD,
  });
  assert.equal(posted?.body.match(/<!-- bench-comment -->/gu)?.length, 1);
  assert.match(posted.body, /comparison below is from that run/u);
  assert.match(posted.body, /- Head: `aaaaaaaaaaaa`/u);
});

test("Bench comment never replaces a comparison of the current head", async () => {
  const posted = await runCommentStep({
    benchResult: "success",
    existingBody: comparisonFor(NEW_HEAD),
    headSha: NEW_HEAD,
  });
  assert.equal(posted, undefined);
});

test("Bench comment ignores non-bot comments containing the marker", async () => {
  const posted = await runCommentStep({
    benchResult: "failure",
    comments: [
      {
        body: comparisonFor(NEW_HEAD),
        id: 99,
        user: { login: "someone-else" },
      },
    ],
    headSha: NEW_HEAD,
  });
  assert.equal(posted?.method, "POST");
  assert.match(posted.body, /moved to `bbbbbbbbbbbb`/u);
});
