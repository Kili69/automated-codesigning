import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, copyFileSync, readFileSync, writeFileSync, rmSync, chmodSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applicationVersionForBranch, currentBranch, nextVersion } from "../scripts/update-version.mjs";

const bash = process.platform === "win32"
  ? join(execFileSync("git", ["--exec-path"], { encoding: "utf8" }).trim(), "..", "..", "..", "bin", "bash.exe")
  : "bash";

test("daily application version increments, resets, preserves major/minor and rejects invalid input", () => {
  const day = new Date(2026, 10, 2, 12);
  assert.equal(nextVersion("0.1.2026110201", undefined, day), "0.1.2026110201");
  assert.equal(nextVersion("0.1.2026110201", "0.1.2026110201", day), "0.1.2026110202");
  assert.equal(nextVersion("0.1.2026110201", "0.1.2026110199", day), "0.1.2026110201");
  assert.equal(nextVersion("1.2.2026110201", "0.1.2026110299", day), "1.2.20261102100");
  assert.throws(() => nextVersion("0.1.2026023001", undefined, day));
  assert.throws(() => nextVersion("0.1.2026110200", undefined, day));
  assert.throws(() => nextVersion("0.1.2026110201", "0.1.2026110301", day));
});

test("build versions retain the daily counter and add safe suffixes only outside main", () => {
  const version = "1.0.2026120401";
  assert.equal(applicationVersionForBranch(version, "main"), version);
  assert.equal(applicationVersionForBranch(version, "dev"), `${version}-dev`);
  assert.equal(applicationVersionForBranch(version, "feature/worker-ui"), `${version}-feature-worker-ui`);
  const longBranch = "feature/" + "a".repeat(200);
  const shortened = applicationVersionForBranch(version, longBranch);
  assert.equal(shortened.length, 128);
  assert.match(shortened, /^[A-Za-z0-9_.-]+$/);
  assert.notEqual(shortened, applicationVersionForBranch(version, longBranch + "b"));
  assert.throws(() => applicationVersionForBranch(version, ""));
  assert.throws(() => applicationVersionForBranch("1.0.2026023001", "dev"));
});

test("CI uses the actual PR source branch, while source archives require explicit branch metadata", () => {
  assert.equal(currentBranch({ env: { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request",
    GITHUB_HEAD_REF: "dev", GITHUB_REF_NAME: "17/merge" } }), "dev");
  assert.equal(currentBranch({ env: { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push",
    GITHUB_REF_TYPE: "branch", GITHUB_REF_NAME: "main" } }), "main");
  assert.equal(currentBranch({ env: { APPLICATION_VERSION_BRANCH: "release/preview" } }), "release/preview");
  assert.throws(() => currentBranch({ cwd: tmpdir(), env: {} }), /APPLICATION_VERSION_BRANCH/);
  assert.throws(() => currentBranch({ env: { APPLICATION_VERSION_BRANCH: "" } }), /must not be empty/);
});

test("main policy posts a head status only after verifying actual open PR metadata", () => {
  const workflow = readFileSync(new URL("../.github/workflows/main-policy.yml", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const script = workflow.split("        run: |\n")[1].replace(/^ {10}/gm, "");
  const stub = `gh() {
    if [ "$2" = "--method" ]; then
      printf 'POSTED %s\\n' "$*"
    elif [[ "$2" = *"/check-runs?"* ]]; then
      printf '%s\\n' "$POLICY_CI_URL"
    elif [ "$POLICY_API_FAILURE" = "true" ]; then
      echo "Fixture API read failure" >&2
      return 1
    else
      printf '%s\\n' "$POLICY_METADATA"
    fi
  }`;
  for (const [state, base, head, repo, expected] of [
    ["open", "main", "dev", "example/project", "success"],
    ["open", "main", "feature/ui", "example/project", "failure"],
    ["open", "main", "dev", "example/fork", "failure"],
    ["open", "dev", "dev", "example/project", "failure"],
    ["closed", "main", "dev", "example/project", "failure"],
    ["open", "main", "dev", "-", "failure"],
  ]) {
    const result = spawnSync(bash, ["-e", "-o", "pipefail", "-c", `${stub}\n${script}`], {
      encoding: "utf8", env: { ...process.env, GH_REPO: "example/project", PR_NUMBER: "1", GITHUB_EVENT_NAME: "pull_request_target",
        GITHUB_SERVER_URL: "https://github.com", GITHUB_REPOSITORY: "example/project", GITHUB_RUN_ID: "1",
        POLICY_API_FAILURE: "false", POLICY_METADATA: [state, base, head, repo, "a".repeat(40)].join("\t") },
    });
    assert.ifError(result.error);
    assert.equal(result.status, expected === "success" ? 0 : 1, result.stderr);
    assert.match(result.stdout, new RegExp(`state=${expected}`));
    assert.match(result.stdout, /statuses\/a{40}/, "the policy must report against the PR head, not its target commit");
  }
  const failed = spawnSync(bash, ["-e", "-o", "pipefail", "-c", `${stub}\n${script}`], {
    encoding: "utf8", env: { ...process.env, GH_REPO: "example/project", PR_NUMBER: "1", POLICY_API_FAILURE: "true" },
  });
  assert.ifError(failed.error);
  assert.notEqual(failed.status, 0);
  assert.doesNotMatch(failed.stdout, /POSTED/);
  assert.match(failed.stderr, /Fixture API read failure/);
  for (const ciUrl of ["", "https://github.com/example/project/actions/runs/1"]) {
    const manual = spawnSync(bash, ["-e", "-o", "pipefail", "-c", `${stub}\n${script}`], {
      encoding: "utf8", env: { ...process.env, GH_REPO: "example/project", PR_NUMBER: "1",
        GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_SERVER_URL: "https://github.com",
        GITHUB_REPOSITORY: "example/project", GITHUB_RUN_ID: "2", POLICY_API_FAILURE: "false",
        POLICY_METADATA: ["open", "main", "dev", "example/project", "a".repeat(40)].join("\t"), POLICY_CI_URL: ciUrl },
    });
    assert.ifError(manual.error);
    assert.equal(manual.status, ciUrl ? 0 : 1, manual.stderr);
    if (ciUrl) assert.match(manual.stdout, /context=test -f state=success/);
    else {
      assert.doesNotMatch(manual.stdout, /context=test/);
      assert.match(manual.stdout, /Run CI successfully/);
    }
  }
});

test("release publication preserves existing assets and rejects mismatched tags, incomplete releases and API failures", () => {
  const workflow = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const script = workflow.split("        run: |\n").at(-1).replace(/^ {10}/gm, "");
  const folder = mkdtempSync(join(tmpdir(), "codesigning-release-"));
  const archive = join(folder, "installation.zip");
  writeFileSync(archive, "synthetic release fixture");
  const stub = `gh() {
    if [ "$1" = "release" ]; then
      printf 'MUTATION %s\\n' "$*"
    elif [[ "$*" = *"matching-refs"* ]]; then
      printf '%s\\n' "$FIXTURE_TAG"
    elif [[ "$*" = *"/commits/"* ]]; then
      printf '%s\\n' "$FIXTURE_SHA"
    elif [[ "$*" = *"/releases?"* ]]; then
      if [ "$FIXTURE_API_FAILURE" = "true" ]; then return 1; fi
      printf '%s\\n' "$FIXTURE_RELEASE"
    elif [[ "$*" = *"/git/ref/heads/main"* ]]; then
      printf '%s\\n' "$FIXTURE_SHA"
    else
      echo "Unexpected release API request" >&2
      return 1
    fi
  }`;
  try {
    for (const [tag, sha, release, failure, expected, publishes] of [
      ["", "a".repeat(40), "", "false", 0, true],
      ["refs/tags/v1.0.2026120405", "a".repeat(40), "false\t1", "false", 0, false],
      ["refs/tags/v1.0.2026120405", "b".repeat(40), "", "false", 1, false],
      ["refs/tags/v1.0.2026120405", "a".repeat(40), "true\t1", "false", 1, false],
      ["refs/tags/v1.0.2026120405", "a".repeat(40), "false\t0", "false", 1, false],
      ["", "a".repeat(40), "", "true", 1, false],
    ]) {
      const result = spawnSync(bash, ["-e", "-o", "pipefail", "-c", `${stub}\n${script}`], {
        encoding: "utf8", env: { ...process.env, GH_REPO: "example/project", GITHUB_SHA: "a".repeat(40),
          RELEASE_VERSION: "1.0.2026120405", RELEASE_FILE: archive.replaceAll("\\", "/"),
          FIXTURE_TAG: tag, FIXTURE_SHA: sha, FIXTURE_RELEASE: release, FIXTURE_API_FAILURE: failure },
      });
      assert.ifError(result.error);
      assert.equal(result.status, expected, result.stderr + result.stdout);
      if (publishes) {
        assert.match(result.stdout, /release create v1\.0\.2026120405 .*--target a{40} .*--draft/);
        assert.match(result.stdout, /release edit v1\.0\.2026120405 --draft=false --latest=true/);
      } else assert.doesNotMatch(result.stdout, /MUTATION/);
    }
  } finally { rmSync(folder, { recursive: true, force: true }); }
});

test("pre-push blocks old private ancestry and internal refs without replacing the local-only branch guard", () => {
  const root = mkdtempSync(join(tmpdir(), "codesigning-push-"));
  const remote = mkdtempSync(join(tmpdir(), "codesigning-remote-"));
  const git = (...args) => execFileSync("git", ["-c", "user.name=Hook Test", "-c", "user.email=hook-test@example.invalid",
    "-c", "commit.gpgsign=false", ...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  try {
    git("init", "--initial-branch=private-history");
    git("commit", "--allow-empty", "-m", "Private history");
    git("config", "codesigning.privateHistoryRoot", git("rev-parse", "HEAD"));
    git("checkout", "--orphan", "main");
    mkdirSync(join(root, ".githooks"));
    mkdirSync(join(root, "scripts"));
    copyFileSync(new URL("../scripts/install-hooks.mjs", import.meta.url), join(root, "scripts/install-hooks.mjs"));
    copyFileSync(new URL("../.githooks/pre-push", import.meta.url), join(root, ".githooks/pre-push"));
    writeFileSync(join(root, ".githooks/pre-commit"), "#!/bin/sh\nexit 0\n");
    for (const hook of ["pre-commit", "pre-push"]) chmodSync(join(root, ".githooks", hook), 0o644);
    execFileSync(process.execPath, ["scripts/install-hooks.mjs"], { cwd: root, stdio: "pipe" });
    git("add", ".");
    git("commit", "-m", "Clean public root");
    git("init", "--bare", "--initial-branch=main", remote);
    git("remote", "add", "origin", remote);
    git("push", "origin", "main");
    assert.throws(() => git("push", "origin", "private-history:leaked-history"));
    git("update-ref", "refs/agents/test", "HEAD");
    assert.throws(() => git("push", "origin", "refs/agents/test:refs/heads/checkpoint"));
    git("branch", "local-only");
    git("config", "dfs.localOnlyBranch", "local-only");
    assert.throws(() => git("push", "origin", "local-only"));
    git("checkout", "-b", "dev");
    git("push", "origin", "dev");
    git("merge", "--allow-unrelated-histories", "--no-ff", "private-history", "-m", "Must stay private");
    assert.throws(() => git("push", "origin", "dev"), "merging old history into a new branch must not bypass the guard");
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(remote, { recursive: true, force: true });
  }
});

test("real pre-commit hook stages only the version, increments every commit and preserves unstaged edits", () => {
  const root = mkdtempSync(join(tmpdir(), "codesigning-hook-"));
  const git = (...args) => execFileSync("git", ["-c", "user.name=Hook Test", "-c", "user.email=hook-test@example.invalid", "-c", "commit.gpgsign=false", ...args],
    { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  try {
    for (const dir of ["src", "scripts", ".githooks"]) mkdirSync(join(root, dir));
    for (const name of ["scripts/update-version.mjs", "scripts/build-version.mjs", ".githooks/pre-commit"]) {
      copyFileSync(new URL(`../${name}`, import.meta.url), join(root, name));
    }
    chmodSync(join(root, ".githooks/pre-commit"), 0o755);
    git("init", "--initial-branch=main");
    writeFileSync(join(root, ".git/info/exclude"), "/dist/\n");
    git("config", "core.hooksPath", ".githooks");
    writeFileSync(join(root, "src/version.ts"), 'export const applicationVersion = "0.1.2026110201";\n');
    git("add", ".");
    git("commit", "-m", "First test commit");
    const first = readFileSync(join(root, "src/version.ts"), "utf8");
    git("commit", "--allow-empty", "-m", "Second test commit");
    const second = readFileSync(join(root, "src/version.ts"), "utf8");
    assert.notEqual(first, second);
    assert.match(first, /\d{8}01";/);
    assert.match(second, /\d{8}02";/);
    assert.equal(git("show", "HEAD:src/version.ts"), second.trim());
    writeFileSync(join(root, "unrelated.txt"), "not staged\n");
    git("commit", "--allow-empty", "-m", "Third test commit");
    assert.equal(git("status", "--porcelain"), "?? unrelated.txt");
    const reject = join(root, ".githooks/commit-msg");
    writeFileSync(reject, "#!/bin/sh\nexit 1\n");
    chmodSync(reject, 0o755);
    const previousHead = git("rev-parse", "HEAD");
    assert.throws(() => git("commit", "--allow-empty", "-m", "Rejected by commit-msg"));
    assert.equal(git("rev-parse", "HEAD"), previousHead);
    const stagedAfterFailure = git("show", ":src/version.ts");
    unlinkSync(reject);
    git("commit", "--allow-empty", "-m", "Retry after rejected commit");
    assert.equal(git("show", "HEAD:src/version.ts"), stagedAfterFailure, "retry must not consume another daily counter");
    mkdirSync(join(root, "dist/src"), { recursive: true });
    const build = branch => {
      const base = readFileSync(join(root, "src/version.ts"), "utf8");
      writeFileSync(join(root, "dist/src/version.js"), base);
      execFileSync(process.execPath, ["scripts/build-version.mjs"], {
        cwd: root, encoding: "utf8",
        env: { ...process.env, APPLICATION_VERSION_BRANCH: branch },
      });
      assert.equal(readFileSync(join(root, "src/version.ts"), "utf8"), base, "building must not dirty the source version");
      return readFileSync(join(root, "dist/src/version.js"), "utf8");
    };
    git("checkout", "-b", "dev");
    git("commit", "--allow-empty", "-m", "Development commit");
    assert.match(build("dev"), /-dev";/);
    git("checkout", "main");
    git("merge", "--no-ff", "dev", "-m", "Merge dev without running the local version hook");
    const merged = readFileSync(join(root, "src/version.ts"), "utf8");
    assert.equal(build("main"), merged, "a web-style merge must build a suffix-free main version without a follow-up source commit");
    const before = git("rev-parse", "HEAD");
    writeFileSync(join(root, "src/version.ts"), first);
    assert.throws(() => git("commit", "--allow-empty", "-m", "Must fail on unstaged version"));
    assert.equal(git("rev-parse", "HEAD"), before);
    assert.equal(readFileSync(join(root, "src/version.ts"), "utf8"), first);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
