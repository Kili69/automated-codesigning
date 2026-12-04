/**
 * update-version.mjs - sets the application version for the next commit.
 *
 * Purpose
 *   Maintains `src/version.ts` (export const applicationVersion = "...") in the format
 *     <major>.<minor>.<YYYYMMDD><counter>      e.g. 1.0.2026111103
 *   major/minor are taken from the currently staged version and are never changed here; raise them
 *   by editing `src/version.ts` manually. Date and counter are generated: the counter starts at 01 on
 *   every new day and increases by one per commit on the same day (at least two digits, more if
 *   needed). The version is shown in the web app footer and used as the image tag by Update-Azure.ps1.
 *
 * Usage
 *   - Automatically: `.githooks/pre-commit` runs this script before every commit
 *     (activate once with `npm run hooks:install`).
 *   - Manually, e.g. before a deployment without a commit: `node scripts/update-version.mjs`
 *   - As a module: `nextVersion()` is exported for the unit tests (test/version.test.mjs).
 *
 * Behaviour
 *   - The counter is derived from the version in HEAD, not from the working copy, so a commit that
 *     is rejected later (e.g. by another hook) does not consume a counter value on retry.
 *   - The new version is written and staged (`git add src/version.ts`); nothing else is staged.
 *   - The script stops (and therefore blocks the commit) if `src/version.ts` has unstaged changes,
 *     if the file does not contain exactly one valid declaration, or if the system date is earlier
 *     than the date of the last committed version.
 *
 * AUTHOR        Andreas Lucas
 * OWNER         Andreas Lucas
 * CREATED       2026-11-02
 * LASTMODIFIED  2026-11-11
 * REQUIREMENTS  Node.js 24 or later; Git on PATH; must run inside the repository (it changes to the
 *               repository root itself).
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const versionPath = "src/version.ts";
// The whole file must consist of exactly this one declaration (optionally followed by a newline).
const declaration = /^export const applicationVersion = "(\d+\.\d+\.\d{8}\d{2,})";\r?\n?$/;

/**
 * Splits a version string into its parts and validates them.
 * Rejects leading zeros in major/minor, impossible calendar dates (e.g. 20260230) and counter 0.
 * @param {string} value Version such as "1.0.2026111103".
 * @returns {{ prefix: string, date: string, counter: bigint }} "major.minor", "YYYYMMDD" and the counter.
 */
function parse(value) {
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(\d{4})(\d{2})(\d{2})(\d{2,})$/.exec(value);
  if (!match) throw new Error(`Invalid application version: ${value}`);
  const [, major, minor, year, month, day, counter] = match;
  // Round-tripping through Date detects impossible dates such as February 30.
  const date = new Date(`${year}-${month}-${day}T12:00:00Z`);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== `${year}-${month}-${day}`
    || BigInt(counter) < 1n) throw new Error(`Invalid version date or counter: ${value}`);
  return { prefix: `${major}.${minor}`, date: `${year}${month}${day}`, counter: BigInt(counter) };
}

/**
 * Calculates the version for the next commit.
 * @param {string} current Staged version; only its major.minor is kept.
 * @param {string | undefined} previous Version in HEAD (undefined in a new repository).
 * @param {Date} [now] Current time; the local calendar date is used.
 * @returns {string} major.minor.<today><counter>; counter = HEAD counter + 1 on the same day, otherwise 01.
 */
export function nextVersion(current, previous, now = new Date()) {
  const selected = parse(current);
  const head = previous === undefined ? undefined : parse(previous);
  const today = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(now.getDate()).padStart(2, "0")}`;
  // A clock behind the last commit would produce a version that sorts before the previous one.
  if (head && head.date > today) throw new Error("System date is earlier than the date of the last version.");
  const counter = head?.date === today ? head.counter + 1n : 1n;
  return `${selected.prefix}.${today}${String(counter).padStart(2, "0")}`;
}

export function applicationVersionForBranch(version, branch) {
  parse(version);
  if (typeof branch !== "string" || !branch.trim()) throw new Error("A source branch is required for the application version.");
  if (version.length > 128) throw new Error("Application version exceeds the Docker image tag limit.");
  if (branch === "main") return version;
  const maximum = 128 - version.length - 1;
  if (maximum < 10) throw new Error("Application version leaves no room for a branch suffix.");
  let suffix = branch.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "");
  if (!suffix || suffix.length > maximum) {
    const hash = createHash("sha256").update(branch).digest("hex").slice(0, 8);
    suffix = `${(suffix || "branch").slice(0, maximum - 9).replace(/[.-]+$/g, "")}-${hash}`;
  }
  return `${version}-${suffix}`;
}

export function currentBranch({ cwd = process.cwd(), env = process.env } = {}) {
  if (env.APPLICATION_VERSION_BRANCH !== undefined) {
    if (!env.APPLICATION_VERSION_BRANCH.trim()) throw new Error("APPLICATION_VERSION_BRANCH must not be empty.");
    return env.APPLICATION_VERSION_BRANCH;
  }
  if (env.GITHUB_ACTIONS === "true") {
    if (env.GITHUB_HEAD_REF && env.GITHUB_EVENT_NAME?.startsWith("pull_request")) return env.GITHUB_HEAD_REF;
    if (env.GITHUB_REF_TYPE === "branch" && env.GITHUB_REF_NAME) return env.GITHUB_REF_NAME;
  }
  const result = spawnSync("git", ["symbolic-ref", "--quiet", "--short", "HEAD"], {
    cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.status === 0 && result.stdout.trim()) return result.stdout.trim();
  throw new Error("Cannot determine the source branch (detached HEAD or source archive). Set APPLICATION_VERSION_BRANCH explicitly.");
}

/** Runs a git command and returns its trimmed standard output; throws on a non-zero exit code. */
function git(...args) {
  return execFileSync("git", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

/** Extracts and validates the version from the content of src/version.ts. */
function readVersion(source) {
  const match = declaration.exec(source);
  if (!match) throw new Error(`${versionPath} must contain exactly one applicationVersion declaration.`);
  parse(match[1]);
  return match[1];
}

/** Determines the next version from the staged file and HEAD, writes it and stages it. */
function update() {
  // Hooks may run from a subdirectory; all paths below are relative to the repository root.
  const root = git("rev-parse", "--show-toplevel");
  process.chdir(root);
  const working = readFileSync(versionPath, "utf8");
  let staged;
  if (git("ls-files", "--", versionPath)) {
    // Read the index version (":path"). Unstaged edits would otherwise be committed silently with the new version.
    staged = git("show", `:${versionPath}`);
    if (staged !== working.trim()) throw new Error("The version file has unstaged changes. Stage it completely first.");
  } else {
    staged = working;
  }
  // status 1 means "no HEAD yet" (first commit); anything else is a real error.
  const head = spawnSync("git", ["rev-parse", "--verify", "--quiet", "HEAD"], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
  if (head.error) throw head.error;
  if (head.status !== 0 && head.status !== 1) throw new Error(head.stderr || "HEAD could not be read.");
  const hasHead = head.status === 0;
  const previous = hasHead && git("ls-tree", "--name-only", "HEAD", "--", versionPath)
    ? readVersion(git("show", `HEAD:${versionPath}`)) : undefined;
  const version = nextVersion(readVersion(staged), previous);
  const buildVersion = applicationVersionForBranch(version, currentBranch());
  writeFileSync(versionPath, `export const applicationVersion = "${version}";\n`);
  git("add", "--", versionPath);
  console.log(`Application version: ${buildVersion}`);
}

// Only run when executed directly (node scripts/update-version.mjs), not when imported by tests.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { update(); }
  catch (error) {
    console.error("Version update failed:", error instanceof Error ? error.message : error);
    // A non-zero exit code makes the pre-commit hook abort the commit.
    process.exitCode = 1;
  }
}
