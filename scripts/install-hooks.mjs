/**
 * install-hooks.mjs - activates the repository's Git commit and push hooks.
 *
 * Purpose
 *   Points Git at the versioned hook folder `.githooks` (git config core.hooksPath) so that
 *   `.githooks/pre-commit` runs before every commit and `.githooks/pre-push` protects private history.
 *   The commit hook runs `scripts/update-version.mjs`,
 *   which updates the application version in `src/version.ts` and stages it, so every commit
 *   carries a unique version (format <major>.<minor>.<YYYYMMDD><counter>, see DEVELOPER.md).
 *
 * Usage
 *   Run once per clone from the repository root:
 *     npm run hooks:install
 *   (equivalent to: node scripts/install-hooks.mjs)
 *
 * Behaviour
 *   - Idempotent: running it again changes nothing if `.githooks` is already configured.
 *   - Safe: if core.hooksPath already points to a different folder (for example another hook
 *     manager), the script stops with an error instead of overwriting that setting.
 *   - The setting is written to the local repository config only (--local), never globally.
 *
 * AUTHOR        Andreas Lucas
 * OWNER         Andreas Lucas
 * CREATED       2026-11-02
 * LASTMODIFIED  2026-11-11
 * REQUIREMENTS  Node.js 24 or later; Git on PATH; run from the repository root
 *               (paths are relative to the current working directory).
 */
import { execFileSync } from "node:child_process";
import { chmodSync } from "node:fs";

// Read an existing core.hooksPath. `git config --get-regexp` exits with status 1 when the key is
// not set; that is the normal case for a fresh clone and is therefore not treated as an error.
try {
  const existing = execFileSync("git", ["config", "--get-regexp", "^core\\.hooksPath$"], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  }).trim().replace(/^core\.hookspath\s+/i, "");
  // Never replace a hook path configured by someone else.
  if (existing && existing !== ".githooks") throw new Error(`Refusing to overwrite the existing hook path: ${existing}`);
} catch (error) {
  if (error.status !== 1) throw error;
}
// Git only runs hooks that are executable (relevant on Linux/macOS; no effect on Windows).
for (const hook of ["pre-commit", "pre-push"]) chmodSync(`.githooks/${hook}`, 0o755);
execFileSync("git", ["config", "--local", "core.hooksPath", ".githooks"], { stdio: "inherit" });
console.log("Git hooks enabled: .githooks/pre-commit, .githooks/pre-push");
