/**
 * build-package.mjs - creates the installation package `installationpackage/`.
 *
 * Purpose
 *   Collects everything that scripts/install-codesigning.ps1 and scripts/Update-Azure.ps1 need for an
 *   installation or a live update into one self-contained folder, with the application already built.
 *   Install and update are then always run from this folder:
 *     installationpackage\scripts\install-codesigning.ps1 ...
 *     installationpackage\scripts\Update-Azure.ps1 ...
 *
 * Content
 *   scripts/      install-codesigning.ps1, Update-Azure.ps1, Setup-Email.ps1 and shared helpers
 *   infra/        Bicep templates (*.bicep only; generated JSON is not copied)
 *   worker/       Dockerfiles, analysis runner, Semgrep rules, Gitleaks config, signing script
 *   dist/src/     compiled application (web app, analysis worker, signing service)
 *   dist/public/  browser bundle and logo
 *   dist/test/verify-authenticode.js, test/authenticode.test.ps1
 *                 validation assets for the signer image build (removed from all other contexts)
 *   public/       static files served by the web app
 *   artifacts/web.zip      deployable web app including production dependencies for Linux x64
 *   package.json, package-lock.json, .dockerignore, LICENSE, NOTICE
 *   package-manifest.json   version, source commit, creation time and SHA-256 of every file
 *
 * Usage
 *   npm run package                       build, then create the package
 *   node scripts/build-package.mjs --skip-build
 *                                         only copy (used by .githooks/pre-commit after npm test,
 *                                         which already built dist/)
 *   node scripts/build-package.mjs --out <dir>
 *                                         write to another folder (used by the tests)
 *
 * Behaviour
 *   The target folder is deleted and recreated, so the package never contains stale files. The
 *   package is not part of the Git repository (.gitignore); every clone creates it with its first
 *   commit or with `npm run package`. The manifest lets Install/Update detect package mode and
 *   verify that no file was changed after packaging.
 *
 * AUTHOR        Andreas Lucas
 * OWNER         Andreas Lucas
 * CREATED       2026-11-11
 * LASTMODIFIED  2026-11-11
 * REQUIREMENTS  Node.js 24 or later; npm; Git (optional, for the source commit in the manifest);
 *               run inside the repository.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { zipSync } from "fflate";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const outIndex = args.indexOf("--out");
const target = resolve(root, outIndex >= 0 && args[outIndex + 1] ? args[outIndex + 1] : "installationpackage");

// Source path (relative to the repository) -> filter; every entry must exist, otherwise packaging fails.
const entries = [
  ["scripts/install-codesigning.ps1"], ["scripts/Update-Azure.ps1"], ["scripts/Azure-Network.ps1"], ["scripts/Installation-Package.ps1"],
  ["scripts/Codesigning-Branding.ps1"],
  ["scripts/Azure-ResourceNames.ps1"],
  ["scripts/Setup-Email.ps1"],
  ["scripts/Scanner-Versions.ps1"],
  ["infra", path => path.endsWith(".bicep")],
  ["worker"],
  ["dist/src"], ["dist/public"], ["dist/test/verify-authenticode.js"],
  ["test/authenticode.test.ps1"],
  ["public"],
  ["package.json"], ["package-lock.json"], [".dockerignore"],
  ["LICENSE"], ["NOTICE"],
];

function run(command, commandArgs, cwd = root) {
  // npm is npm.cmd on Windows and needs a shell there. Arguments are fixed constants of this script,
  // so they are passed as one command line (Node deprecates shell mode with an argument array).
  const result = spawnSync([command, ...commandArgs].join(" "), { cwd, stdio: "inherit", shell: true });
  if (result.status !== 0) throw new Error(`${command} ${commandArgs.join(" ")} failed.`);
}

function files(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? files(path) : [path];
  });
}

function sourceCommit() {
  try { return execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); }
  catch { return null; }
}

function buildWebArchive() {
  const stage = mkdtempSync(join(tmpdir(), "codesigning-web-"));
  try {
    for (const name of ["package.json", "package-lock.json", "LICENSE", "NOTICE", "dist/src", "dist/public", "public"]) {
      const destination = join(stage, name);
      mkdirSync(dirname(destination), { recursive: true });
      cpSync(join(target, name), destination, { recursive: true });
    }
    run("npm", ["ci", "--omit=dev", "--ignore-scripts", "--no-bin-links", "--os=linux", "--cpu=x64", "--no-audit", "--no-fund"], stage);
    const content = Object.fromEntries(files(stage).map(path => {
      if (path.endsWith(".node")) throw new Error("Native dependencies require a Linux build; cross-platform packaging is not supported.");
      return [relative(stage, path).split(sep).join("/"), readFileSync(path)];
    }));
    mkdirSync(join(target, "artifacts"));
    writeFileSync(join(target, "artifacts/web.zip"), zipSync(content));
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

try {
  if (!args.includes("--skip-build")) run("npm", ["run", "build"]);
  // Guard against deleting anything outside a dedicated package folder.
  if (target === root || !relative(root, target) || relative(target, root).split(sep)[0] !== "..") {
    throw new Error(`Refusing to use ${target} as package folder.`);
  }
  rmSync(target, { recursive: true, force: true });
  mkdirSync(target, { recursive: true });
  for (const [source, filter] of entries) {
    const from = join(root, source);
    if (!existsSync(from)) throw new Error(`Missing ${source}; run npm run build first.`);
    cpSync(from, join(target, source), {
      recursive: true,
      filter: path => statSync(path).isDirectory() || !filter || filter(path),
    });
  }
  // Version as built into dist; Update-Azure.ps1 uses it as the image tag.
  const version = /applicationVersion = "([^"]+)"/.exec(readFileSync(join(root, "dist/src/version.js"), "utf8"))?.[1];
  if (!version) throw new Error("Application version not found in dist/src/version.js.");
  buildWebArchive();
  const manifest = {
    format: "codesigning-installation-package-v2",
    version,
    // HEAD before the commit that is being created when called from the pre-commit hook.
    sourceCommit: sourceCommit(),
    createdAt: new Date().toISOString(),
    files: Object.fromEntries(files(target).sort().map(path => [
      relative(target, path).split(sep).join("/"), createHash("sha256").update(readFileSync(path)).digest("hex"),
    ])),
  };
  writeFileSync(join(target, "package-manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`Installation package ${version} created: ${relative(root, target) || target} (${Object.keys(manifest.files).length} files)`);
} catch (error) {
  console.error("Creating the installation package failed:", error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
