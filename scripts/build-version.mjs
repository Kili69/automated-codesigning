import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { applicationVersionForBranch, currentBranch } from "./update-version.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

try {
  const path = join(root, "dist", "src", "version.js");
  const source = readFileSync(path, "utf8");
  const declaration = /^export const applicationVersion = "(\d+\.\d+\.\d{10,})";$/m;
  const match = declaration.exec(source);
  if (!match) throw new Error("Expected a freshly compiled application version. Run npm run build.");
  const version = applicationVersionForBranch(match[1], currentBranch({ cwd: root }));
  writeFileSync(path, source.replace(declaration, `export const applicationVersion = "${version}";`));
  console.log(`Built application version: ${version}`);
} catch (error) {
  console.error("Build version failed:", error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
