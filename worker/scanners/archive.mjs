import { copyFile, mkdir, readFile, rename, symlink } from "node:fs/promises";

const semgrep = /^semgrep==(\d+\.\d+\.\d+)\s*$/.exec(await readFile("worker/semgrep/requirements.txt", "utf8"))?.[1];
const gitleaks = JSON.parse(await readFile("worker/gitleaks/requirements.json", "utf8")).version;
if (!semgrep || typeof gitleaks !== "string" || !/^\d+\.\d+\.\d+$/.test(gitleaks)) throw new Error("Invalid scanner installation versions.");
await mkdir("/opt/scanners/semgrep", { recursive: true });
await rename("/opt/semgrep", `/opt/scanners/semgrep/${semgrep}`);
await symlink(`/opt/scanners/semgrep/${semgrep}`, "/opt/semgrep");
await mkdir(`/opt/scanners/gitleaks/${gitleaks}`, { recursive: true });
await copyFile("/usr/local/bin/gitleaks", `/opt/scanners/gitleaks/${gitleaks}/gitleaks`);
await copyFile("/usr/local/share/licenses/gitleaks/LICENSE", `/opt/scanners/gitleaks/${gitleaks}/LICENSE`);
