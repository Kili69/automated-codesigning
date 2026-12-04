import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";

export type AuthorityMode = "granted" | "http-error" | "garbage" | "foreign-imprint";

/** Local RFC 3161 time-stamp authority backed by `openssl ts -reply`, for tests only. */
export async function timestampAuthorityFixture() {
  const directory = await mkdtemp(join(tmpdir(), "codesigning-tsa-test-"));
  const executable = process.env.OPENSSL_PATH || (process.platform === "win32" && existsSync("C:\\Program Files\\Git\\usr\\bin\\openssl.exe")
    ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");
  process.env.OPENSSL_PATH = executable;
  const run = (args: string[]) => execFileSync(executable, args, { stdio: ["pipe", "pipe", "pipe"] });
  const slash = (path: string) => path.replace(/\\/g, "/");
  const key = join(directory, "tsa.key"), cert = join(directory, "tsa.crt"), config = join(directory, "tsa.cnf");
  run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Synthetic TSA",
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=critical,timeStamping",
    "-addext", "keyUsage=critical,digitalSignature", "-keyout", key, "-out", cert]);
  await writeFile(join(directory, "serial"), "01\n");
  await writeFile(config, [
    "[ tsa ]", "default_tsa = tsa_config", "[ tsa_config ]", `serial = ${slash(join(directory, "serial"))}`,
    "crypto_device = builtin", `signer_cert = ${slash(cert)}`, `signer_key = ${slash(key)}`, "signer_digest = sha256",
    "default_policy = 1.2.3.4.1", "digests = sha256", "accuracy = secs:1", "ordering = yes", "tsa_name = no",
    "ess_cert_id_chain = no", "ess_cert_id_alg = sha256", "",
  ].join("\n"));
  let mode: AuthorityMode = "granted";
  let requests = 0;
  let counter = 0;
  const server = createServer(async (request, response) => {
    requests++;
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    if (mode === "http-error") { response.writeHead(503); response.end(); return; }
    if (mode === "garbage") { response.writeHead(200, { "content-type": "application/timestamp-reply" }); response.end("not a reply"); return; }
    const id = ++counter;
    const query = join(directory, `q${id}.tsq`), reply = join(directory, `r${id}.tsr`);
    if (mode === "foreign-imprint") run(["ts", "-query", "-digest", "ab".repeat(32), "-sha256", "-cert", "-out", query]);
    else await writeFile(query, Buffer.concat(chunks));
    run(["ts", "-reply", "-config", config, "-queryfile", query, "-out", reply]);
    response.writeHead(200, { "content-type": "application/timestamp-reply" });
    response.end(await readFile(reply));
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/tsa`,
    setMode(value: AuthorityMode) { mode = value; },
    requests: () => requests,
    async cleanup() {
      await new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections(); });
      await rm(directory, { recursive: true, force: true });
    },
  };
}
