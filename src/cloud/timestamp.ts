import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openssl } from "./certificates.js";
import { timestampUrlSchema } from "../admin-models.js";
import type { TimestampOutcome } from "../release-models.js";

export { timestampUrlSchema };

export class TimestampError extends Error {}

const MAX_RESPONSE_BYTES = 65536;

/**
 * Requests an RFC 3161 time stamp for a SHA-256 digest and checks status and message imprint.
 * Returns the DER time-stamp token and its generation time.
 */
export async function requestTimestamp(url: string, digest: Buffer, send: typeof fetch = fetch,
  signal: AbortSignal = AbortSignal.timeout(15000)): Promise<{ token: Buffer; time: string }> {
  const authority = timestampUrlSchema.parse(url);
  if (digest.length !== 32) throw new TimestampError("Zeitstempel erfordert einen SHA-256-Hash.");
  const directory = await mkdtemp(join(tmpdir(), "codesigning-tsa-"));
  try {
    const query = join(directory, "request.tsq");
    const reply = join(directory, "reply.tsr");
    const token = join(directory, "token.der");
    await run(["ts", "-query", "-digest", digest.toString("hex"), "-sha256", "-cert", "-out", query], "Zeitstempelanfrage konnte nicht erstellt werden.");
    let response: Response;
    try {
      response = await send(authority, { method: "POST", body: await readFile(query), redirect: "error", signal,
        headers: { "Content-Type": "application/timestamp-query", Accept: "application/timestamp-reply" } });
    } catch { throw new TimestampError("Zeitstempelserver nicht erreichbar oder Zeitlimit ueberschritten."); }
    if (!response.ok) throw new TimestampError(`Zeitstempelserver antwortete mit HTTP ${response.status}.`);
    const body = Buffer.from(await response.arrayBuffer());
    if (!body.length || body.length > MAX_RESPONSE_BYTES) throw new TimestampError("Zeitstempelserver lieferte keine gueltige Antwort.");
    await writeFile(reply, body);
    const text = (await run(["ts", "-reply", "-in", reply, "-text"], "Antwort ist keine gueltige RFC-3161-Zeitstempelantwort.")).toString("utf8");
    if (!/Status:\s*Granted/i.test(text)) throw new TimestampError("Zeitstempelserver hat die Anfrage abgelehnt.");
    if (!/Hash Algorithm:\s*sha256/i.test(text) || imprint(text)?.equals(digest) !== true) {
      throw new TimestampError("Zeitstempel bezieht sich nicht auf die angefragte Signatur.");
    }
    const time = /Time stamp:\s*(.+)/.exec(text)?.[1]?.trim();
    const parsed = time ? new Date(time.replace(/\.\d+/, "")) : undefined;
    if (!parsed || Number.isNaN(parsed.getTime())) throw new TimestampError("Zeitstempel ohne gueltigen Zeitpunkt.");
    await run(["ts", "-reply", "-in", reply, "-token_out", "-out", token], "Zeitstempel-Token konnte nicht gelesen werden.");
    return { token: await readFile(token), time: parsed.toISOString() };
  } finally { await rm(directory, { recursive: true, force: true }); }
}

/** Live check used when an administrator saves the URL: a random digest, nothing from user files is sent. */
export async function probeTimestampAuthority(url: string, send: typeof fetch = fetch): Promise<void> {
  await requestTimestamp(url, createHash("sha256").update(randomBytes(32)).digest(), send);
}

export function timestampFailure(url: string, error: unknown): TimestampOutcome {
  return { status: "FAILED", authority: url,
    error: (error instanceof TimestampError ? error.message : "Zeitstempel konnte nicht erstellt werden.").slice(0, 500) };
}

async function run(args: string[], message: string): Promise<Buffer> {
  try { return await openssl(args, Buffer.alloc(0)); }
  catch { throw new TimestampError(message); }
}

function imprint(text: string): Buffer | undefined {
  const block = /Message data:\s*\n([\s\S]*?)\n\S/.exec(`${text}\nX`)?.[1];
  if (!block) return undefined;
  const bytes = [...block.matchAll(/^\s*[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -]){0,16})/gim)]
    .flatMap(match => match[1]!.trim().split(/[ -]+/).filter(Boolean));
  return Buffer.from(bytes.join(""), "hex");
}
