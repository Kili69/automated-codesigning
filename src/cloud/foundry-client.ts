import type { TokenCredential } from "@azure/identity";
import timers from "node:timers/promises";
import { z } from "zod";

export const foundrySettingsSchema = z.object({
  foundryEndpoint: z.url().refine(value => {
    const url = new URL(value);
    return url.protocol === "https:" && /^[a-z0-9-]+\.openai\.azure\.com$/.test(url.hostname)
      && !url.username && !url.password && !url.port && url.pathname === "/" && !url.search && !url.hash;
  }),
  deployment: z.string().regex(/^[a-zA-Z0-9_-]{1,64}$/),
  maxCodeCharacters: z.coerce.number().int().min(1).max(24000),
});
export type FoundrySettings = z.infer<typeof foundrySettingsSchema>;

const failureMessages = {
  authentication: "Managed-Identity-Anmeldung bei Foundry fehlgeschlagen.",
  timeout: "Foundry-Aufruf abgebrochen oder Zeitlimit ueberschritten.",
  transport: "Foundry-Verbindung fehlgeschlagen.",
  http: "Foundry-Aufruf fehlgeschlagen",
  refusal: "Foundry hat die Sicherheitsbewertung verweigert.",
  truncated: "Foundry-Antwort am Ausgabelimit abgeschnitten; kein vollstaendiges Ergebnis.",
  invalid_response: "Foundry hat eine ungueltige Antwort geliefert.",
  invalid_result: "Foundry hat ein ungueltiges Ergebnis geliefert: Schema oder Codefundstellen stimmen nicht.",
} as const;
export class FoundryError extends Error {
  constructor(readonly reason: keyof typeof failureMessages, readonly httpStatus?: number, readonly modelAttempts?: 1 | 2) {
    super(`${failureMessages[reason]}${reason === "http" ? ` (HTTP ${httpStatus}).` : ""}`);
    this.name = "FoundryError";
  }
}

function retryDelay(response: Response, attempt: number): number {
  const delays: number[] = [];
  for (const header of ["retry-after-ms", "x-ms-retry-after-ms"]) {
    const value = response.headers.get(header)?.trim();
    if (value && /^\d+(\.\d+)?$/.test(value) && Number.isFinite(Number(value))) delays.push(Number(value));
  }
  const retryAfter = response.headers.get("retry-after")?.trim();
  if (retryAfter) {
    const milliseconds = /^\d+(\.\d+)?$/.test(retryAfter)
      ? Number(retryAfter) * 1000 : Date.parse(retryAfter) - Date.now();
    if (Number.isFinite(milliseconds)) delays.push(Math.max(0, milliseconds));
  }
  return Math.ceil(delays.length ? Math.max(...delays) : 1000 * 2 ** attempt);
}

export async function requestFoundryJson(
  config: FoundrySettings, credential: TokenCredential, send: typeof fetch,
  system: string, input: unknown, name: string, schema: object, signal?: AbortSignal,
): Promise<{ content: string; model: string }> {
  const deadline = Date.now() + 90000;
  const timeout = AbortSignal.timeout(90000);
  const abortSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const tokenSignal = AbortSignal.any([abortSignal, AbortSignal.timeout(10000)]);
  let token;
  try {
    token = await credential.getToken("https://ai.azure.com/.default", { abortSignal: tokenSignal });
  } catch {
    throw new FoundryError(tokenSignal.aborted ? "timeout" : "authentication");
  }
  if (!token) throw new FoundryError("authentication");
  const url = new URL("/openai/v1/chat/completions", config.foundryEndpoint);
  const requestBody = JSON.stringify({
    model: config.deployment,
    messages: [{ role: "system", content: system }, { role: "user", content: JSON.stringify(input) }],
    max_completion_tokens: 4096,
    response_format: { type: "json_schema", json_schema: { name, strict: true, schema } },
  });
  let response: Response;
  for (let attempt = 0; ; attempt++) {
    if (abortSignal.aborted) throw new FoundryError("timeout");
    try {
      response = await send(url, {
        method: "POST", signal: abortSignal,
        headers: { Authorization: `Bearer ${token.token}`, "Content-Type": "application/json" },
        body: requestBody,
      });
    } catch {
      throw new FoundryError(abortSignal.aborted ? "timeout" : "transport");
    }
    if (response.status !== 429 || attempt >= 2) break;
    const milliseconds = retryDelay(response, attempt);
    if (milliseconds >= deadline - Date.now()) break;
    console.warn("Foundry-Anfragelimit erreicht; begrenzter Wiederholungsversuch.",
      { httpStatus: 429, attempt: attempt + 2, delayMilliseconds: milliseconds });
    try {
      await response.body?.cancel();
      await timers.setTimeout(milliseconds, undefined, { signal: abortSignal });
    } catch {
      throw new FoundryError(abortSignal.aborted ? "timeout" : "transport");
    }
  }
  if (!response.ok) throw new FoundryError("http", response.status);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new FoundryError(abortSignal.aborted ? "timeout" : "invalid_response");
  }
  const envelope = z.object({
    model: z.string().min(1).max(256),
    choices: z.array(z.object({
      finish_reason: z.string(),
      message: z.object({ content: z.string().max(100000).nullable(), refusal: z.string().nullable().optional() }),
    })).length(1),
  }).safeParse(body);
  if (!envelope.success) throw new FoundryError("invalid_response");
  const choice = envelope.data.choices[0];
  if (!choice) throw new FoundryError("invalid_response");
  if (choice.message.refusal !== undefined && choice.message.refusal !== null
    || choice.finish_reason === "content_filter") throw new FoundryError("refusal");
  if (choice.finish_reason === "length") throw new FoundryError("truncated");
  if (choice.finish_reason !== "stop" || choice.message.content === null) throw new FoundryError("invalid_response");
  return { content: choice.message.content, model: envelope.data.model };
}
