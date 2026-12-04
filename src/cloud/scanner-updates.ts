import { randomUUID } from "node:crypto";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { newerScannerVersion, scannerOperationViewSchema, scannerStatusSchema, scannerVersionSchema,
  scannerUpdatePending, scannerVersionsSchema, type ScannerStatus, type ScannerUpdateRequest } from "../scanner-models.js";
import type { CloudActor } from "./auth.js";
import type { AnalysisStore } from "./store.js";
import { AdminConflictError } from "./access-policy.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { ScannerCatalog, type ScannerRelease } from "./scanner-catalog.js";
import { scannerImagePattern } from "./scanner-image.js";
import { logOperational } from "../operations.js";
import type { OperationalEvent } from "../operational-models.js";
import { BlobAdministrationState } from "./administration-state.js";

export const scannerBaselineSchema = z.object({
  jobId: z.string().min(1).max(512), registryId: z.string().min(1).max(512),
  image: z.string().regex(scannerImagePattern), versions: scannerVersionsSchema,
  guard: z.string().regex(/^[a-f0-9]{64}$/),
}).strict();
export type ScannerBaseline = z.infer<typeof scannerBaselineSchema>;
export const scannerOperationSchema = scannerOperationViewSchema.extend({
  actor: z.object({ tenantId: z.uuid(), objectId: z.uuid() }).strict(),
  base: scannerBaselineSchema,
  release: z.object({ scanner: z.enum(["PSScriptAnalyzer", "Semgrep", "Gitleaks"]), version: scannerVersionSchema,
    checkedAt: z.iso.datetime(), sha256: z.string().regex(/^[a-f0-9]{64}$/).optional() }).strict(),
  runId: z.string().regex(/^[a-zA-Z0-9-]{1,128}$/).nullable(),
  image: z.string().regex(scannerImagePattern).nullable(),
  verifiedAt: z.iso.datetime().nullable(),
  verificationRequested: z.boolean().optional(),
  rollbackVerificationRequested: z.boolean().optional(),
}).strict().refine(value => value.scanner === value.release.scanner && value.to === value.release.version
  && value.from === value.base.versions[value.scanner] && newerScannerVersion(value.to, value.from)
  && (!value.image || value.image.split("@")[0] === value.base.image.split("@")[0])
  && (!value.verifiedAt || !!value.image)
  && (value.scanner !== "Gitleaks" || !!value.release.sha256), "Scanner operation bindings do not match.");
export type ScannerOperation = z.infer<typeof scannerOperationSchema>;
export interface ScannerUpdateRepository {
  read(): Promise<ScannerOperation | null>;
  exclusive<T>(operation: (current: ScannerOperation | null, save: (value: ScannerOperation) => Promise<void>) => Promise<T>): Promise<T | undefined>;
}
export class BlobScannerUpdates extends BlobAdministrationState<ScannerOperation> implements ScannerUpdateRepository {
  constructor(account: string, credential: TokenCredential) {
    super(account, credential, "scanner-updates.json", scannerOperationSchema);
  }
}
export class ScannerUpdateUnconfirmedError extends AdministrationUnavailableError {}
export interface ScannerUpdateBackend {
  read(): Promise<{ base: ScannerBaseline | null; canUpdate: boolean; reason: string | null }>;
  versions(): Promise<z.infer<typeof scannerVersionsSchema> | undefined>;
  build(base: ScannerBaseline, release: ScannerRelease, id: string): Promise<string>;
  poll(base: ScannerBaseline, runId: string, id: string): Promise<{ state: "pending" | "failed" | "succeeded"; image?: string }>;
  activate(base: ScannerBaseline, image: string, versions: z.infer<typeof scannerVersionsSchema>): Promise<void>;
  startVerification?(base: ScannerBaseline, image: string, beforeStart: () => Promise<void>): Promise<void>;
  verify(base: ScannerBaseline, image: string, versions: z.infer<typeof scannerVersionsSchema>, since?: string): Promise<"pending" | "failed" | "succeeded" | "conflict">;
  publish(base: ScannerBaseline, image: string, versions: z.infer<typeof scannerVersionsSchema>): Promise<void>;
}
export class ScannerUpdates {
  beforeStart: (() => Promise<void>) | undefined;
  private timer: ReturnType<typeof setInterval> | undefined;
  private running = false;
  constructor(readonly backend: ScannerUpdateBackend, readonly catalog: ScannerCatalog,
    private readonly repository: ScannerUpdateRepository, private readonly auditStore: AnalysisStore, private readonly now = Date.now) {}
  async read(): Promise<ScannerStatus> {
    const [installation, operation] = await Promise.all([this.backend.read(), this.repository.read()]);
    return scannerStatusSchema.parse({ current: installation.base?.versions ?? null, image: installation.base?.image ?? null,
      canUpdate: installation.canUpdate, reason: installation.reason,
      operation: operation ? scannerOperationViewSchema.strip().parse(operation) : null });
  }
  async start(input: ScannerUpdateRequest, actor: CloudActor): Promise<ScannerStatus> {
    const result = await this.repository.exclusive(async (current, save) => {
      await this.beforeStart?.();
      if (current && scannerUpdatePending(current.phase)) throw new AdminConflictError("Ein Scanner-Update laeuft bereits oder muss erst geklaert werden.");
      const installation = await this.backend.read();
      const base = installation.base;
      if (!base || !installation.canUpdate) throw new AdministrationUnavailableError(installation.reason ?? "Scanner-Updates sind nicht eingerichtet.");
      if (input.expectedImage !== base.image || input.currentVersion !== base.versions[input.scanner]) {
        throw new AdminConflictError("Scanner-Version wurde inzwischen geaendert. Status neu laden.");
      }
      const release = await this.catalog.latest(input.scanner, true);
      if (release.version !== input.version || !newerScannerVersion(release.version, base.versions[input.scanner])) {
        throw new AdminConflictError("Neueste Scanner-Version hat sich geaendert oder ist nicht neuer. Erneut auf Updates pruefen.");
      }
      const timestamp = new Date(this.now()).toISOString();
      const operation = scannerOperationSchema.parse({ id: randomUUID(), scanner: input.scanner, from: input.currentVersion,
        to: release.version, phase: "queued", createdAt: timestamp, updatedAt: timestamp, message: null,
        actor: { tenantId: actor.tenantId, objectId: actor.objectId }, base, release, runId: null, image: null, verifiedAt: null });
      await this.audit(operation, "queued");
      await save(operation);
      return true;
    });
    if (!result) throw new AdminConflictError("Scanner-Updates sind gerade gesperrt. Status neu laden.");
    return this.read();
  }
  private async audit(operation: ScannerOperation, stage: NonNullable<OperationalEvent["stage"]>) {
    const path = `scanner-updates/${operation.id}/${stage}/${operation.runId ?? "none"}-${operation.image?.split(":").at(-1) ?? "none"}.json`;
    const event = { operationId: operation.id, action: "scanners.update", target: operation.scanner, stage,
      occurredAt: new Date(this.now()).toISOString(), actor: operation.actor, from: operation.from, to: operation.to,
      baseImage: operation.base.image, image: operation.image, runId: operation.runId, release: operation.release };
    await this.auditStore.putIfAbsent("audit", path, Buffer.from(JSON.stringify(event)));
    const saved = z.object({ operationId: z.string(), target: z.string(), stage: z.string(), from: z.string(), to: z.string(),
      baseImage: z.string(), image: z.string().nullable(), actor: z.object({ tenantId: z.string(), objectId: z.string() }) })
      .parse(JSON.parse((await this.auditStore.get("audit", path)).toString("utf8")));
    if (saved.operationId !== operation.id || saved.target !== operation.scanner || saved.stage !== stage || saved.from !== operation.from
      || saved.to !== operation.to || saved.baseImage !== operation.base.image || saved.image !== operation.image
      || saved.actor.tenantId !== operation.actor.tenantId || saved.actor.objectId !== operation.actor.objectId) {
      throw new AdministrationUnavailableError("Scanner-Update-Audit stimmt nicht mit dem Vorgang ueberein.");
    }
    logOperational(stage === "failed" ? "scanners.failed" : "scanners.transition", {
      correlationId: operation.id, stage, scanner: operation.scanner, version: operation.to,
      ...(operation.runId ? { runId: operation.runId } : {}),
    });
  }
  /**
   * Advance persisted checkpoints, not an in-memory promise chain.
   * Cloud calls are not atomic with checkpoint writes: an unknown build start must
   * remain blocked, whereas a recorded run can be polled safely after a restart.
   */
  async reconcile(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      const pending = await this.repository.read();
      if (!pending || !scannerUpdatePending(pending.phase) || (pending.phase === "unconfirmed" && !pending.image && !pending.runId)) return;
      await this.repository.exclusive(async (initial, save) => {
        if (!initial || !scannerUpdatePending(initial.phase)) return;
        let operation = initial;
        const transition = async (phase: ScannerOperation["phase"], message: string | null = null) => {
          const next = scannerOperationSchema.parse({ ...operation, phase, message, updatedAt: new Date(this.now()).toISOString() });
          await this.audit(next, phase);
          await save(next); operation = next;
        };
        const versions = { ...operation.base.versions, [operation.scanner]: operation.to };
        if (operation.phase === "starting") {
          await transition("unconfirmed", "Build-Anforderung nicht bestaetigt. Azure-Status pruefen; nicht blind erneut starten."); return;
        }
        try {
          if (operation.phase === "unconfirmed" && operation.runId && !operation.image) {
            await transition("building"); return;
          }
          if (operation.phase === "queued") {
            await transition("starting");
            operation = { ...operation, runId: await this.backend.build(operation.base, operation.release, operation.id) };
            await transition("building"); return;
          }
          if (operation.phase === "building") {
            if (!operation.runId) throw new ScannerUpdateUnconfirmedError("Build-ID fehlt.");
            const result = await this.backend.poll(operation.base, operation.runId, operation.id);
            if (result.state === "pending") {
              if (this.now() - Date.parse(operation.updatedAt) > 3600000) {
                await transition("unconfirmed", "Build-Status nach einer Stunde nicht bestaetigt. Azure-Status pruefen.");
              }
              return;
            }
            if (result.state === "failed") { await transition("failed", "Image-Build oder Scanner-Pruefung fehlgeschlagen. Bisheriges Image bleibt aktiv."); return; }
            if (!result.image) throw new ScannerUpdateUnconfirmedError("Image-Digest fehlt.");
            operation = { ...operation, image: result.image };
            await transition("activating");
            await this.backend.activate(operation.base, result.image, versions);
            return;
          }
          if ((operation.phase === "activating" || operation.phase === "unconfirmed") && operation.image) {
            const image = operation.image;
            if (operation.verifiedAt) {
              await this.backend.publish(operation.base, image, versions);
              await transition("completed"); return;
            }
            const state = await this.backend.verify(operation.base, operation.image, versions, operation.createdAt);
            if (state === "pending" && !operation.verificationRequested && this.backend.startVerification) {
              await this.backend.startVerification(operation.base, operation.image, async () => {
                operation = { ...operation, verificationRequested: true };
                await save(operation);
              });
              return;
            }
            if (state === "succeeded") {
              operation = { ...operation, verifiedAt: new Date(this.now()).toISOString() };
              await this.audit(operation, "verified"); await save(operation);
              await this.backend.publish(operation.base, image, versions);
              await transition("completed"); return;
            }
            if (state === "conflict") { await transition("unconfirmed", "Worker wurde parallel geaendert. Azure-Status pruefen; kein automatisches Ueberschreiben."); return; }
            if (state === "failed") {
              await transition("rollingBack", "Aktivierung fehlgeschlagen. Bisheriges Image wird wiederhergestellt.");
              await this.backend.activate({ ...operation.base, image: operation.image, versions }, operation.base.image, operation.base.versions);
              return;
            }
            if (this.now() - Date.parse(operation.updatedAt) > 4500000) {
              await transition("unconfirmed", "Aktivierung nicht rechtzeitig bestaetigt. Azure-Status pruefen.");
            }
          }
          if (operation.phase === "rollingBack") {
            if (!operation.image) throw new ScannerUpdateUnconfirmedError("Rollback-Image fehlt.");
            const state = await this.backend.verify({ ...operation.base, image: operation.image, versions }, operation.base.image, operation.base.versions, operation.updatedAt);
            if (state === "pending" && !operation.rollbackVerificationRequested && this.backend.startVerification) {
              await this.backend.startVerification({ ...operation.base, image: operation.image, versions }, operation.base.image, async () => {
                operation = { ...operation, rollbackVerificationRequested: true };
                await save(operation);
              });
              return;
            }
            if (state === "succeeded") { await transition("failed", "Update fehlgeschlagen; bisheriges Image wurde wiederhergestellt."); return; }
            if (state === "failed" || state === "conflict" || this.now() - Date.parse(operation.updatedAt) > 600000) {
              await transition("unconfirmed", "Rollback nicht bestaetigt. Worker im Azure-Portal pruefen.");
            }
          }
        } catch (error) {
          logOperational("scanners.failed", { correlationId: operation.id, stage: operation.phase,
            ...(operation.runId ? { runId: operation.runId } : {}) });
          await transition(error instanceof ScannerUpdateUnconfirmedError || !!operation.runId || operation.phase === "activating" || operation.phase === "building"
            || operation.phase === "rollingBack" ? "unconfirmed" : "failed",
          "Scanner-Update nicht abgeschlossen. Azure-Status und Berechtigungen pruefen; kein bestaetigter Erfolg.");
        }
      });
    } finally { this.running = false; }
  }
  startReconciliation(): () => void {
    if (this.timer) throw new Error("Scanner reconciliation already started.");
    const reconcile = () => { void this.reconcile().catch(() => {
      logOperational("scanners.reconcileFailed");
    }); };
    this.timer = setInterval(reconcile, 15000); this.timer.unref(); reconcile();
    return () => { if (this.timer) clearInterval(this.timer); this.timer = undefined; };
  }
  async resolve(id: string): Promise<ScannerStatus> {
    const result = await this.repository.exclusive(async (operation, save) => {
      if (!operation || operation.id !== id || operation.phase !== "unconfirmed") throw new AdminConflictError("Unbestaetigter Updatevorgang nicht gefunden.");
      const state = await this.backend.verify(operation.base, operation.base.image, operation.base.versions);
      if (state !== "succeeded") throw new AdminConflictError("Bisheriges Image nicht eindeutig aktiv. Vorgang kann nicht freigegeben werden.");
      const resolved = { ...operation, phase: "failed" as const, updatedAt: new Date(this.now()).toISOString(),
        message: "Vorgang nach ausdruecklicher Azure-Statuspruefung freigegeben; bisheriges Image bleibt aktiv." };
      await this.audit(resolved, "resolved"); await save(resolved); return true;
    });
    if (!result) throw new AdminConflictError("Scanner-Updates sind gerade gesperrt.");
    return this.read();
  }
}
