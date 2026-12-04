import { createHash, randomUUID } from "node:crypto";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { workerOperationPending, workerOperationViewSchema, workerSettingsRequestSchema, workerSettingsViewSchema,
  type WorkerSettings, type WorkerSettingsRequest, type WorkerSettingsView } from "../worker-settings-models.js";
import { BlobAdministrationState, type AdministrationState } from "./administration-state.js";
import { AdminConflictError } from "./access-policy.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import type { AnalysisStore } from "./store.js";
import type { CloudActor } from "./auth.js";
import { logOperational } from "../operations.js";

export const workerBaselineSchema = z.object({
  analysis: z.string().regex(/^[a-f0-9]{64}$/),
  signing: z.string().regex(/^[a-f0-9]{64}$/),
  analysisTrigger: z.string().regex(/^[a-f0-9]{64}$/),
  signingTrigger: z.string().regex(/^[a-f0-9]{64}$/),
  signerEnabled: z.boolean(),
}).strict();
export type WorkerBaseline = z.infer<typeof workerBaselineSchema>;
export const workerAdministrationStateSchema = z.object({
  protocolEnabled: z.boolean(),
  adoptionRequired: z.boolean(),
  intervalSeconds: z.union([z.literal(60), z.literal(120)]),
  operation: workerOperationViewSchema.extend({
    base: workerBaselineSchema,
    actor: z.object({ tenantId: z.uuid(), objectId: z.uuid() }).strict(),
  }).nullable(),
}).strict();
export type WorkerAdministrationState = z.infer<typeof workerAdministrationStateSchema>;
export interface WorkerAdministrationRepository extends AdministrationState<WorkerAdministrationState> {
  enter(): Promise<() => Promise<void>>;
  hasRequests(): Promise<boolean>;
}
export class BlobWorkerAdministration extends BlobAdministrationState<WorkerAdministrationState> implements WorkerAdministrationRepository {
  constructor(account: string, credential: TokenCredential) {
    super(account, credential, "worker-administration.json", workerAdministrationStateSchema);
  }
  async enter() {
    const blob = this.container.getBlockBlobClient(`worker-requests/${randomUUID()}.json`);
    await blob.uploadData(Buffer.from(JSON.stringify({ startedAt: new Date().toISOString() })), {
      conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(10000),
      blobHTTPHeaders: { blobContentType: "application/json" },
    });
    return async () => { await blob.delete({ abortSignal: AbortSignal.timeout(10000) }); };
  }
  async hasRequests() {
    for await (const _blob of this.container.listBlobsFlat({ prefix: "worker-requests/",
      abortSignal: AbortSignal.timeout(10000) }).byPage({ maxPageSize: 1 })) {
      if (_blob.segment.blobItems.length) return true;
    }
    return false;
  }
}
export interface WorkerAdministrationBackend {
  inspect(intervalSeconds: 60 | 120): Promise<{
    current: WorkerSettings | null; revision: string; base: WorkerBaseline;
    canChange: boolean; reason: string | null;
  }>;
  pause(base: WorkerBaseline, verifyLease?: () => Promise<void>): Promise<boolean>;
  idle(base: WorkerBaseline): Promise<boolean>;
  prepare(base: WorkerBaseline, verifyLease?: () => Promise<void>): Promise<boolean>;
  adopt(id: string): Promise<boolean>;
  configure(base: WorkerBaseline, target: WorkerSettings, protocolEnabled: boolean, verifyLease?: () => Promise<void>): Promise<boolean>;
  verify(base: WorkerBaseline, target: WorkerSettings, protocolEnabled: boolean): Promise<boolean>;
}
export class WorkerAdministration {
  private running = false;
  private timer: ReturnType<typeof setInterval> | undefined;
  beforeStart: (() => Promise<void>) | undefined;
  constructor(readonly backend: WorkerAdministrationBackend, readonly repository: WorkerAdministrationRepository,
    private readonly auditStore: AnalysisStore, private readonly environmentProtocol = false, private readonly now = Date.now) {}
  private initial(): WorkerAdministrationState {
    return { protocolEnabled: this.environmentProtocol, adoptionRequired: false, intervalSeconds: 60, operation: null };
  }
  async protocolEnabled() { return this.environmentProtocol || (await this.repository.read())?.protocolEnabled === true; }
  async assertWritable() {
    if (workerOperationPending((await this.repository.read())?.operation)) {
      throw new AdministrationUnavailableError("Worker-Umstellung laeuft oder muss geklaert werden. Schreibzugriffe sind voruebergehend gesperrt.");
    }
  }
  async admit(): Promise<() => Promise<void>> {
    const result = await this.repository.exclusive(async (current, _save, verify) => {
      if (workerOperationPending(current?.operation)) {
        throw new AdministrationUnavailableError("Worker-Umstellung laeuft oder muss geklaert werden. Schreibzugriffe sind voruebergehend gesperrt.");
      }
      await verify();
      return this.repository.enter();
    });
    if (!result) throw new AdminConflictError("Administrationsvorgang ist gerade gesperrt. Bitte erneut versuchen.");
    return result;
  }
  private async view(state: WorkerAdministrationState): Promise<WorkerSettingsView> {
    const inspection = await this.backend.inspect(state.intervalSeconds);
    const pending = workerOperationPending(state.operation) && !state.operation?.blocked;
    return workerSettingsViewSchema.parse({
      current: inspection.current,
      revision: createHash("sha256").update(JSON.stringify([inspection.revision, state])).digest("hex"),
      canChange: inspection.canChange && !pending,
      reason: inspection.reason,
      signerEnabled: inspection.base.signerEnabled,
      operation: state.operation ? workerOperationViewSchema.parse({
        id: state.operation.id, target: state.operation.target, phase: state.operation.phase, blocked: state.operation.blocked,
        message: state.operation.message, createdAt: state.operation.createdAt, updatedAt: state.operation.updatedAt,
      }) : null,
    });
  }
  async read() { return this.view((await this.repository.read()) ?? this.initial()); }
  private async audit(state: WorkerAdministrationState) {
    const operation = state.operation;
    if (!operation) throw new Error("Missing worker operation.");
    const event = { operationId: operation.id, action: "workers.configure", target: operation.target,
      stage: operation.phase, blocked: operation.blocked, occurredAt: operation.updatedAt, actor: operation.actor };
    const path = `worker-administration/${operation.id}/${operation.updatedAt.replaceAll(":", "-")}-${operation.phase}-${operation.blocked}.json`;
    const bytes = Buffer.from(JSON.stringify(event));
    await this.auditStore.putIfAbsent("audit", path, bytes);
    if (!(await this.auditStore.get("audit", path)).equals(bytes)) throw new AdministrationUnavailableError("Worker-Administrationsaudit ist nicht bestaetigt.");
  }
  async start(input: WorkerSettingsRequest, actor: CloudActor) {
    const parsed = workerSettingsRequestSchema.parse(input);
    const result = await this.repository.exclusive(async (saved, save) => {
      if (!actor.roles.includes("Administrator")) throw new AdministrationUnavailableError("Administrationsrechte erforderlich.");
      await this.beforeStart?.();
      const state = saved ?? this.initial();
      if (workerOperationPending(state.operation) && !state.operation?.blocked) throw new AdminConflictError("Eine Worker-Umstellung laeuft bereits.");
      const view = await this.view(state);
      if (view.revision !== parsed.revision) throw new AdminConflictError("Worker-Konfiguration wurde inzwischen geaendert. Status neu laden.");
      if (!view.canChange) throw new AdministrationUnavailableError(view.reason ?? "Worker-Verwaltung ist nicht vorbereitet.");
      if (state.operation?.blocked && JSON.stringify(state.operation.target) === JSON.stringify({ mode: parsed.mode, intervalSeconds: parsed.intervalSeconds })) {
        state.operation = { ...state.operation, blocked: false, message: null, updatedAt: new Date(this.now()).toISOString() };
      } else {
        const inspection = await this.backend.inspect(state.intervalSeconds);
        const timestamp = new Date(this.now()).toISOString();
        state.operation = {
          id: randomUUID(), target: { mode: parsed.mode, intervalSeconds: parsed.intervalSeconds },
          base: inspection.base, actor: { tenantId: actor.tenantId, objectId: actor.objectId },
          phase: "pausing", blocked: false, message: null, createdAt: timestamp, updatedAt: timestamp,
        };
      }
      await this.audit(state); await save(state);
      return true;
    });
    if (!result) throw new AdminConflictError("Administrationsvorgang ist gerade gesperrt. Bitte erneut versuchen.");
    return this.read();
  }
  async reconcile() {
    if (this.running) return;
    this.running = true;
    try {
      const pending = (await this.repository.read())?.operation;
      if (!workerOperationPending(pending) || pending?.blocked) return;
      await this.repository.exclusive(async (initial, save, verifyLease) => {
        if (!initial?.operation || initial.operation.blocked || !workerOperationPending(initial.operation)) return;
        const state = initial;
        let operation = initial.operation;
        const transition = async (phase: typeof operation.phase) => {
          operation = { ...operation, phase, updatedAt: new Date(this.now()).toISOString(), message: null };
          state.operation = operation;
          await this.audit(state); await save(state);
        };
        try {
          if (this.now() - Date.parse(operation.updatedAt) > 3_900_000) {
            throw new AdministrationUnavailableError("Worker-Umstellung nicht rechtzeitig bestaetigt. Azure-Ausfuehrungen und offene Webanfragen pruefen.");
          }
          if (operation.phase === "pausing") {
            if (await this.backend.pause(operation.base, verifyLease)) await transition("draining");
          } else if (operation.phase === "draining") {
            if (!await this.repository.hasRequests() && await this.backend.idle(operation.base)) {
              await transition(operation.target.mode === "event" && !state.protocolEnabled || state.adoptionRequired ? "preparing" : "configuring");
            }
          } else if (operation.phase === "preparing") {
            if (await this.backend.prepare(operation.base, verifyLease)) {
              state.protocolEnabled = true;
              state.adoptionRequired = true;
              await transition("adopting");
            }
          } else if (operation.phase === "adopting") {
            if (await this.backend.adopt(operation.id)) { state.adoptionRequired = false; await transition("configuring"); }
          } else if (operation.phase === "configuring") {
            if (await this.backend.configure(operation.base, operation.target, state.protocolEnabled, verifyLease)) await transition("verifying");
          } else if (operation.phase === "verifying") {
            if (await this.backend.verify(operation.base, operation.target, state.protocolEnabled)) {
              state.intervalSeconds = operation.target.intervalSeconds;
              await transition("completed");
            }
          }
        } catch (error) {
          logOperational("web.requestFailed", { correlationId: operation.id }, error);
          state.operation = { ...operation, blocked: true, updatedAt: new Date(this.now()).toISOString(),
            message: error instanceof AdministrationUnavailableError || error instanceof AdminConflictError ? error.message
              : "Worker-Umstellung nicht bestaetigt. Azure-Status und Berechtigungen pruefen; anschliessend erneut speichern." };
          await this.audit(state); await save(state);
        }
      });
    } finally { this.running = false; }
  }
  startReconciliation() {
    if (this.timer) throw new Error("Worker reconciliation already started.");
    const run = () => { void this.reconcile().catch(error => logOperational("web.requestFailed", {}, error)); };
    this.timer = setInterval(run, 5000); this.timer.unref(); run();
    return () => { if (this.timer) clearInterval(this.timer); this.timer = undefined; };
  }
}
