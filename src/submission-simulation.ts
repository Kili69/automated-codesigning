import { createHash, randomUUID } from "node:crypto";
import { MAX_FILE_BYTES, SUBMISSION_REPOSITORY, isAllowedFileName } from "./models.js";
import { simulateSecurity, type SecurityReport, type SecurityScenario, type Risk } from "./security-simulation.js";

export interface SimulatedApprover {
  authenticated: false;
  kind: "local-test";
  id: "simulated-codesigning-approver";
  role: "Codesigning.Approver";
}

export const SIMULATED_APPROVER: SimulatedApprover = {
  authenticated: false, kind: "local-test",
  id: "simulated-codesigning-approver", role: "Codesigning.Approver"
};

export interface ApprovalRecord {
  manifest: SimulationManifest;
  commitId: string;
  security: SecurityReport;
  risk: Risk;
  reason: string;
  status: "PENDING" | "PROCESSING" | "APPROVED" | "REJECTED" | "UNCERTAIN";
  decision?: {
    action: "APPROVE" | "REJECT";
    comment: string;
    actor: SimulatedApprover;
    occurredAt: string;
  };
}

export class ApprovalError extends Error {
  constructor(message: string, readonly status: 400 | 404 | 409 | 503) { super(message); }
}

export interface SimulationManifest {
  schemaVersion: 1;
  mode: "simulation";
  submissionId: string;
  createdAt: string;
  actor: { authenticated: false; kind: "local-test" };
  filename: string;
  sizeBytes: number;
  algorithm: "SHA-256";
  sha256: string;
  repository: string;
  sourcePath: string;
  manifestPath: string;
}

export interface SimulationEvent {
  eventId: string;
  occurredAt: string;
  action: "submission.started" | "repository.simulated" | "submission.failed" |
    "security.started" | "security.snapshot" | "security.static" | "security.ai" | "security.policy" |
    "approval.requested" | "approval.approved" | "approval.rejected" | "approval.failed";
  manifest: SimulationManifest;
  commitId?: string;
  outcome?: "unknown";
  security?: SecurityReport;
  securityStage?: string;
  approval?: {
    actor: SimulatedApprover;
    comment: string;
    action: "APPROVE" | "REJECT";
    risk: Risk;
  };
}

export interface SimulationAudit {
  append(event: SimulationEvent): Promise<void>;
  list(): Promise<SimulationEvent[]>;
}

export interface SimulationRepository {
  commit(manifest: SimulationManifest, bytes: Buffer): Promise<{ commitId: string }>;
  readSnapshot?(commitId: string, sourcePath: string): Promise<Buffer>;
}

export class SimulationError extends Error {
  constructor(
    message: string,
    readonly submissionId: string,
    readonly stage: "start-audit" | "repository" | "completion-audit" | "capacity" | "security",
    readonly commitId?: string
  ) {
    super(message);
  }
}

export class SubmissionSimulation {
  private attempts = 0;
  private readonly approvals = new Map<string, ApprovalRecord>();

  constructor(
    private readonly repository: SimulationRepository,
    private readonly audit: SimulationAudit,
    private readonly securityEnabled = false
  ) {}

  async submit(filename: string, bytes: Buffer, scenario: SecurityScenario = "standard") {
    if (bytes.length === 0 || bytes.length > MAX_FILE_BYTES ||
      !isAllowedFileName(filename)) {
      throw new Error("Ungueltige Datei fuer die lokale Simulation.");
    }
    const submissionId = randomUUID();
    if (this.attempts >= 20) {
      throw new SimulationError("Maximal 20 Simulationsversuche pro Serverstart; bitte Server neu starten.", submissionId, "capacity");
    }
    this.attempts += 1;
    const manifest: SimulationManifest = {
      schemaVersion: 1,
      mode: "simulation",
      submissionId,
      createdAt: new Date().toISOString(),
      actor: { authenticated: false, kind: "local-test" },
      filename,
      sizeBytes: bytes.length,
      algorithm: "SHA-256",
      sha256: createHash("sha256").update(bytes).digest("hex"),
      repository: SUBMISSION_REPOSITORY,
      sourcePath: `submissions/${submissionId}/${filename}`,
      manifestPath: `submissions/${submissionId}/manifest.json`
    };
    const event = (action: SimulationEvent["action"]): SimulationEvent => ({
      eventId: randomUUID(), occurredAt: new Date().toISOString(), action, manifest
    });
    try {
      await this.audit.append(event("submission.started"));
    } catch (error) {
      console.error("Simulation: Start-Audit fehlgeschlagen", submissionId, error);
      throw new SimulationError("Start-Audit fehlgeschlagen; kein Repository-Aufruf.", submissionId, "start-audit");
    }
    let commitId: string;
    try {
      ({ commitId } = await this.repository.commit(manifest, bytes));
    } catch (error) {
      console.error("Simulation: Repository-Ergebnis unklar", submissionId, error);
      try {
        await this.audit.append({ ...event("submission.failed"), outcome: "unknown" });
      } catch (auditError) {
        console.error("Simulation: Fehler-Audit ebenfalls fehlgeschlagen", submissionId, auditError);
      }
      throw new SimulationError("Repository-Simulation fehlgeschlagen; Ausgang unklar. Nicht automatisch erneut einreichen.", submissionId, "repository");
    }
    try {
      await this.audit.append({ ...event("repository.simulated"), commitId });
    } catch (error) {
      console.error("Simulation: Abschluss-Audit fehlgeschlagen", submissionId, error);
      throw new SimulationError("Simulierter Commit vorhanden, Abschluss-Audit fehlgeschlagen. Nicht erneut einreichen.", submissionId, "completion-audit", commitId);
    }
    let security: SecurityReport | undefined;
    if (this.securityEnabled) {
      try {
        await this.audit.append({ ...event("security.started"), commitId, securityStage: "snapshot" });
        if (!this.repository.readSnapshot) throw new Error("Snapshot-Leser ist nicht konfiguriert.");
        const snapshot = await this.repository.readSnapshot(commitId, manifest.sourcePath);
        // Corrupt only a copy for the explicit mismatch fixture, never the committed snapshot.
        const analysisBytes = scenario === "hash-mismatch" ? Buffer.concat([snapshot, Buffer.from([0])]) : snapshot;
        security = simulateSecurity(manifest, commitId, analysisBytes, scenario);
        for (const stage of ["snapshot", "static", "ai", "policy"] as const) {
          await this.audit.append({ ...event(`security.${stage}`), commitId, securityStage: stage, security });
        }
        const risks: Risk[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
        const risk = risks.reduce((highest, current) =>
          security?.ai.risk === current || security?.findings.some(f => f.severity === current) ? current : highest, "LOW");
        if (security.decision !== "BLOCK" && risk !== "LOW") {
          this.approvals.set(submissionId, {
            manifest: structuredClone(manifest), commitId, security: structuredClone(security),
            risk,
            reason: `Synthetisches Szenario ${scenario}: KI=${security.ai.risk}; SAST=${security.findings.map(f => f.severity).join(", ") || "keine Testbefunde"}. ${security.reason}`,
            status: "PENDING"
          });
        }
      } catch (error) {
        console.error("Simulation: Security-Schritt oder Evidence-Audit fehlgeschlagen", submissionId, error);
        throw new SimulationError("Security/Evidence unvollstaendig; Prozess blockiert. Simulierter Commit bleibt vorhanden.", submissionId, "security", commitId);
      }
    }
    return { manifest, commitId, ...(security ? { security } : {}) };
  }

  async listAudit() {
    return this.audit.list();
  }

  listApprovals() {
    return structuredClone([...this.approvals.values()]);
  }

  async decideApproval(submissionId: string, action: unknown, comment: unknown, commitId: unknown, sha256: unknown) {
    if ((action !== "APPROVE" && action !== "REJECT") || typeof comment !== "string" ||
      comment.trim().length === 0 || comment.length > 2000 ||
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(comment)) {
      throw new ApprovalError("Approve/Reject und ein Kommentar mit 1 bis 2000 Zeichen sind erforderlich.", 400);
    }
    const record = this.approvals.get(submissionId);
    if (!record) throw new ApprovalError("Keine genehmigungsfaehige Einreichung gefunden.", 404);
    if (record.status !== "PENDING") throw new ApprovalError("Einreichung bereits entschieden oder in Bearbeitung; bitte aktualisieren.", 409);
    if (record.commitId !== commitId || record.manifest.sha256 !== sha256) {
      throw new ApprovalError("Commit oder Hash stimmen nicht mit der angezeigten Einreichung ueberein.", 409);
    }
    // Reserve synchronously before the first await to prevent concurrent contradictory decisions.
    record.status = "PROCESSING";
    const approval: NonNullable<SimulationEvent["approval"]> = {
      actor: structuredClone(SIMULATED_APPROVER), comment: comment.trim(), action, risk: record.risk
    };
    const auditEvent = (eventAction: SimulationEvent["action"]): SimulationEvent => ({
      eventId: randomUUID(), occurredAt: new Date().toISOString(), action: eventAction,
      manifest: structuredClone(record.manifest), commitId: record.commitId,
      security: structuredClone(record.security), approval
    });
    try {
      await this.audit.append(auditEvent("approval.requested"));
      if (!this.repository.readSnapshot) throw new Error("Snapshot-Leser fehlt.");
      const snapshot = await this.repository.readSnapshot(record.commitId, record.manifest.sourcePath);
      if (snapshot.length !== record.manifest.sizeBytes ||
        createHash("sha256").update(snapshot).digest("hex") !== record.manifest.sha256) {
        throw new Error("Snapshot-Hash hat sich seit der Analyse geaendert.");
      }
      const terminalEvent = auditEvent(action === "APPROVE" ? "approval.approved" : "approval.rejected");
      await this.audit.append(terminalEvent);
      record.decision = { ...approval, occurredAt: terminalEvent.occurredAt };
      record.status = action === "APPROVE" ? "APPROVED" : "REJECTED";
      return { mode: "simulation", signingAllowed: false, approval: structuredClone(record) };
    } catch (error) {
      record.status = "UNCERTAIN";
      console.error("Simulation: Approval/Audit fehlgeschlagen", submissionId, error);
      try {
        await this.audit.append({ ...auditEvent("approval.failed"), outcome: "unknown" });
      } catch (auditError) {
        console.error("Simulation: Approval-Fehleraudit fehlgeschlagen", submissionId, auditError);
      }
      throw new ApprovalError("Approval oder Audit fehlgeschlagen; keine bestaetigte Entscheidung. Prozess gesperrt, nicht erneut entscheiden.", 503);
    }
  }
}

export function createInMemorySimulation() {
  const commits = new Map<string, ReadonlyMap<string, Buffer>>();
  const events: SimulationEvent[] = [];
  return new SubmissionSimulation({
    async commit(manifest, bytes) {
      const commitId = `simulated-${randomUUID()}`;
      const files = new Map([
        [manifest.sourcePath, Buffer.from(bytes)],
        [manifest.manifestPath, Buffer.from(JSON.stringify(manifest, null, 2))]
      ]);
      commits.set(commitId, files);
      return { commitId };
    },
    async readSnapshot(commitId, sourcePath) {
      const source = commits.get(commitId)?.get(sourcePath);
      if (!source) throw new Error("Simulierter Commit/Snapshot nicht gefunden.");
      return Buffer.from(source);
    }
  }, {
    async append(event) { events.push(structuredClone(event)); },
    async list() { return structuredClone(events); }
  }, true);
}
