import type { AuditEvent } from "../models.js";

export interface AuditStore {
  isReady(): Promise<boolean>;
  append(event: AuditEvent): Promise<void>;
  list(): Promise<readonly AuditEvent[]>;
}

export class DependencyUnavailableError extends Error {
  constructor() {
    super("Produktiver Audit-Speicher ist nicht konfiguriert.");
    this.name = "DependencyUnavailableError";
  }
}

export class UnavailableAuditStore implements AuditStore {
  async isReady(): Promise<boolean> {
    return false;
  }

  async append(_event: AuditEvent): Promise<void> {
    throw new DependencyUnavailableError();
  }

  async list(): Promise<readonly AuditEvent[]> {
    throw new DependencyUnavailableError();
  }
}
