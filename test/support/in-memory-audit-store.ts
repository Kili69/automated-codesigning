import type { AuditStore } from "../../src/data/audit-store.js";
import type { AuditEvent } from "../../src/models.js";

// Test-only adapter: never imported or selected by the application.
export class InMemoryAuditStore implements AuditStore {
  private readonly events: AuditEvent[] = [];

  async isReady(): Promise<boolean> {
    return true;
  }

  async append(event: AuditEvent): Promise<void> {
    this.events.push(structuredClone(event));
  }

  async list(): Promise<readonly AuditEvent[]> {
    return structuredClone(this.events);
  }
}
