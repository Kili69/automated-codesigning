import type { CloudActor } from "./auth.js";

export class RoleCache {
  private readonly entries = new Map<string, { expiresAt: number; roles: Promise<CloudActor["roles"]> }>();

  constructor(private readonly now: () => number = Date.now) {}

  async get(objectId: string, load: () => Promise<CloudActor["roles"]>): Promise<CloudActor["roles"]> {
    let entry = this.entries.get(objectId);
    if (!entry || entry.expiresAt <= this.now()) {
      this.entries.delete(objectId);
      if (this.entries.size >= 1024) {
        const oldest = this.entries.keys().next().value;
        if (oldest !== undefined) this.entries.delete(oldest);
      }
      entry = { expiresAt: this.now() + 30000, roles: load() };
      this.entries.set(objectId, entry);
    }
    try { return [...await entry.roles]; }
    catch (error) {
      if (this.entries.get(objectId) === entry) this.entries.delete(objectId);
      throw error;
    }
  }
}
