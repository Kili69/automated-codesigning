import { z } from "zod";

export const workerModeSchema = z.enum(["schedule", "event"]);
export const workerIntervalSchema = z.union([z.literal(60), z.literal(120)]);
export const workerSettingsSchema = z.object({
  mode: workerModeSchema,
  intervalSeconds: workerIntervalSchema,
}).strict();
export const workerSettingsRequestSchema = workerSettingsSchema.extend({
  revision: z.string().regex(/^[a-f0-9]{64}$/),
  confirmed: z.literal(true),
}).strict();
export const workerPhases = ["pausing", "draining", "preparing", "adopting", "configuring", "verifying", "completed"] as const;
export const workerOperationViewSchema = z.object({
  id: z.uuid(),
  target: workerSettingsSchema,
  phase: z.enum(workerPhases),
  blocked: z.boolean(),
  message: z.string().max(1000).nullable(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
}).strict();
export const workerSettingsViewSchema = z.object({
  current: workerSettingsSchema.nullable(),
  revision: z.string().regex(/^[a-f0-9]{64}$/),
  canChange: z.boolean(),
  reason: z.string().max(1000).nullable(),
  signerEnabled: z.boolean(),
  operation: workerOperationViewSchema.nullable(),
}).strict();
export type WorkerSettings = z.infer<typeof workerSettingsSchema>;
export type WorkerSettingsRequest = z.infer<typeof workerSettingsRequestSchema>;
export type WorkerOperationView = z.infer<typeof workerOperationViewSchema>;
export type WorkerSettingsView = z.infer<typeof workerSettingsViewSchema>;
export const workerOperationPending = (operation: WorkerOperationView | null | undefined) =>
  !!operation && operation.phase !== "completed";
