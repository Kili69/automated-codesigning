import { operationalContextSchema, operationalDescriptions, operationalEventSchema,
  type OperationalContext, type OperationalEvent } from "./operational-models.js";
import { AsyncLocalStorage } from "node:async_hooks";
import { z } from "zod";

const execution = new AsyncLocalStorage<Pick<OperationalContext, "executionId">>();

export function withOperationalExecution<T>(executionId: string, action: () => T): T {
  return execution.run({ executionId: z.uuid().parse(executionId) }, action);
}

export function logOperational(code: OperationalEvent["code"], context: OperationalContext = {}, error?: unknown): void {
  const statusNumber = z.number().int().min(100).max(599);
  const status = z.object({ statusCode: statusNumber })
    .or(z.object({ httpStatus: statusNumber }).transform(value => ({ statusCode: value.httpStatus }))).safeParse(error);
  const httpStatus = context.httpStatus ?? (status.success ? status.data.statusCode : undefined);
  const errorCode = z.object({ code: operationalContextSchema.shape.failureCode.unwrap() }).safeParse(error);
  const validation = z.object({ failure: operationalContextSchema.shape.failureCode.unwrap() }).safeParse(error);
  const reason = z.object({ reason: operationalContextSchema.shape.failureCode.unwrap() }).safeParse(error);
  const failureCode = errorCode.success ? errorCode.data.code : validation.success ? validation.data.failure
    : reason.success ? reason.data.reason : undefined;
  const failure = context.failure ?? (error === undefined ? undefined : error instanceof z.ZodError ? "validation"
    : httpStatus === 401 ? "authentication" : httpStatus === 403 ? "authorization"
    : httpStatus === 404 ? "not-found" : httpStatus === 429 ? "throttled"
    : httpStatus && httpStatus >= 500 ? "dependency"
    : ((error instanceof Error && ["AbortError", "TimeoutError"].includes(error.name))
      || failureCode === "ETIMEDOUT" || failureCode === "timeout") ? "timeout"
    : reason.success && reason.data.reason === "authentication" ? "authentication"
    : reason.success && ["invalid_result", "invalid_response"].includes(reason.data.reason) ? "validation"
    : reason.success ? "dependency" : "unknown");
  const severity = context.stage === "failed" ? "error"
    : context.stage === "unconfirmed" || context.stage === "rollingBack" ? "warning"
    : (context.timestampStatus === "FAILED" || context.failureCount) && operationalDescriptions[code].severity !== "error"
      ? "warning" : operationalDescriptions[code].severity;
  const event = operationalEventSchema.parse({
    ...execution.getStore(), ...operationalContextSchema.parse(context), codesigningOperations: 1,
    occurredAt: new Date().toISOString(), code, component: code.split(".")[0], severity,
    ...(failure ? { failure } : {}), ...(httpStatus ? { httpStatus } : {}),
    ...(failureCode ? { failureCode } : {}),
  });
  const line = JSON.stringify(event);
  if (severity === "error") console.error(line);
  else if (severity === "warning") console.warn(line);
  else console.log(line);
}
