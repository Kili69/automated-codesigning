import { json, type ErrorRequestHandler } from "express";
import { createLocalTestRouter } from "./checksum.js";
import { ApprovalError, SIMULATED_APPROVER, type SubmissionSimulation } from "./submission-simulation.js";

export function createApprovalRouter(simulation: SubmissionSimulation) {
  const router = createLocalTestRouter();
  router.use((request, response, next) => {
    // Explicit local fixture, not an authentication mechanism or trusted Entra claim.
    if (request.headers["x-simulated-role"] !== "codesigning-approver") {
      response.status(403).json({ error: "simulated_role_required", message: "Simulierte Codesigning-Approver-Rolle erforderlich. Keine echte Entra-Anmeldung." });
      return;
    }
    next();
  });
  router.get("/", (_request, response) => {
    response.json({
      mode: "simulation", authenticated: false, actor: SIMULATED_APPROVER,
      approvals: simulation.listApprovals(), signingAllowed: false
    });
  });
  router.post("/:submissionId", (request, response, next) => {
    if (!request.is("application/json") || request.headers["content-encoding"]) {
      response.status(415).json({ error: "json_required", message: "Unkomprimiertes application/json erforderlich." });
      return;
    }
    next();
  }, json({ limit: "16kb", strict: true, inflate: false }), async (request, response, next) => {
    const body: unknown = request.body;
    if (!body || typeof body !== "object" || Array.isArray(body) ||
      !("action" in body) || !("comment" in body) || !("commitId" in body) || !("sha256" in body)) {
      response.status(400).json({ error: "invalid_decision", message: "Entscheidung, Kommentar, Commit und Hash erforderlich." });
      return;
    }
    try {
      const result = await simulation.decideApproval(
        String(request.params.submissionId), body.action, body.comment, body.commitId, body.sha256
      );
      response.json(result);
    } catch (error) {
      next(error);
    }
  });
  const handleError: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (error instanceof ApprovalError) {
      response.status(error.status).json({ error: "approval_failed", message: error.message, mode: "simulation", signingAllowed: false });
      return;
    }
    const type = error instanceof Error && "type" in error ? error.type : undefined;
    console.error("Simulations-Approval: Anfrage fehlgeschlagen", error instanceof Error ? error.message : "Unbekannter Fehler");
    response.status(type === "entity.too.large" ? 413 : type === "entity.parse.failed" ? 400 : 503)
      .json({ error: "approval_request_failed", message: "Approval-Anfrage konnte nicht verarbeitet werden." });
  };
  router.use(handleError);
  return router;
}
