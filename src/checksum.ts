import { createHash } from "node:crypto";
import { Router, raw, type ErrorRequestHandler } from "express";
import { MAX_FILE_BYTES, isAllowedFileName } from "./models.js";
import { SimulationError, type SubmissionSimulation } from "./submission-simulation.js";
import { isSecurityScenario } from "./security-simulation.js";

export function createLocalTestRouter() {
  const router = Router();
  router.use((request, response, next) => {
    const address = request.socket.remoteAddress;
    const host = request.headers.host;
    const allowedHost = host !== undefined && /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
    const origin = request.headers.origin;
    if (
      !["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(address ?? "") ||
      !allowedHost ||
      (origin !== undefined && origin !== `http://${host}`) ||
      request.headers["sec-fetch-site"] === "cross-site"
    ) {
      response.status(403).json({ error: "local_only", message: "Nur lokale Same-Origin-Anfragen sind erlaubt." });
      return;
    }
    next();
  });
  return router;
}

export function createChecksumRouter(simulation?: SubmissionSimulation) {
  const router = createLocalTestRouter();
  router.post("/", (request, response, next) => {
    if (request.headers["content-type"] !== "application/octet-stream" || request.headers["content-encoding"]) {
      response.status(415).json({ error: "unsupported_body", message: "Unkomprimierte Dateibytes als application/octet-stream erforderlich." });
      return;
    }
    const filename = request.headers["x-file-name"];
    if (!isAllowedFileName(filename)) {
      response.status(400).json({ error: "invalid_filename", message: "Erlaubt: .ps1, .psm1, .psd1, .java, .py, .js; einfacher Dateiname ohne Pfad, maximal 204 Zeichen." });
      return;
    }
    next();
  }, raw({ type: "application/octet-stream", limit: MAX_FILE_BYTES, inflate: false }), async (request, response, next) => {
    if (!Buffer.isBuffer(request.body) || request.body.length === 0) {
      response.status(400).json({ error: "empty_file", message: "Bitte eine nicht leere Datei auswaehlen." });
      return;
    }
    if (simulation) {
      const scenario = request.headers["x-security-scenario"] ?? "standard";
      if (!isSecurityScenario(scenario)) {
        response.status(400).json({ error: "invalid_scenario", message: "Unbekanntes Security-Testszenario." });
        return;
      }
      try {
        const { manifest, commitId, security } = await simulation.submit(String(request.headers["x-file-name"]), request.body, scenario);
        response.json({
          mode: "simulation", stored: false, filename: manifest.filename,
          sizeBytes: manifest.sizeBytes, algorithm: manifest.algorithm, sha256: manifest.sha256,
          submissionId: manifest.submissionId, manifest, commitId, audit: "in-memory", security
        });
      } catch (error) {
        next(error);
      }
      return;
    }
    response.json({
      mode: "local-test",
      stored: false,
      filename: request.headers["x-file-name"],
      sizeBytes: request.body.length,
      algorithm: "SHA-256",
      sha256: createHash("sha256").update(request.body).digest("hex")
    });
  });
  const handleError: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (error instanceof SimulationError) {
      response.status(503).json({
        error: "simulation_failed", message: error.message, submissionId: error.submissionId,
        stage: error.stage, commitId: error.commitId, mode: "simulation"
      });
      return;
    }
    const type = error instanceof Error && "type" in error ? error.type : undefined;
    if (type === "entity.too.large") {
      response.status(413).json({ error: "file_too_large", message: `Maximal ${MAX_FILE_BYTES} Bytes erlaubt.` });
      return;
    }
    console.error("Lokaler Pruefsummentest: Anfrage fehlgeschlagen.", error instanceof Error ? error.message : "Unbekannter Fehler");
    response.status(400).json({ error: "invalid_upload", message: "Die Dateianfrage konnte nicht verarbeitet werden." });
  };
  router.use(handleError);
  return router;
}
