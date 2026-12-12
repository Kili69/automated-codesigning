import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile, mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { request as httpRequest } from "node:http";
import { createApp, type AppDependencies } from "../src/app.js";
import { DependencyUnavailableError, UnavailableAuditStore } from "../src/data/audit-store.js";
import { InMemoryAuditStore } from "./support/in-memory-audit-store.js";
import {
  createInMemorySimulation, SubmissionSimulation, SimulationError,
  type SimulationEvent, type SimulationAudit
} from "../src/submission-simulation.js";
import { SECURITY_SCENARIOS, type SecurityDecision } from "../src/security-simulation.js";
import { applicationVersion } from "../src/version.js";
import { checkInListItemFromManifest } from "../src/check-in.js";

test("status metadata comes from manifest.checkIn and survives repeated status refreshes", () => {
  const manifest = { id: "11111111-1111-4111-8111-111111111111", filename: "code.ps1",
    submittedAt: "2026-11-07T06:00:00.000Z",
    checkIn: { description: "Beschreibung\nZweite Zeile", department: "Betrieb" } };
  const expected = { id: manifest.id, filename: manifest.filename, submittedAt: manifest.submittedAt,
    description: manifest.checkIn.description, department: manifest.checkIn.department };
  assert.deepEqual(checkInListItemFromManifest(manifest), expected);
  assert.deepEqual(checkInListItemFromManifest(JSON.parse(JSON.stringify(manifest))), expected);
  const { checkIn: _details, ...legacy } = manifest;
  assert.deepEqual(checkInListItemFromManifest(legacy), { ...expected, description: "", department: "" });
  for (const checkIn of [null, "invalid", {}, { description: null, department: "IT" },
    { description: "Test", department: 12 }]) {
    assert.throws(() => checkInListItemFromManifest({ ...manifest, checkIn }), /Ungueltige Check-in-Angaben/);
  }
});

async function withServer(
  run: (baseUrl: string) => Promise<void>,
  dependencies: AppDependencies = {}
): Promise<void> {
  const server = createApp(dependencies).listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
      server.closeAllConnections();
    });
  }
}

test("anonymous liveness returns 200 directly", async () => {
  await withServer(async baseUrl => {
    const response = await fetch(`${baseUrl}/healthz`, { redirect: "manual" });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("location"), null);
    assert.equal(response.headers.get("referrer-policy"), "same-origin");
    assert.deepEqual(await response.json(), { status: "ok" });
  });
});

test("default readiness fails closed without integrations", async () => {
  await withServer(async baseUrl => {
    const response = await fetch(`${baseUrl}/readyz`);
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), {
      status: "not_ready",
      checks: { authentication: false, github: false, audit: false }
    });
  });
});

test("explicit test adapter cannot enable production readiness", async () => {
  await withServer(async baseUrl => {
    const response = await fetch(`${baseUrl}/readyz`);
    assert.equal(response.status, 503);
    const body = await response.json();
    assert.deepEqual(body.checks, { authentication: false, github: false, audit: true });
  }, { auditStore: new InMemoryAuditStore() });
});

test("audit dependency failure returns not-ready rather than 500", async () => {
  const store = new InMemoryAuditStore();
  store.isReady = async () => { throw new Error("storage unavailable"); };
  await withServer(async baseUrl => {
    const response = await fetch(`${baseUrl}/readyz`);
    assert.equal(response.status, 503);
    assert.equal((await response.json()).checks.audit, false);
  }, { auditStore: store });
});

test("production APIs and authentication are explicitly unavailable", async () => {
  await withServer(async baseUrl => {
    for (const [path, method, error] of [
      ["/api/submissions", "POST", "production_not_configured"],
      ["/api/audit", "GET", "production_not_configured"],
      ["/auth/login", "GET", "authentication_not_configured"]
    ] as const) {
      const response = await fetch(`${baseUrl}${path}`, {
        method,
        ...(method === "POST" ? { body: "must not be accepted" } : {})
      });
      assert.equal(response.status, 503);
      assert.equal((await response.json()).error, error);
    }
  });
});

test("page shells contain no operational upload form or audit data", async () => {
  await withServer(async baseUrl => {
    for (const path of ["/check-in", "/audit"]) {
      const response = await fetch(`${baseUrl}${path}`);
      assert.equal(response.status, 200);
      const html = await response.text();
      assert.match(html, /Nicht produktionsbereit/);
      assert.doesNotMatch(html, /<form\b/);
    }
  });
});

test("all local pages share the title, header, login area and version footer", async () => {
  await withServer(async baseUrl => {
    for (const path of ["/", "/check-in", "/approvals", "/audit"]) {
      const response = await fetch(`${baseUrl}${path}`);
      const html = await response.text();
      assert.match(html, /<header class="site-header">/);
      assert.match(html, /aria-label="Anmeldung"/);
      assert.match(html, /class="site-title">Custom &amp; signer/);
      assert.doesNotMatch(html, /class="site-logo"/);
      assert.doesNotMatch(html, /id="(?:login|logout)"|<button[^>]*>.*(?:Anmeld|Abmeld)/);
      assert.match(html, /<nav id="navigation"/);
      assert.match(html, /<span class="footer-version"><img class="yeti-logo" src="\/yeti-logo\.png" alt="Logo" width="40" height="40"><span id="application-version">Version /);
      assert.ok(html.includes(`Version ${applicationVersion}</span></span></footer>`));
    }
  }, { siteTitle: "Custom & signer" });
});
test("packaged Yeti icon is served by default and permitted by the image policy", async () => {
  await withServer(async baseUrl => {
    const response = await fetch(`${baseUrl}/yeti-logo.png`);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "image/png");
    assert.match(response.headers.get("content-security-policy") ?? "", /img-src 'self'/);
    const bytes = Buffer.from(await response.arrayBuffer());
    assert.deepEqual(bytes, await readFile(new URL("../public/yeti-logo.png", import.meta.url)));
  });
});
test("neutral branding is shared by every page without an organization logo", async () => {
  await withServer(async baseUrl => {
    for (const path of ["/check-in", "/approvals", "/audit"]) {
      const html = await (await fetch(`${baseUrl}${path}`)).text();
      assert.match(html, /<title>Automated Code signature - /);
      assert.match(html, /class="site-title">Automated Code signature/);
      assert.match(html, /<footer><span>Automated Code signature<\/span>/);
      assert.doesNotMatch(html, /class="site-logo"/);
      assert.match(html, /class="footer-version"><img class="yeti-logo"/);
    }
  });
  test("interface language is selected explicitly and persists without changing the configured title", async () => {
    await withServer(async baseUrl => {
      const english = await fetch(`${baseUrl}/check-in?lang=en`);
      const cookie = english.headers.get("set-cookie");
      assert.match(cookie ?? "", /ui-language=en;.*HttpOnly; SameSite=Lax/);
      const html = await english.text();
      assert.match(html, /<html lang="en"/);
      assert.match(html, /<label for="file">File \(not yet available\)<\/label>/);
      assert.match(html, /id="ui-language" class="language-switch" role="group" aria-label="Interface language"/);
      assert.match(html, /data-language="de" lang="de" aria-label="Deutsch" aria-pressed="false">DE<\/button>/);
      assert.match(html, /data-language="en" lang="en" aria-label="English" aria-pressed="true">EN<\/button>/);
      assert.doesNotMatch(html, /<select id="ui-language"|class="language-label"/);
      assert.match(html, /Titel &amp; Yeti/);
      assert.doesNotMatch(html, /Datei \(noch nicht verfügbar\)/);
      const persisted = await (await fetch(`${baseUrl}/audit`, { headers: { cookie: "ui-language=en" } })).text();
      assert.match(persisted, /Audit data is unavailable/);
      assert.match(persisted, /<html lang="en"/);
      const german = await (await fetch(`${baseUrl}/check-in?lang=de`, { headers: { cookie: "ui-language=en" } })).text();
      assert.match(german, /<html lang="de"/);
      assert.match(german, /Datei \(noch nicht verfügbar\)/);
      assert.match(german, /data-language="de" lang="de" aria-label="Deutsch" aria-pressed="true">DE<\/button>/);
      assert.match(german, /data-language="en" lang="en" aria-label="English" aria-pressed="false">EN<\/button>/);
      const invalid = await fetch(`${baseUrl}/check-in?lang=fr`);
      assert.equal(invalid.status, 400);
      assert.equal((await invalid.json()).error, "invalid_language");
      assert.match(await (await fetch(`${baseUrl}/check-in`, { headers: { cookie: "ui-language=garbage" } })).text(), /<html lang="de"/);
      const script = await fetch(`${baseUrl}/language.js`);
      assert.equal(script.status, 200);
      assert.match(await script.text(), /Unsaved entries will be lost/);
    }, { siteTitle: "Titel & Yeti" });
  });
});
test("shared stylesheet uses a white background without a custom image", async () => {
  await withServer(async baseUrl => {
    const styles = await fetch(`${baseUrl}/styles.css`);
    assert.equal(styles.status, 200);
    const css = await styles.text();
    assert.match(css, /:root\s*\{[^}]*background: #fff;/);
    assert.doesNotMatch(css, /url\(/);
  });
  test("persistent local branding overrides defaults, survives app recreation and rejects active content", async () => {
    const directory = await mkdtemp(join(tmpdir(), "codesigning-branding-"));
    const png = await readFile(new URL("../public/yeti-logo.png", import.meta.url));
    try {
      await withServer(async baseUrl => {
        const css = await (await fetch(`${baseUrl}/styles.css`)).text();
        assert.match(css, /:root\s*\{[^}]*background: #fff;/);
        assert.doesNotMatch(css, /url\(/);
        assert.deepEqual(Buffer.from(await (await fetch(`${baseUrl}/yeti-logo.png`)).arrayBuffer()), png);
        assert.equal((await fetch(`${baseUrl}/branding/background`)).status, 404);
      }, { brandingDirectory: directory });
      await writeFile(join(directory, "logo"), png);
      await writeFile(join(directory, "background"), png);
      for (let restart = 0; restart < 2; restart++) {
        await withServer(async baseUrl => {
          const logo = await fetch(`${baseUrl}/yeti-logo.png`);
          assert.equal(logo.headers.get("content-type"), "image/png");
          assert.deepEqual(Buffer.from(await logo.arrayBuffer()), png);
          assert.match(await (await fetch(`${baseUrl}/styles.css`)).text(), /url\("\/branding\/background"\)/);
          const background = await fetch(`${baseUrl}/branding/background`);
          assert.deepEqual(Buffer.from(await background.arrayBuffer()), png);
          assert.equal(background.headers.get("x-content-type-options"), "nosniff");
        }, { brandingDirectory: directory });
      }
      await writeFile(join(directory, "logo"), "<svg onload='alert(1)'></svg>");
      await withServer(async baseUrl => {
        assert.equal((await fetch(`${baseUrl}/yeti-logo.png`)).status, 503);
        assert.equal((await fetch(`${baseUrl}/branding/../package.json`)).status, 404);
      }, { brandingDirectory: directory });
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
});
test("default data adapter never pretends that persistence is available", async () => {
  const store = new UnavailableAuditStore();
  assert.equal(await store.isReady(), false);
  await assert.rejects(store.list(), DependencyUnavailableError);
});

test("checksum test endpoint is disabled by default", async () => {
  await withServer(async baseUrl => {
    const response = await fetch(`${baseUrl}/api/test/checksum`, { method: "POST" });
    assert.equal(response.status, 503);
  });
});

test("local checksum hashes original bytes for every allowed extension", async () => {
  await withServer(async baseUrl => {
    for (const filename of ["script.ps1", "module.psm1", "module.psd1", "MODULE.PSM1", "MODULE.PSD1", "Main.java", "script.py", "SCRIPT.PS1"]) {
      const bytes = Buffer.from([0xef, 0xbb, 0xbf, 0x61, 0x0d, 0x0a, 0x00, 0xff]);
      const response = await fetch(`${baseUrl}/api/test/checksum`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-File-Name": filename, Origin: baseUrl },
        body: Uint8Array.from(bytes).buffer
      });
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), {
        mode: "local-test", stored: false, filename, sizeBytes: bytes.length,
        algorithm: "SHA-256", sha256: createHash("sha256").update(bytes).digest("hex")
      });
    }
    const response = await fetch(`${baseUrl}/api/test/checksum`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-File-Name": "known.py" },
      body: "abc"
    });
    assert.equal((await response.json()).sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  }, { localUploadTest: true });
});

test("local checksum enforces exact size boundary and rejects empty files", async () => {
  await withServer(async baseUrl => {
    for (const [size, status] of [[0, 400], [1_048_576, 200], [1_048_577, 413]] as const) {
      const response = await fetch(`${baseUrl}/api/test/checksum`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-File-Name": "size.py" },
        body: "a".repeat(size)
      });
      assert.equal(response.status, status);
      const data = await response.json();
      if (status === 200) {
        assert.equal(data.sizeBytes, size);
        assert.equal(data.sha256, createHash("sha256").update("a".repeat(size)).digest("hex"));
      }
    }
  }, { localUploadTest: true });
});

test("local checksum rejects unsafe names, body types, compression and foreign origins", async () => {
  await withServer(async baseUrl => {
    for (const filename of ["../test.py", "C:\\test.py", "../module.psm1", "C:\\module.psd1", "module.psm1.exe",
      "test.exe", ".py", ".psm1", ".psd1", "a".repeat(205) + ".py", "a".repeat(200) + ".java", "a".repeat(200) + ".psm1"]) {
      const response = await fetch(`${baseUrl}/api/test/checksum`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-File-Name": filename },
        body: "abc"
      });
      assert.equal(response.status, 400);
    }
    for (const [headers, expected] of [
      [{ "Content-Type": "text/plain" }, 415],
      [{ "Content-Encoding": "gzip" }, 415],
      [{ Origin: "https://untrusted.example" }, 403],
      [{ "Sec-Fetch-Site": "cross-site" }, 403]
    ] as const) {
      const response = await fetch(`${baseUrl}/api/test/checksum`, {
        method: "POST",
        headers: Object.assign({ "Content-Type": "application/octet-stream", "X-File-Name": "test.py" }, headers),
        body: "abc"
      });
      assert.equal(response.status, expected);
    }
    const html = await (await fetch(`${baseUrl}/check-in`)).text();
    assert.match(html, /Lokaler SHA-256-Upload-Test/);
    assert.equal((await fetch(`${baseUrl}/checksum.js`)).status, 200);
    assert.equal((await fetch(`${baseUrl}/readyz`)).status, 503);
    assert.equal((await fetch(`${baseUrl}/api/submissions`, { method: "POST" })).status, 503);
  }, { localUploadTest: true });
});

test("local checksum rejects foreign hosts and limits chunked uploads without content-length", async () => {
  await withServer(async baseUrl => {
    async function send(host: string, chunks: string[]): Promise<number | undefined> {
      return new Promise((resolve, reject) => {
        const request = httpRequest(`${baseUrl}/api/test/checksum`, {
          method: "POST",
          headers: { Host: host, "Content-Type": "application/octet-stream", "X-File-Name": "chunk.py" }
        }, response => {
          response.resume();
          response.on("end", () => resolve(response.statusCode));
          response.on("error", reject);
        });
        request.on("error", reject);
        for (const chunk of chunks) request.write(chunk);
        request.end();
      });
    }
    assert.equal(await send("attacker.example", ["abc"]), 403);
    assert.equal(await send(new URL(baseUrl).host, ["a".repeat(524_288), "a".repeat(524_289)]), 413);
  }, { localUploadTest: true });
});

test("check-in displays seven ordered vertical workflow steps without simulating future stages", async () => {
  for (const localUploadTest of [false, true]) {
    await withServer(async baseUrl => {
      const html = await (await fetch(`${baseUrl}/check-in`)).text();
      const steps = [...html.matchAll(/<li data-step="(\d)" data-state="([^"]+)">[\s\S]*?<strong>([^<]+)<\/strong>/g)];
      assert.deepEqual(steps.map(step => step[3]), [
        "Upload", "Checksumme berechnen", "GitHub Upload", "Security", "Approval", "Code Signing", "Download"
      ]);
      assert.deepEqual(steps.map(step => step[2]),
        localUploadTest
          ? ["pending", "pending", ...Array<string>(5).fill("unavailable")]
          : Array<string>(7).fill("unavailable"));
      assert.equal(html.includes('id="upload-progress"'), localUploadTest);
      const audit = await (await fetch(`${baseUrl}/audit`)).text();
      assert.doesNotMatch(audit, /class="workflow-steps"/);
    }, { localUploadTest });
  }
});

test("simulation assigns unique GUIDs and correlates manifest, commit and audit without external storage", async () => {
  const simulation = createInMemorySimulation();
  await withServer(async baseUrl => {
    const ids = new Set<string>();
    for (let index = 0; index < 2; index++) {
      const response = await fetch(`${baseUrl}/api/test/submissions`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-File-Name": "test.py", Origin: baseUrl },
        body: "abc"
      });
      assert.equal(response.status, 200);
      const data = await response.json();
      assert.match(data.submissionId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      ids.add(data.submissionId);
      assert.equal(data.mode, "simulation");
      assert.equal(data.stored, false);
      assert.equal(data.audit, "in-memory");
      assert.match(data.commitId, /^simulated-/);
      assert.equal(data.manifest.sourcePath, `submissions/${data.submissionId}/test.py`);
      assert.equal(data.manifest.manifestPath, `submissions/${data.submissionId}/manifest.json`);
      assert.equal(data.sha256, createHash("sha256").update("abc").digest("hex"));
      assert.deepEqual(data.manifest.actor, { authenticated: false, kind: "local-test" });
      const audit = await (await fetch(`${baseUrl}/api/test/audit`)).json();
      assert.equal(audit.persistent, false);
      const events = audit.events.filter((event: SimulationEvent) => event.manifest.submissionId === data.submissionId);
      assert.deepEqual(events.map((event: SimulationEvent) => event.action), [
        "submission.started", "repository.simulated", "security.started",
        "security.snapshot", "security.static", "security.ai", "security.policy"
      ]);
      assert.equal(events[1].commitId, data.commitId);
      assert.deepEqual(events[0].manifest, data.manifest);
      assert.notEqual(events[0].eventId, events[1].eventId);
      assert.ok(Number.isFinite(Date.parse(events[0].occurredAt)));
    }
    assert.equal(ids.size, 2);
    const blocked = await fetch(`${baseUrl}/api/test/audit`, { headers: { Origin: "https://other.example" } });
    assert.equal(blocked.status, 403);
    assert.equal((await fetch(`${baseUrl}/api/submissions`, { method: "POST" })).status, 503);
    assert.match(await (await fetch(`${baseUrl}/check-in`)).text(), /Simulation bereit/);
    assert.match(await (await fetch(`${baseUrl}/audit`)).text(), /nicht revisionssicher/);
  }, { localUploadTest: true, simulation });
  assert.equal((await createInMemorySimulation().listAudit()).length, 0);
});

test("simulation is opt-in and cannot run outside explicit local upload mode", async () => {
  assert.throws(() => createApp({ simulation: createInMemorySimulation() }), /lokalen Upload-Testmodus/);
  await withServer(async baseUrl => {
    for (const [path, method] of [["submissions", "POST"], ["audit", "GET"]] as const) {
      assert.equal((await fetch(`${baseUrl}/api/test/${path}`, { method })).status, 503);
    }
  }, { localUploadTest: true });
});

test("simulation calls repository once with original bytes only after start audit", async () => {
  const order: string[] = [];
  const bytes = Buffer.from([0xef, 0xbb, 0xbf, 0x00, 0xff, 0x0d, 0x0a]);
  const simulation = new SubmissionSimulation({
    async commit(manifest, source) {
      order.push("commit");
      assert.deepEqual(source, bytes);
      assert.equal(manifest.sha256, createHash("sha256").update(bytes).digest("hex"));
      return { commitId: "simulated-test" };
    }
  }, {
    async append(event) { order.push(event.action); },
    async list() { return []; }
  });
  await simulation.submit("script.ps1", bytes);
  assert.deepEqual(order, ["submission.started", "commit", "repository.simulated"]);
});

test("audit failures never produce success and preserve correlation and partial commit status", async context => {
  context.mock.method(console, "error", () => {});
  for (const failedStage of ["start-audit", "completion-audit"] as const) {
    let commits = 0;
    const simulation = new SubmissionSimulation({
      async commit() { commits++; return { commitId: "simulated-partial" }; }
    }, {
      async append(event) {
        if ((failedStage === "start-audit" && event.action === "submission.started") ||
          (failedStage === "completion-audit" && event.action === "repository.simulated")) throw new Error("audit down");
      },
      async list() { return []; }
    });
    await withServer(async baseUrl => {
      const response = await fetch(`${baseUrl}/api/test/submissions`, {
        method: "POST", headers: { "Content-Type": "application/octet-stream", "X-File-Name": "test.py" }, body: "abc"
      });
      assert.equal(response.status, 503);
      const data = await response.json();
      assert.equal(data.stage, failedStage);
      assert.ok(data.submissionId);
      assert.equal(data.commitId, failedStage === "completion-audit" ? "simulated-partial" : undefined);
      assert.equal(commits, failedStage === "start-audit" ? 0 : 1);
    }, { localUploadTest: true, simulation });
  }
});

test("repository failure is audited as uncertain; failed failure-audit is surfaced without masking the process ID", async context => {
  const logs = context.mock.method(console, "error", () => {});
  const events: SimulationEvent[] = [];
  const audit: SimulationAudit = {
    async append(event) { events.push(event); },
    async list() { return events; }
  };
  const simulation = new SubmissionSimulation({
    async commit() { throw new Error("repository timeout"); }
  }, audit);
  await assert.rejects(simulation.submit("test.py", Buffer.from("abc")), (error: unknown) =>
    error instanceof SimulationError && error.stage === "repository" && error.submissionId === events[0]?.manifest.submissionId);
  assert.deepEqual(events.map(event => event.action), ["submission.started", "submission.failed"]);
  assert.equal(events[1]?.outcome, "unknown");
  audit.append = async event => {
    if (event.action === "submission.failed") throw new Error("audit down");
  };
  await assert.rejects(simulation.submit("test.py", Buffer.from("abc")), SimulationError);
  assert.equal(logs.mock.callCount(), 3);
});

test("simulation storage is bounded and returned audit cannot mutate stored events", async () => {
  const simulation = createInMemorySimulation();
  for (let index = 0; index < 20; index++) await simulation.submit("test.py", Buffer.from("abc"));
  const events = await simulation.listAudit();
  assert.equal(events.length, 140);
  events.length = 0;
  assert.equal((await simulation.listAudit()).length, 140);
  await assert.rejects(simulation.submit("test.py", Buffer.from("abc")), (error: unknown) =>
    error instanceof SimulationError && error.stage === "capacity");
  assert.equal((await simulation.listAudit()).length, 140);
});

test("security fixtures follow slide policy without executing or analyzing submitted source", async () => {
  const expected: Record<typeof SECURITY_SCENARIOS[number], SecurityDecision> = {
    standard: "STANDARD_APPROVAL", "ai-medium": "STANDARD_APPROVAL", "ai-high": "SECURITY_REVIEW", "ai-critical": "SECURITY_REVIEW",
    "sast-high": "STANDARD_APPROVAL", "sast-critical": "BLOCK",
    secret: "BLOCK", malware: "BLOCK", incomplete: "BLOCK", "hash-mismatch": "BLOCK"
  };
  const simulation = createInMemorySimulation();
  for (const scenario of SECURITY_SCENARIOS) {
    const result = await simulation.submit("test.py", Buffer.from("abc"), scenario);
    const report = result.security;
    assert.ok(report);
    assert.equal(report.decision, expected[scenario]);
    assert.equal(report.mode, "simulation");
    assert.equal(report.submissionId, result.manifest.submissionId);
    assert.equal(report.commitId, result.commitId);
    assert.equal(report.sha256, result.manifest.sha256);
    assert.equal(report.snapshotVerified, scenario !== "hash-mismatch");
    assert.equal(report.sourceExecuted, false);
    assert.equal(report.sourceSentToAI, false);
    assert.equal(report.model, null);
    assert.equal(report.approval, "NOT_PERFORMED");
    assert.equal(report.signingAllowed, false);
    assert.equal(report.ai.status, expected[scenario] === "BLOCK" ? "SKIPPED" : "SIMULATED");
    assert.ok(report.findings.every(finding => finding.synthetic === true));
    assert.equal(report.checks[0]?.name, "Bandit");
    const events = (await simulation.listAudit()).filter(event => event.manifest.submissionId === result.manifest.submissionId);
    assert.equal(events.length, 7);
    assert.deepEqual(events.at(-1)?.security, report);
    assert.ok(events.slice(2).every(event => event.commitId === result.commitId));
  }
  for (const [filename, scanner] of [["test.ps1", "PSScriptAnalyzer + Risiko-Regeln"],
    ["module.psm1", "PSScriptAnalyzer + Risiko-Regeln"], ["module.PSD1", "PSScriptAnalyzer + Risiko-Regeln"],
    ["Test.java", "Java SAST / CodeQL"]]) {
    assert.ok(filename && scanner);
    const result = await simulation.submit(filename, Buffer.from("abc"));
    assert.equal(result.security?.checks[0]?.name, scanner);
  }
});

test("security scenarios are validated at the HTTP boundary and reports are returned to UI", async () => {
  const simulation = createInMemorySimulation();
  await withServer(async baseUrl => {
    for (const [scenario, status] of [["secret", 200], ["anything", 400]] as const) {
      const response = await fetch(`${baseUrl}/api/test/submissions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream", "X-File-Name": "test.py",
          "X-Security-Scenario": scenario
        },
        body: "abc"
      });
      assert.equal(response.status, status);
      if (status === 200) assert.equal((await response.json()).security.decision, "BLOCK");
    }
    assert.equal((await simulation.listAudit()).length, 7);
    const html = await (await fetch(`${baseUrl}/check-in`)).text();
    assert.match(html, /Security-Testszenario/);
    assert.match(html, /Snapshot \/ SHA-256 verifizieren/);
    assert.match(html, /keine echte Codeanalyse/);
  }, { localUploadTest: true, simulation });
});

test("security verifies committed snapshot instead of request bytes and audit failure blocks result", async context => {
  context.mock.method(console, "error", () => {});
  const events: SimulationEvent[] = [];
  const simulation = new SubmissionSimulation({
    async commit() { return { commitId: "simulated-changed" }; },
    async readSnapshot() { return Buffer.from("different snapshot"); }
  }, {
    async append(event) { events.push(event); },
    async list() { return events; }
  }, true);
  const result = await simulation.submit("test.py", Buffer.from("abc"));
  assert.equal(result.security?.snapshotVerified, false);
  assert.equal(result.security?.decision, "BLOCK");
  assert.ok(result.security?.checks.every(check => check.status === "SKIPPED"));

  const failure = new SubmissionSimulation({
    async commit() { return { commitId: "simulated-evidence-failure" }; },
    async readSnapshot() { return Buffer.from("abc"); }
  }, {
    async append(event) { if (event.action === "security.policy") throw new Error("audit down"); },
    async list() { return []; }
  }, true);
  await assert.rejects(failure.submit("test.py", Buffer.from("abc")), (error: unknown) =>
    error instanceof SimulationError && error.stage === "security" && error.commitId === "simulated-evidence-failure");
});

test("approval queue includes Medium/High/Critical only without hard BLOCK and never exposes mutable records", async () => {
  const simulation = createInMemorySimulation();
  for (const scenario of SECURITY_SCENARIOS) await simulation.submit("test.py", Buffer.from("abc"), scenario);
  const queue = simulation.listApprovals();
  assert.deepEqual(queue.map(record => record.risk), ["MEDIUM", "HIGH", "CRITICAL", "HIGH"]);
  assert.ok(queue.every(record => record.status === "PENDING" && record.security.decision !== "BLOCK"));
  queue[0]!.status = "APPROVED";
  assert.equal(simulation.listApprovals()[0]?.status, "PENDING");
});

test("approval HTTP requires simulated role, same origin, valid comment and matching immutable identifiers", async () => {
  const simulation = createInMemorySimulation();
  const submitted = await simulation.submit("approval.py", Buffer.from("abc"), "ai-medium");
  await withServer(async baseUrl => {
    const url = `${baseUrl}/api/test/approvals`;
    assert.equal((await fetch(url)).status, 403);
    assert.equal((await fetch(url, { headers: { "X-Simulated-Role": "developer" } })).status, 403);
    assert.equal((await fetch(url, { headers: {
      "X-Simulated-Role": "codesigning-approver", Origin: "https://other.example"
    } })).status, 403);
    const headers = { "Content-Type": "application/json", "X-Simulated-Role": "codesigning-approver", Origin: baseUrl };
    const body = { action: "APPROVE", comment: "Checked fixture", commitId: submitted.commitId, sha256: submitted.manifest.sha256 };
    for (const comment of ["", " \n\t ", "x".repeat(2001), null, "\u0000"]) {
      const response = await fetch(`${url}/${submitted.manifest.submissionId}`, {
        method: "POST", headers, body: JSON.stringify({ ...body, comment })
      });
      assert.equal(response.status, 400);
    }
    assert.equal((await simulation.listAudit()).length, 7);
    const stale = await fetch(`${url}/${submitted.manifest.submissionId}`, {
      method: "POST", headers, body: JSON.stringify({ ...body, sha256: "wrong" })
    });
    assert.equal(stale.status, 409);
    const approved = await fetch(`${url}/${submitted.manifest.submissionId}`, {
      method: "POST", headers, body: JSON.stringify(body)
    });
    assert.equal(approved.status, 200);
    const result = await approved.json();
    assert.equal(result.approval.status, "APPROVED");
    assert.equal(result.signingAllowed, false);
    assert.equal(result.approval.decision.actor.authenticated, false);
    assert.equal(result.approval.decision.comment, "Checked fixture");
    const repeated = await fetch(`${url}/${submitted.manifest.submissionId}`, {
      method: "POST", headers, body: JSON.stringify({ ...body, action: "REJECT" })
    });
    assert.equal(repeated.status, 409);
    const audit = await simulation.listAudit();
    assert.deepEqual(audit.slice(-2).map(event => event.action), ["approval.requested", "approval.approved"]);
    for (const event of audit.slice(-2)) {
      assert.equal(event.manifest.submissionId, submitted.manifest.submissionId);
      assert.equal(event.manifest.sha256, submitted.manifest.sha256);
      assert.equal(event.commitId, submitted.commitId);
      assert.equal(event.approval?.actor.id, "simulated-codesigning-approver");
      assert.equal(event.approval?.comment, "Checked fixture");
      assert.ok(Number.isFinite(Date.parse(event.occurredAt)));
    }
    const html = await (await fetch(`${baseUrl}/approvals`)).text();
    assert.match(html, /Keine echte Entra-Gruppenpruefung/);
    assert.equal((await fetch(`${baseUrl}/approvals.js`)).status, 200);
  }, { localUploadTest: true, simulation });
});

test("Reject is audited, concurrent contradictory decisions conflict, and blocked/LOW records cannot be approved", async () => {
  const simulation = createInMemorySimulation();
  const low = await simulation.submit("low.py", Buffer.from("abc"));
  const blocked = await simulation.submit("blocked.py", Buffer.from("abc"), "secret");
  for (const result of [low, blocked]) {
    await assert.rejects(simulation.decideApproval(result.manifest.submissionId, "APPROVE", "comment",
      result.commitId, result.manifest.sha256), /Keine genehmigungsfaehige/);
  }
  const target = await simulation.submit("reject.py", Buffer.from("abc"), "ai-high");
  const results = await Promise.allSettled([
    simulation.decideApproval(target.manifest.submissionId, "REJECT", "  Risk not accepted  ", target.commitId, target.manifest.sha256),
    simulation.decideApproval(target.manifest.submissionId, "APPROVE", "Conflicting", target.commitId, target.manifest.sha256)
  ]);
  assert.equal(results[0]?.status, "fulfilled");
  assert.equal(results[1]?.status, "rejected");
  assert.equal(simulation.listApprovals()[0]?.status, "REJECTED");
  const last = (await simulation.listAudit()).at(-1);
  assert.equal(last?.action, "approval.rejected");
  assert.equal(last?.approval?.comment, "Risk not accepted");
});

test("approval audit failure and snapshot changes never produce approved state or allow retries", async context => {
  context.mock.method(console, "error", () => {});
  for (const failure of ["approval.requested", "approval.approved", "snapshot"]) {
    let changed = false;
    const events: SimulationEvent[] = [];
    const simulation = new SubmissionSimulation({
      async commit() { return { commitId: "simulated-approval" }; },
      async readSnapshot() { return Buffer.from(changed ? "changed" : "abc"); }
    }, {
      async append(event) {
        if (event.action === failure) throw new Error("audit down");
        events.push(event);
      },
      async list() { return events; }
    }, true);
    const result = await simulation.submit("test.py", Buffer.from("abc"), "ai-high");
    changed = failure === "snapshot";
    await assert.rejects(simulation.decideApproval(result.manifest.submissionId, "APPROVE", "Checked",
      result.commitId, result.manifest.sha256), /Prozess gesperrt/);
    assert.equal(simulation.listApprovals()[0]?.status, "UNCERTAIN");
    assert.equal(simulation.listApprovals()[0]?.decision, undefined);
    assert.equal(events.at(-1)?.action, "approval.failed");
    await assert.rejects(simulation.decideApproval(result.manifest.submissionId, "REJECT", "Retry",
      result.commitId, result.manifest.sha256), /bereits entschieden/);
  }
});
