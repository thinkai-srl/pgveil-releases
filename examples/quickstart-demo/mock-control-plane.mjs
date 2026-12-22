// Zero-dependency local Control Plane simulator & Zero-Egress wire inspector.
// Implements the pgveil v1 HTTP contract:
//   - POST /v1/attestations/preflight  (entitlement & quota preflight)
//   - POST /v1/attestations            (Ed25519 signature over pgveil:attestation:v1:<receipt_sha256>)
// Every byte received (URL, headers, body) is scanned for synthetic canary PII and DB passwords.
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 18080);

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const PUBLIC_KEY_HEX = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
const KEY_ID = "pgveil-demo-ed25519-k1";

// Synthetic canary secrets & PII values that must NEVER leave the Data Plane
const FORBIDDEN_CANARIES = [
  "S3cr3tCanarySourcePass99!",
  encodeURIComponent("S3cr3tCanarySourcePass99!"),
  "StagingTargetPass_2026!",
  "AdminRootPass_NotUsedByCli!",
  "canary.ceo@secret-bank.example",
  "1900101225588",
  "RO49AAAA1B31007593840000",
  "4532015112830366",
  "Strada Teiului Secret Nr 99",
  "550e8400-e29b-41d4-a716-446655440000",
  "Elena CEO",
  "+40722111222",
];

const capturedRequests = [];
let simulateQuotaExceeded = false;

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const rawBuf = Buffer.concat(chunks);
    const rawBody = rawBuf.toString("utf8");
    const url = req.url || "/";

    if (url === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, key_id: KEY_ID, public_key_hex: PUBLIC_KEY_HEX }));
      return;
    }

    if (url === "/__reset" && req.method === "POST") {
      capturedRequests.length = 0;
      simulateQuotaExceeded = false;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ cleared: true }));
      return;
    }

    if (url === "/__simulate-quota-cap" && req.method === "POST") {
      simulateQuotaExceeded = true;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ simulateQuotaExceeded: true }));
      return;
    }

    if (url === "/__inspect") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          total_requests: capturedRequests.length,
          any_leak_detected: capturedRequests.some((r) => r.leaked_canaries.length > 0),
          max_body_bytes: capturedRequests.reduce((m, r) => Math.max(m, r.body_bytes), 0),
          requests: capturedRequests,
        })
      );
      return;
    }

    const inspectionBlob = JSON.stringify({ method: req.method, url, headers: req.headers, body: rawBody });
    const inspectionBlobLower = inspectionBlob.toLowerCase();
    const leaked = FORBIDDEN_CANARIES.filter(
      (c) => inspectionBlob.includes(c) || inspectionBlobLower.includes(c.toLowerCase())
    );

    capturedRequests.push({
      method: req.method,
      url,
      body_bytes: rawBuf.length,
      leaked_canaries: leaked,
    });

    if (simulateQuotaExceeded) {
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          reason_code: "monthly_quota_exceeded",
          error: "monthly_quota_exceeded",
          message: "Simulated monthly quota limit reached",
          plan_code: "pilot",
        })
      );
      return;
    }

    if (url === "/v1/attestations/preflight" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          authorized: true,
          allowed: true,
          plan_code: "enterprise_demo",
          plan_name: "Enterprise Quickstart Demo",
          allowed_dialects: [
            "postgres",
            "mssql",
            "mysql",
            "oracle",
            "mongodb",
            "dynamodb",
            "snowflake",
            "bigquery",
            "clickhouse",
          ],
          dora_bundle_enabled: true,
          sources_used: 1,
          max_sources: 50,
          targets_used: 1,
          max_targets: 50,
          monthly_runs_used: capturedRequests.length,
          monthly_runs_limit: 10000,
          grace_active: false,
        })
      );
      return;
    }

    if (url === "/v1/attestations" && req.method === "POST") {
      let parsed = {};
      try {
        parsed = JSON.parse(rawBody || "{}");
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }

      const receiptSha = String(parsed.receipt_sha256 || "").trim().toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(receiptSha)) {
        res.writeHead(422, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_receipt_sha256" }));
        return;
      }

      const msg = Buffer.from(`pgveil:attestation:v1:${receiptSha}`, "utf8");
      const signatureB64 = crypto.sign(null, msg, privateKey).toString("base64");
      const orgId = String(parsed.org_id || "org_demo");
      const receiptId = String(parsed.receipt_id || `rcpt_${crypto.randomUUID()}`);

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          key_id: KEY_ID,
          algorithm: "ed25519",
          signature_b64: signatureB64,
          worm_object_uri: `r2://demo-worm-eu/attestations/${orgId}/${receiptId}.json`,
          worm_anchored_at: new Date().toISOString(),
        })
      );
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not_found", url }));
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[mock-control-plane] Listening on 0.0.0.0:${PORT} (Zero-Egress wire inspector + Ed25519 active)`);
});
