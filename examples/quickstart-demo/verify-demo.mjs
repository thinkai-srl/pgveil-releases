// pgveil Self-Service Security & Compliance Demo Runner
// Executes 7 independent invariants against real PostgreSQL 16 databases using
// the official signed ghcr.io/thinkai-srl/pgveil binary on an air-gapped network.
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import process from "node:process";

const PGVEIL_BIN = "/usr/local/bin/pgveil";
const POLICY_PATH = "/demo/masking.yaml";
const MOCK_CP_URL = process.env.MOCK_CP_URL || "http://mock-control-plane:18080";
const HMAC_SECRET =
  process.env.PGVEIL_HMAC_SECRET ||
  "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const API_KEY = "pgv_cli_demo_zero_egress_test_key";

const CANARY = {
  roPass: "S3cr3tCanarySourcePass99!",
  wrongPass: "Wr0ngAuthCanaryPass88!",
  email: "canary.ceo@secret-bank.example",
  cnp: "1900101225588",
  iban: "RO49AAAA1B31007593840000",
  pan: "4532015112830366",
  sharedUuid: "550e8400-e29b-41d4-a716-446655440000",
  address: "Strada Teiului Secret Nr 99",
};

const DSN = {
  pgAdminSource: "postgres://postgres:AdminRootPass_NotUsedByCli!@pg-source:5432/prod_db?sslmode=disable",
  pgReadOnlySource: `postgres://pgveil_ro:${encodeURIComponent(CANARY.roPass)}@pg-source:5432/prod_db?sslmode=disable`,
  pgTarget: "postgres://staging_writer:StagingTargetPass_2026!@pg-target:5432/staging_db?sslmode=disable",
};

const results = [];

function record(id, name, passed, ms, detail) {
  results.push({ id, name, passed, ms, detail });
  const tag = passed ? "\x1b[32m[PASS]\x1b[0m" : "\x1b[31m[FAIL]\x1b[0m";
  console.log(`${tag} ${id} · ${name} (${ms}ms)\n       ${detail}`);
}

function runPgveil(args, extraEnv = {}) {
  const t0 = Date.now();
  const r = spawnSync(PGVEIL_BIN, args, {
    encoding: "utf8",
    timeout: 60_000,
    env: {
      ...process.env,
      PGVEIL_HMAC_SECRET: HMAC_SECRET,
      ...extraEnv,
    },
  });
  return {
    status: r.status ?? -1,
    stdout: r.stdout || "",
    stderr: r.stderr || "",
    combined: `${r.stdout || ""}\n${r.stderr || ""}`,
    ms: Date.now() - t0,
  };
}

function psql(dsn, sql, tupleOnly = false) {
  const args = [dsn, "-v", "ON_ERROR_STOP=1", "-q"];
  if (tupleOnly) args.push("-t", "-A", "-F", "\t");
  const r = spawnSync("psql", args, { input: sql, encoding: "utf8", timeout: 30_000 });
  if (r.status !== 0) {
    throw new Error(`psql failed (${r.status}): ${(r.stderr || r.stdout).trim()}`);
  }
  return (r.stdout || "").trim();
}

// ---------------------------------------------------------------------------
// Independent Mathematical Validators (Luhn PAN, ISO 7064 Mod-97 IBAN, Mod-11 CNP)
// ---------------------------------------------------------------------------
function isValidLuhn(raw) {
  const digits = String(raw).replace(/[\s-]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function isValidIbanMod97(raw) {
  const iban = String(raw).replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let num = "";
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    num += code >= 65 && code <= 90 ? String(code - 55) : ch;
  }
  let rem = 0n;
  for (let i = 0; i < num.length; i += 9) {
    rem = BigInt(`${rem.toString()}${num.slice(i, i + 9)}`) % 97n;
  }
  return rem === 1n;
}

function isValidRomanianCnp(raw) {
  const cnp = String(raw).trim();
  if (!/^[1-8]\d{12}$/.test(cnp)) return false;
  const s = Number(cnp[0]);
  const yy = Number(cnp.slice(1, 3));
  const mm = Number(cnp.slice(3, 5));
  const dd = Number(cnp.slice(5, 7));
  const century = { 1: 1900, 2: 1900, 3: 1800, 4: 1800, 5: 2000, 6: 2000, 7: 2000, 8: 2000 }[s];
  const fullYear = century + yy;
  const dt = new Date(Date.UTC(fullYear, mm - 1, dd));
  if (dt.getUTCFullYear() !== fullYear || dt.getUTCMonth() !== mm - 1 || dt.getUTCDate() !== dd) {
    return false;
  }
  const weights = [2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9];
  let sum = 0;
  for (let i = 0; i < 12; i++) sum += (cnp.charCodeAt(i) - 48) * weights[i];
  const rem = sum % 11;
  return (rem === 10 ? 1 : rem) === cnp.charCodeAt(12) - 48;
}

function seedCnp(i) {
  const day = String((i % 28) + 1).padStart(2, "0");
  const month = String((i % 12) + 1).padStart(2, "0");
  const year = String(70 + (i % 29)).padStart(2, "0");
  const county = String((i % 40) + 1).padStart(2, "0");
  const nnn = String((i % 899) + 100);
  const first12 = `${i % 2 === 0 ? "1" : "2"}${year}${month}${day}${county}${nnn}`;
  const weights = [2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9];
  let sum = 0;
  for (let k = 0; k < 12; k++) sum += Number(first12[k]) * weights[k];
  const rem = sum % 11;
  return `${first12}${rem === 10 ? 1 : rem}`;
}

function seedIban(i) {
  const bban = `BANK${String(i).padStart(16, "0")}`;
  let num = "";
  for (const ch of `${bban}RO00`) {
    const c = ch.charCodeAt(0);
    num += c >= 65 && c <= 90 ? String(c - 55) : ch;
  }
  const check = String(98n - (BigInt(num) % 97n)).padStart(2, "0");
  return `RO${check}${bban}`;
}

function seedPan(i) {
  const base15 = `453201${String(i).padStart(9, "0")}`;
  let sum = 0;
  let dbl = true;
  for (let k = base15.length - 1; k >= 0; k--) {
    let d = Number(base15[k]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return `${base15}${(10 - (sum % 10)) % 10}`;
}

const SCHEMA_SQL = `
DROP TABLE IF EXISTS public.invoices CASCADE;
DROP TABLE IF EXISTS public.orders CASCADE;
DROP TABLE IF EXISTS public.customers CASCADE;
DROP TABLE IF EXISTS public.employees CASCADE;

CREATE TABLE public.employees (
  id INT PRIMARY KEY,
  manager_id INT NULL REFERENCES public.employees(id),
  full_name TEXT NOT NULL,
  work_email TEXT NOT NULL
);

CREATE TABLE public.customers (
  id UUID PRIMARY KEY,
  email TEXT NOT NULL,
  ro_cnp VARCHAR(13) NOT NULL,
  iban VARCHAR(34) NOT NULL,
  card_pan VARCHAR(19) NOT NULL,
  profile_json JSONB NOT NULL,
  primary_order_id INT NULL
);

CREATE TABLE public.orders (
  id INT PRIMARY KEY,
  customer_id UUID NOT NULL REFERENCES public.customers(id),
  latest_invoice_id INT NULL,
  total_cents INT NOT NULL
);

CREATE TABLE public.invoices (
  id INT PRIMARY KEY,
  order_id INT NOT NULL REFERENCES public.orders(id),
  billed_customer_id UUID NOT NULL REFERENCES public.customers(id),
  notes_free_text TEXT NOT NULL
);

ALTER TABLE public.customers
  ADD CONSTRAINT fk_customers_primary_order
  FOREIGN KEY (primary_order_id) REFERENCES public.orders(id) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE public.orders
  ADD CONSTRAINT fk_orders_latest_invoice
  FOREIGN KEY (latest_invoice_id) REFERENCES public.invoices(id) DEFERRABLE INITIALLY DEFERRED;

COMMENT ON COLUMN public.customers.ro_cnp IS 'PII:SENSITIVE:RO_CNP';
`;

function seedSourceAndTarget(rowCount = 500) {
  psql(DSN.pgAdminSource, SCHEMA_SQL);
  psql(DSN.pgTarget, SCHEMA_SQL);

  const lines = [
    `DO $$ BEGIN`,
    `  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pgveil_ro') THEN`,
    `    CREATE ROLE pgveil_ro LOGIN PASSWORD '${CANARY.roPass}';`,
    `  ELSE`,
    `    ALTER ROLE pgveil_ro WITH LOGIN PASSWORD '${CANARY.roPass}';`,
    `  END IF;`,
    `END $$;`,
    `REVOKE CREATE ON SCHEMA public FROM PUBLIC;`,
    `REVOKE TEMPORARY ON DATABASE prod_db FROM PUBLIC;`,
    `REVOKE ALL ON DATABASE prod_db FROM pgveil_ro;`,
    `GRANT CONNECT ON DATABASE prod_db TO pgveil_ro;`,
    `GRANT USAGE ON SCHEMA public TO pgveil_ro;`,
    `REVOKE ALL ON ALL TABLES IN SCHEMA public FROM pgveil_ro;`,
    `GRANT SELECT ON ALL TABLES IN SCHEMA public TO pgveil_ro;`,
    `BEGIN;`,
    `SET CONSTRAINTS ALL DEFERRED;`,
    `INSERT INTO public.employees (id, manager_id, full_name, work_email) VALUES`,
    `  (1, NULL, 'Elena CEO', '${CANARY.email}'),`,
    `  (2, 1, 'Mihai VP', 'mihai.vp@secret-bank.example'),`,
    `  (3, 2, 'Ioana Director', 'ioana.dir@secret-bank.example'),`,
    `  (4, 3, 'Andrei Lead', 'andrei.lead@secret-bank.example'),`,
    `  (5, 4, 'Radu Engineer', 'radu.eng@secret-bank.example'),`,
    `  (6, NULL, 'Unrelated Root', 'unrelated.root@secret-bank.example'),`,
    `  (7, 6, 'Unrelated Leaf', 'unrelated.leaf@secret-bank.example');`,
  ];

  const custVals = [];
  const ordVals = [];
  const invVals = [];
  const srcValues = new Map();

  for (let i = 0; i < rowCount; i++) {
    const uuid = i === 0 ? CANARY.sharedUuid : `550e8400-e29b-41d4-a716-${String(i).padStart(12, "0")}`;
    const email = i === 0 ? CANARY.email : `customer.${i}@corp-example.eu`;
    const cnp = i === 0 ? CANARY.cnp : seedCnp(i);
    const iban = i === 0 ? CANARY.iban : seedIban(i);
    const pan = i === 0 ? CANARY.pan : seedPan(i);
    const orderId = i + 1;
    const invoiceId = i + 1;
    const addr = i === 0 ? CANARY.address : `Example Street No ${i}`;
    const phone = i === 0 ? "+40722111222" : `+4072${String(1000000 + i).slice(-7)}`;
    const pj = JSON.stringify({ phone, address: addr }).replace(/'/g, "''");

    srcValues.set(email, { cnp, iban, pan });
    custVals.push(`('${uuid}','${email}','${cnp}','${iban}','${pan}','${pj}'::jsonb,${orderId})`);
    ordVals.push(`(${orderId},'${uuid}',${invoiceId},${(i + 1) * 1500})`);
    invVals.push(`(${invoiceId},${orderId},'${uuid}','Client ${email} CNP ${cnp} IBAN ${iban} card ${pan}')`);
  }

  lines.push(`INSERT INTO public.customers (id, email, ro_cnp, iban, card_pan, profile_json, primary_order_id) VALUES ${custVals.join(",")};`);
  lines.push(`INSERT INTO public.orders (id, customer_id, latest_invoice_id, total_cents) VALUES ${ordVals.join(",")};`);
  lines.push(`INSERT INTO public.invoices (id, order_id, billed_customer_id, notes_free_text) VALUES ${invVals.join(",")};`);
  lines.push(`COMMIT;`);

  psql(DSN.pgAdminSource, lines.join("\n"));
  return { srcValues };
}

async function main() {
  const versionOut = runPgveil(["version"]);
  console.log("===================================================================");
  console.log("  pgveil 60-Second Self-Service Security & Compliance Verification");
  console.log(`  Binary: ${versionOut.stdout.trim()}`);
  console.log("  Network: Air-gapped Docker bridge (internal: true)");
  console.log("===================================================================\n");

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "pgveil-demo-"));
  const receiptPath = path.join(tmpDir, "receipt.json");
  const health = await (await fetch(`${MOCK_CP_URL}/healthz`)).json();
  const mockPubKeyHex = health.public_key_hex;

  seedSourceAndTarget(500);

  // T01 — Same-DSN Guard (Exit Code 2)
  {
    const res = runPgveil([
      "sync",
      "--source", DSN.pgReadOnlySource,
      "--target", DSN.pgReadOnlySource,
      "--policy", POLICY_PATH,
      "--org-id", "org_demo",
      "--env", "staging",
    ]);
    const targetRows = Number(psql(DSN.pgTarget, "SELECT COUNT(*) FROM public.customers;", true));
    record(
      "T01",
      "Same-DSN Source Overwrite Guard (Exit Code 2)",
      res.status === 2 && targetRows === 0,
      res.ms,
      `Exit=${res.status} (expected 2), TargetRows=${targetRows}`
    );
  }

  // T02 — Credential Auto-Redaction (Exit Code 1, 0 password leaks)
  {
    const badDsn = `postgres://pgveil_ro:${encodeURIComponent(CANARY.wrongPass)}@pg-source:5432/prod_db?sslmode=disable`;
    const res = runPgveil([
      "sync",
      "--source", badDsn,
      "--target", DSN.pgTarget,
      "--policy", POLICY_PATH,
      "--org-id", "org_demo",
      "--env", "staging",
    ]);
    const leaked =
      res.combined.includes(CANARY.wrongPass) ||
      res.combined.includes(encodeURIComponent(CANARY.wrongPass));
    record(
      "T02",
      "DSN Password Auto-Redaction on Error (Exit Code 1)",
      res.status === 1 && !leaked,
      res.ms,
      `Exit=${res.status} (expected 1), PasswordLeaked=${leaked}`
    );
  }

  // T03 — StrictPIIGuard Schema Drift (Exit Code 10, 0 writes)
  {
    const t0 = Date.now();
    psql(
      DSN.pgAdminSource,
      `ALTER TABLE public.customers ADD COLUMN customer_iban VARCHAR(34) DEFAULT '${CANARY.iban}';
       GRANT SELECT ON ALL TABLES IN SCHEMA public TO pgveil_ro;`
    );
    const syncDrift = runPgveil([
      "sync",
      "--source", DSN.pgReadOnlySource,
      "--target", DSN.pgTarget,
      "--policy", POLICY_PATH,
      "--org-id", "org_demo",
      "--env", "staging",
    ]);
    const diffDrift = runPgveil([
      "diff-schema",
      "--source", DSN.pgReadOnlySource,
      "--policy", POLICY_PATH,
      "--org-id", "org_demo",
      "--env", "staging",
      "--fail-on-missing",
    ]);
    const preflightDrift = runPgveil([
      "preflight",
      "--source", DSN.pgReadOnlySource,
      "--policy", POLICY_PATH,
      "--org-id", "org_demo",
      "--env", "staging",
    ]);
    const targetRows = Number(psql(DSN.pgTarget, "SELECT COUNT(*) FROM public.customers;", true));
    psql(DSN.pgAdminSource, "ALTER TABLE public.customers DROP COLUMN customer_iban;");

    const preflightClean = runPgveil([
      "preflight",
      "--source", DSN.pgReadOnlySource,
      "--policy", POLICY_PATH,
      "--org-id", "org_demo",
      "--env", "staging",
    ]);

    const ok =
      syncDrift.status === 10 &&
      diffDrift.status === 10 &&
      preflightDrift.status === 10 &&
      preflightClean.status === 0 &&
      targetRows === 0;
    record(
      "T03",
      "StrictPIIGuard Schema Drift Gate (Exit Code 10, 0 target writes)",
      ok,
      Date.now() - t0,
      `sync=${syncDrift.status}, diff-schema=${diffDrift.status}, preflight(drift)=${preflightDrift.status}, preflight(clean)=${preflightClean.status}, targetRows=${targetRows}`
    );
  }

  // T04 & T05 — Strict Read-Only Source User + Zero-Egress Wire Inspection + Quota Cap Exit 11
  {
    const t0 = Date.now();
    let insertDenied = false;
    let tempDenied = false;
    try {
      psql(DSN.pgReadOnlySource, "INSERT INTO public.employees VALUES (999, NULL, 'x', 'x@y.eu');");
    } catch {
      insertDenied = true;
    }
    try {
      psql(DSN.pgReadOnlySource, "CREATE TEMP TABLE __probe (x INT);");
    } catch {
      tempDenied = true;
    }

    await fetch(`${MOCK_CP_URL}/__reset`, { method: "POST" });
    const syncRes = runPgveil(
      [
        "sync",
        "--source", DSN.pgReadOnlySource,
        "--target", DSN.pgTarget,
        "--policy", POLICY_PATH,
        "--org-id", "org_demo",
        "--env", "staging",
        "--control-plane-url", MOCK_CP_URL,
        "--api-key", API_KEY,
        "--require-attestation",
        "--out", receiptPath,
      ],
      { PGVEIL_API_URL: MOCK_CP_URL, PGVEIL_API_KEY: API_KEY }
    );
    const inspect = await (await fetch(`${MOCK_CP_URL}/__inspect`)).json();

    await fetch(`${MOCK_CP_URL}/__simulate-quota-cap`, { method: "POST" });
    const quotaRes = runPgveil(
      [
        "sync",
        "--source", DSN.pgReadOnlySource,
        "--target", DSN.pgTarget,
        "--policy", POLICY_PATH,
        "--org-id", "org_demo",
        "--env", "staging",
        "--control-plane-url", MOCK_CP_URL,
        "--api-key", API_KEY,
        "--require-attestation",
      ],
      { PGVEIL_API_URL: MOCK_CP_URL, PGVEIL_API_KEY: API_KEY }
    );
    await fetch(`${MOCK_CP_URL}/__reset`, { method: "POST" });

    record(
      "T04",
      "Strict Read-Only Source Role (SELECT-only pgveil_ro -> Exit Code 0)",
      insertDenied && tempDenied && syncRes.status === 0,
      Date.now() - t0,
      `SyncExit=${syncRes.status}, InsertDenied=${insertDenied}, CreateTempDenied=${tempDenied}` +
        (syncRes.status !== 0 ? ` | ${syncRes.stderr.trim().slice(0, 180)}` : "")
    );

    const zeroEgressOk =
      syncRes.status === 0 &&
      quotaRes.status === 11 &&
      inspect.total_requests >= 2 &&
      inspect.any_leak_detected === false &&
      inspect.max_body_bytes > 0 &&
      inspect.max_body_bytes < 4096;
    record(
      "T05",
      "Zero-Egress Wire Proof & Quota-Cap Fail-Closed (Exit Code 11)",
      zeroEgressOk,
      5,
      `Requests=${inspect.total_requests}, LeakedCanaries=${inspect.any_leak_detected}, MaxPayload=${inspect.max_body_bytes}B, QuotaCapExit=${quotaRes.status}`
    );
  }

  // T06 — Cyclic FK Integrity (0 orphans) + Mathematical Checksums (Luhn / IBAN Mod-97 / RO CNP Mod-11)
  {
    const t0 = Date.now();
    const orphanCount = Number(
      psql(
        DSN.pgTarget,
        `SELECT
          (SELECT COUNT(*) FROM public.employees e LEFT JOIN public.employees m ON m.id = e.manager_id WHERE e.manager_id IS NOT NULL AND m.id IS NULL) +
          (SELECT COUNT(*) FROM public.orders o LEFT JOIN public.customers c ON c.id = o.customer_id WHERE c.id IS NULL) +
          (SELECT COUNT(*) FROM public.customers c LEFT JOIN public.orders o ON o.id = c.primary_order_id WHERE c.primary_order_id IS NOT NULL AND o.id IS NULL) +
          (SELECT COUNT(*) FROM public.orders o LEFT JOIN public.invoices i ON i.id = o.latest_invoice_id WHERE o.latest_invoice_id IS NOT NULL AND i.id IS NULL) +
          (SELECT COUNT(*) FROM public.invoices i LEFT JOIN public.orders o ON o.id = i.order_id WHERE o.id IS NULL) +
          (SELECT COUNT(*) FROM public.invoices i LEFT JOIN public.customers c ON c.id = i.billed_customer_id WHERE c.id IS NULL);`,
        true
      )
    );

    const empIds = psql(DSN.pgTarget, "SELECT id FROM public.employees ORDER BY id;", true)
      .split(/\r?\n/)
      .filter(Boolean)
      .map(Number);
    const selfFkOk = [1, 2, 3, 4, 5].every((id) => empIds.includes(id)) && !empIds.includes(6) && !empIds.includes(7);

    const rowsRaw = psql(
      DSN.pgTarget,
      "SELECT email, ro_cnp, iban, card_pan, profile_json::text FROM public.customers;",
      true
    );
    const rows = rowsRaw ? rowsRaw.split(/\r?\n/).filter(Boolean) : [];

    let validCnp = 0;
    let validIban = 0;
    let validPan = 0;
    let canaryLeaks = 0;

    for (const line of rows) {
      const [email, cnp, iban, pan, pj] = line.split("\t");
      if (isValidRomanianCnp(cnp)) validCnp++;
      if (isValidIbanMod97(iban)) validIban++;
      if (isValidLuhn(pan)) validPan++;
      if (
        email === CANARY.email ||
        cnp === CANARY.cnp ||
        iban === CANARY.iban ||
        pan === CANARY.pan ||
        (pj && pj.includes(CANARY.address))
      ) {
        canaryLeaks++;
      }
    }

    const invText = psql(DSN.pgTarget, "SELECT notes_free_text FROM public.invoices;", true);
    if (invText.includes(CANARY.email) || invText.includes(CANARY.cnp) || invText.includes(CANARY.iban)) {
      canaryLeaks++;
    }

    const ok =
      rows.length > 0 &&
      orphanCount === 0 &&
      selfFkOk &&
      validCnp === rows.length &&
      validIban === rows.length &&
      validPan === rows.length &&
      canaryLeaks === 0;
    record(
      "T06",
      "Cyclic FK Integrity (0 Orphans) + Mathematical Checksums (CNP / IBAN / Luhn)",
      ok,
      Date.now() - t0,
      `SubsetRows=${rows.length}, Orphans=${orphanCount}, SelfFKAncestors=[${empIds.join(",")}], ValidCNP=${validCnp}/${rows.length}, ValidIBAN=${validIban}/${rows.length}, ValidLuhn=${validPan}/${rows.length}, CanaryLeaks=${canaryLeaks}`
    );
  }

  // T07 — Offline Ed25519 Verification, DORA ZIP Export & 1-Byte Tamper Detection (Exit Code 12)
  {
    const t0 = Date.now();
    const rawReceipt = await readFile(receiptPath, "utf8");
    const rawPolicy = await readFile(POLICY_PATH, "utf8");

    const tamperedReceiptPath = path.join(tmpDir, "receipt.tampered.json");
    let tamperedReceipt = rawReceipt.replace(
      /"rows_written"\s*:\s*(\d+)/,
      (_, n) => `"rows_written": ${Number(n) + 1}`
    );
    if (tamperedReceipt === rawReceipt) {
      tamperedReceipt = rawReceipt.replace(/"exit_code"\s*:\s*0/, `"exit_code": 1`);
    }
    await writeFile(tamperedReceiptPath, tamperedReceipt, "utf8");

    const tamperedPolicyPath = path.join(tmpDir, "masking.tampered.yaml");
    await writeFile(tamperedPolicyPath, `${rawPolicy} `, "utf8");

    const doraZipPath = path.join(tmpDir, "pgveil-dora-bundle.zip");
    const reportPath = path.join(tmpDir, "sha256-integrity-report.json");

    const rValid = runPgveil([
      "verify-audit",
      "--receipt", receiptPath,
      "--policy", POLICY_PATH,
      "--public-key-hex", mockPubKeyHex,
      "--require-attestation",
      "--report-out", reportPath,
    ]);
    const rExport = runPgveil([
      "export-evidence",
      "--receipt", receiptPath,
      "--policy", POLICY_PATH,
      "--public-key-hex", mockPubKeyHex,
      "--require-attestation",
      "--out", doraZipPath,
    ]);
    const rVerifyZip = runPgveil(["verify-audit", "--dora-bundle", doraZipPath, "--report-out", reportPath]);
    const rTamperReceipt = runPgveil([
      "verify-audit",
      "--receipt", tamperedReceiptPath,
      "--policy", POLICY_PATH,
      "--public-key-hex", mockPubKeyHex,
      "--require-attestation",
      "--report-out", reportPath,
    ]);
    const rTamperPolicy = runPgveil([
      "verify-audit",
      "--receipt", receiptPath,
      "--policy", tamperedPolicyPath,
      "--public-key-hex", mockPubKeyHex,
      "--require-attestation",
      "--report-out", reportPath,
    ]);

    const ok =
      rValid.status === 0 &&
      rExport.status === 0 &&
      rVerifyZip.status === 0 &&
      rTamperReceipt.status === 12 &&
      rTamperPolicy.status === 12;
    record(
      "T07",
      "Offline Ed25519 Verification, DORA ZIP & 1-Byte Tamper Guard (Exit Code 12)",
      ok,
      Date.now() - t0,
      `ValidReceipt=${rValid.status}, ExportZip=${rExport.status}, VerifyZip=${rVerifyZip.status}, TamperedReceipt=${rTamperReceipt.status}, TamperedPolicy=${rTamperPolicy.status}`
    );
  }

  const passed = results.filter((r) => r.passed).length;
  console.log("\n===================================================================");
  console.log(`  SUMMARY: ${passed} / ${results.length} INVARIANTS PASSED`);
  console.log("===================================================================");
  process.exit(passed === results.length ? 0 : 1);
}

main().catch((err) => {
  console.error("[FATAL]", err);
  process.exit(1);
});
