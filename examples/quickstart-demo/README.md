# pgveil 60-Second Self-Service Security & Compliance Demo

Verify **pgveil's** core architectural and EU DORA / GDPR claims locally on real PostgreSQL 16 databases inside an **air-gapped (`internal: true`) Docker network** — using the official signed public container image (`ghcr.io/thinkai-srl/pgveil:latest`).

## One-Command Run (Linux, macOS, Windows Docker Desktop)

```bash
docker compose up --build --abort-on-container-exit --exit-code-from verifier
```

Clean up containers and volumes afterwards:

```bash
docker compose down -v
```

## What This Demo Proves Automatically (7 Invariants)

| # | Invariant | Expected Result |
|---|---|---|
| **T01** | **Same-DSN Overwrite Guard** | Attempting to sync `pg-source` onto itself halts with **Exit Code 2** and **0 writes**. |
| **T02** | **DSN Credential Redaction** | Connection / auth errors exit with **Exit Code 1** and **0 password characters** in stdout/stderr. |
| **T03** | **StrictPIIGuard Schema Drift** | Adding an unmapped `customer_iban` column halts `diff-schema`, `preflight`, and `sync` with **Exit Code 10** and **0 target rows written**. |
| **T04** | **Strict Read-Only Source Role (`SELECT`-only)** | Confirms `pgveil_ro` cannot `INSERT` or `CREATE TEMP TABLE`, then executes full attested `pgveil sync` (**Exit Code 0**). |
| **T05** | **Zero-Egress Network Proof & Quota Gate** | Local mock Control Plane inspects every single HTTP byte received from the CLI: **0 canary PII values or DB passwords** in URL/headers/body, `< 4 KiB` metadata-only payloads, and **Exit Code 11** on quota cap. |
| **T06** | **Cyclic FK Integrity + Mathematical Checksums** | Verifies **0 FK orphans** across self-referencing (`employees`) and 3-table cyclic (`customers <-> orders -> invoices -> customers`) FKs, intact self-FK ancestor closure, **0 canary leaks**, and mathematically valid masked **Luhn PANs**, **ISO 7064 Mod-97 IBANs**, and **Romanian Mod-11 CNPs with valid calendar dates**. |
| **T07** | **Offline Ed25519 Tamper Detection & DORA Bundle** | Verifies the Ed25519 receipt and `pgveil-dora-bundle.zip` offline (**Exit Code 0**), then mutates **1 byte** in `receipt.json` and **1 byte** in `masking.yaml` — both fail closed with **Exit Code 12**. |

## Supply-Chain Verification

The runner extracts `/usr/local/bin/pgveil` directly from `ghcr.io/thinkai-srl/pgveil:latest` (distroless non-root `UID 65532:65532`). You can independently verify its keyless Sigstore Cosign signature before running:

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "https://github.com/thinkai-srl/.*" \
  ghcr.io/thinkai-srl/pgveil:latest
```

Learn more: [https://pgveil.com](https://pgveil.com) · [Quickstart Docs](https://pgveil.com/en/docs/quickstart) · [EU DORA Trust Center](https://pgveil.com/en/trust)
