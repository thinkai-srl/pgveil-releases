# pgveil — Official Public Releases, Verification & Quickstart Demo

[![Website](https://img.shields.io/badge/website-pgveil.com-38D9F5?style=flat-square)](https://pgveil.com)
[![DORA Register](https://img.shields.io/badge/EU%20DORA-Art.%2028--30-34D399?style=flat-square)](https://pgveil.com/en/trust/dora-register)
[![Security](https://img.shields.io/badge/security-Zero%20VPC%20Egress-0B1220?style=flat-square)](https://pgveil.com/en/security)

**pgveil** is a European Two-Plane deterministic PII masking, relational subsetting, and BYOK KMS tokenization platform for **9 live engines**: **PostgreSQL (12–17+)**, **Microsoft SQL Server (2019/2022+) / Azure SQL**, **Oracle (19c/23ai)**, **MySQL 8 / MariaDB 10.6+**, **MongoDB**, **Amazon DynamoDB**, **Snowflake**, **Google BigQuery**, and **ClickHouse**.

This repository hosts **official compiled CLI releases, `SHA256SUMS` manifests, OpenPGP & Sigstore Cosign signatures, the 60-second self-service Docker verification demo, and the public issue tracker**. Core engine and EU Control Plane source code remain privately maintained by **THINK AI S.R.L.** (Iași, Romania, EU · CUI `47782892` · EU VIES `RO56028465`).

---

## 60-Second Self-Service Verification Demo (`examples/quickstart-demo/`)

Verify all 7 core security & compliance invariants locally on real PostgreSQL 16 databases inside an **air-gapped (`internal: true`) Docker network** using the public signed `ghcr.io/thinkai-srl/pgveil:latest` image:

```bash
git clone https://github.com/thinkai-srl/pgveil-releases.git
cd pgveil-releases/examples/quickstart-demo
docker compose up --build --abort-on-container-exit --exit-code-from verifier
docker compose down -v
```

Validates automatically: Same-DSN Guard (**Exit Code 2**), DSN credential auto-redaction (**Exit Code 1**), `StrictPIIGuard` schema drift (**Exit Code 10**), strict `SELECT`-only source role, Zero-Egress wire inspection + quota cap (**Exit Code 11**), cyclic FK integrity (**0 orphans**) + mathematical checksums (**Luhn PAN**, **ISO 7064 Mod-97 IBAN**, **Romanian Mod-11 CNP**), and offline Ed25519 / DORA ZIP 1-byte tamper detection (**Exit Code 12**).

---

## Quick Install (Static Go Binary — Zero Dependencies)

### Linux / macOS (`amd64` & `arm64`)
```bash
curl -fsSL https://pgveil.com/install.sh | bash
pgveil version
```

### Windows PowerShell (`amd64` & `arm64`)
```powershell
irm https://pgveil.com/install.ps1 | iex
pgveil version
```

### Verify Release Checksums, OpenPGP & Sigstore Cosign
Download the target archive, `SHA256SUMS`, `SHA256SUMS.asc`, `SHA256SUMS.sig`, and `SHA256SUMS.pem` from [Releases](https://github.com/thinkai-srl/pgveil-releases/releases), then verify before running in CI/CD:

```bash
# 1. Verify archive SHA-256 digest
sha256sum -c SHA256SUMS --ignore-missing

# 2. Verify OpenPGP detached signature
curl -fsSL https://pgveil.com/.well-known/pgp-key.txt | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS

# 3. Verify keyless Sigstore Cosign blob signature
cosign verify-blob \
  --signature SHA256SUMS.sig \
  --certificate SHA256SUMS.pem \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "https://github.com/thinkai-srl/.*" \
  SHA256SUMS
```

### Distroless Multi-Arch OCI Container (`UID 65532`, non-root, read-only)
```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "https://github.com/thinkai-srl/.*" \
  ghcr.io/thinkai-srl/pgveil:latest

docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  ghcr.io/thinkai-srl/pgveil:latest version
```

See the [CI/CD & Kubernetes CronJob Guide](https://pgveil.com/en/docs/ci-cd).

---

## Core Architectural Guarantees
- **100% In-VPC Execution (Zero Raw Data Egress):** Consistent read-only source snapshots, cyclic FK relational subsetting, and deterministic masking execute strictly inside your VPC or CI/CD runner. Raw rows, documents, DSNs, and BYOK KMS keys never leave your network.
- **Zero External AI Sub-Processors:** 100% deterministic masking & subsetting preserves production data distributions, nested `JSONB`/BSON structures, and SQL query plans without sending customer records to LLMs or external AI services.
- **Fail-Closed `StrictPIIGuard` (`exit code 10`):** Halts execution before writing to staging whenever a new unmapped PII column or native database sensitivity label (`col_description`, `SECURITY LABEL`, `sys.sensitivity_classifications`) is detected.
- **EU WORM & Ed25519 Audit Evidence:** Offline-verifiable receipts (`pgveil verify-audit`) and DORA Art. 28–30 compliance archives (`pgveil-dora-bundle.zip`) anchored in immutable 365-day EU WORM storage (Frankfurt / Cloudflare R2 EU).

---

## Developer Ecosystem
| Package / Integration | Registry / Link |
|---|---|
| TypeScript / Node / Cloudflare SDK (`@pgveil/sdk`) | https://pgveil.com/en/sdks |
| Free Policy & DDL Scanner CLI (`npx @pgveil/policy`) | https://pgveil.com/en/sdks |
| MCP Server for Cursor & Claude Code (`@pgveil/mcp`) | https://pgveil.com/en/sdks |
| GitHub Action & Azure DevOps Templates | https://pgveil.com/en/docs/ci-cd |
| Python SDK (`pgveil`) & .NET SDK (`Pgveil.Sdk`) | https://pgveil.com/en/sdks |
| WordPress & WooCommerce GDPR Staging Plugin | https://pgveil.com/en/integrations/mysql |
| Free Browser Tools (Zero Network Egress) | https://pgveil.com/en/tools |

---

## Pricing & 14-Day Free Pilot
- **Pilot (14 Days):** €0 (no credit card required) — [Start Pilot](https://pgveil.com/en/onboarding)
- **Growth VPC:** €490/month (€392/month billed annually)
- **Enterprise DORA:** €1,490/month (€1,192/month billed annually, 365-day EU WORM + 99.95% SLA)
- Full details: https://pgveil.com/en/pricing

---

## Reporting Issues & Security Vulnerabilities
- **Bugs & Feature Requests:** Open an issue in [Issues](https://github.com/thinkai-srl/pgveil-releases/issues).
- **Security Disclosures:** Do **not** open public issues for security vulnerabilities. See [SECURITY.md](./SECURITY.md) or email `security@pgveil.com` (RFC 9116: https://pgveil.com/.well-known/security.txt).
