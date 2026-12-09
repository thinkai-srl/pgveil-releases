# pgveil — Official Public Releases, Verification & Issue Tracker

[![Website](https://img.shields.io/badge/website-pgveil.com-38D9F5?style=flat-square)](https://pgveil.com)
[![DORA Register](https://img.shields.io/badge/EU%20DORA-Art.%2028--30-34D399?style=flat-square)](https://pgveil.com/en/trust/dora-register)
[![Security](https://img.shields.io/badge/security-Zero%20VPC%20Egress-0B1220?style=flat-square)](https://pgveil.com/en/security)

**pgveil** is a European Two-Plane deterministic PII masking, Tarjan relational subsetting, and BYOK KMS tokenization platform for **PostgreSQL (12–17+)**, **Microsoft SQL Server (2019/2022+) / Azure SQL**, and **MySQL 8 / MariaDB 10.6+**.

This repository hosts **official compiled CLI releases, `SHA256SUMS` manifests, public documentation links, and the community issue tracker**. Core engine and EU Control Plane source code remain privately maintained by **THINK AI S.R.L.** (Iași, Romania, EU).

---

## Quick Install (Static Go Binary — Zero Dependencies)

### Linux / macOS (`amd64` & `arm64`)
```bash
curl -fsSL https://pgveil.com/install.sh | bash
pgveil version
```

### Verify Release Checksums (`SHA256SUMS`)
Download the target binary and `SHA256SUMS` from the [Releases](https://github.com/irstefan-ai/pgveil-releases/releases) page, then verify locally before deploying into your CI/CD runners:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### Kubernetes Distroless Worker (`UID 65532`, non-root)
See [CI/CD & Kubernetes CronJob Guide](https://pgveil.com/en/docs/ci-cd).

---

## Core Architectural Guarantees
- **100% VPC Execution (Zero Raw Data Egress):** Source database reads (`pg_export_snapshot()`, `ALLOW_SNAPSHOT_ISOLATION ON`, InnoDB consistent snapshot), Tarjan relational subsetting, and deterministic masking execute strictly inside your VPC or CI/CD runner.
- **Zero External AI Sub-Processors:** 100% deterministic masking & subsetting preserves real production data skew, legacy `JSONB`, and SQL query plans without sending data to LLMs or AI services.
- **Fail-Closed `StrictPIIGuard` (`exit code 10`):** Halts execution before writing to staging whenever a new unmapped PII column or native database sensitivity label (`col_description`, `SECURITY LABEL`, `sys.sensitivity_classifications`) is detected.
- **EU WORM & Ed25519 Audit Evidence:** Offline-verifiable receipts (`pgveil verify-audit`) and DORA Art. 28–30 compliance archives (`pgveil-dora-bundle.zip`) anchored in EU WORM storage (Frankfurt / Cloudflare R2 EU).

---

## Open-Source Developer Ecosystem (MIT / GPLv2+)
| Package / Integration | Registry / Link |
|---|---|
| TypeScript / Node / Cloudflare SDK (`@pgveil/sdk`) | https://pgveil.com/en/sdks |
| Free Policy & DDL Scanner CLI (`npx @pgveil/policy`) | https://pgveil.com/en/sdks |
| MCP Server for Cursor & Claude Code (`@pgveil/mcp`) | https://github.com/irstefan-ai/pgveil-mcp |
| GitHub Action (`pgveil-action`) | https://github.com/irstefan-ai/pgveil-action |
| Python SDK (`pgveil`) & .NET SDK (`Pgveil.Sdk`) | https://pgveil.com/en/sdks |
| Laravel Package (`pgveil-laravel`) | https://github.com/irstefan-ai/pgveil-laravel |
| WordPress & WooCommerce GDPR Staging Plugin | https://pgveil.com/en/integrations/mysql |
| Free Browser Tools (Zero Network Egress) | https://pgveil.com/en/tools |

---

## Pricing & 14-Day Free Pilot
- **Pilot (14 Days):** €0 (no credit card required) — [Start Pilot](https://pgveil.com/en/onboarding)
- **Growth VPC:** €490/month (-20% annual)
- **Enterprise DORA:** €1,490/month (-20% annual, EU WORM + 99.95% SLA)
- Full details: https://pgveil.com/en/pricing

---

## Reporting Issues & Security Vulnerabilities
- **Bugs & Feature Requests:** Open an issue in [Issues](https://github.com/irstefan-ai/pgveil-releases/issues).
- **Security Disclosures:** Do **not** open public issues for security vulnerabilities. See [SECURITY.md](./SECURITY.md) or email `security@pgveil.com` (RFC 9116: https://pgveil.com/.well-known/security.txt).
