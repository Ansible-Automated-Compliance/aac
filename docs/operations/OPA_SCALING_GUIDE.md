> [!NOTE]
> **Not re-verified (2026-12-15):** the sizing figures (CPU, memory, storage, IOPS, connection counts), evaluation rates and response times, the "Performance Benchmarks" tables, fact collection throughput, monthly cost estimates and instance prices, and the example configurations for Kubernetes (Deployment, autoscaler, Istio, Karpenter), NGINX, pgBouncer, `postgresql.conf`, OPA bundles and decision logs — these describe a running system at scale or third-party products, and none of them is shipped or measured in this repository. Everything else was checked against the tree on that date.

# OPA Scaling Guide for Enterprise Compliance

**Authors:** Tim Coulter & Claude
**Date:** April 6, 2026
**Version:** 3.4
**Last reviewed:** 2026-12-15
**Repository:** https://github.com/ansible-automated-compliance/aac

## Horizontal Scaling and Performance Optimization for Large Environments
## Complete Architecture with PostgreSQL Database Integration

### Overview

This guide provides comprehensive sizing requirements and scaling strategies for deploying Open Policy Agent (OPA) in large enterprise environments with thousands of nodes and multiple compliance frameworks.

AAC uses a **three-container OPA architecture** — one container per compliance domain — to isolate policy sets, reduce blast radius, and optimize evaluation performance for different workload types. The three services (security, compliance, OT) are told apart by name. On a single-host container deployment they bind host ports 8181, 8182 and 8183; in the OpenShift profiles (`ansible/vars/profiles/lab.yml`, `rhpds.yml`) each is its own Service on 8181. The port numbers in this guide are the single-host layout.

**Part of the Ansible Automated Compliance (AAC) System** — See the main repository for:
- Ansible playbooks and AAP job templates
- The Rego policy library in the `policies/` submodule (CIS, NIST, STIGs, ISO 27001, SOC 2, PCI-DSS, SOX, FISMA, NERC-CIP, Digital Sovereignty, Sentinel, and more); counts at the pinned commit are in "Policy Inventory" below
- PostgreSQL schema and compliance history
- AAP integration guides (AAP 2.6 or later; 2.7 is the reference)
- Complete documentation

### Related Documentation

- **[COMPLETE_INSTALLATION_GUIDE.md](../archive/COMPLETE_INSTALLATION_GUIDE.md)** — Full system installation
- **[AAP_OPA_INTEGRATION_ARCHITECTURE.md](../architecture/AAP_OPA_INTEGRATION_ARCHITECTURE.md)** — Integration architecture
- **[ENTERPRISE_ARCHITECTURE.md](../archive/ENTERPRISE_ARCHITECTURE.md)** — Enterprise deployment patterns

---

## 🏛️ AAC Three-Container OPA Architecture

### Production Architecture (Current Deployment)

AAC deploys three purpose-specific OPA containers, each serving a distinct compliance domain:

```
┌──────────────────────────────────────────────────────────────────────┐
│                      Ansible Automation Platform                      │
│              (Fact collection, orchestration, scheduling)             │
└─────────────────┬───────────────────┬──────────────────┬─────────────┘
                  │                   │                  │
                  ▼                   ▼                  ▼
    ┌─────────────────────┐ ┌──────────────────┐ ┌──────────────────┐
    │    opa-security     │ │  opa-compliance  │ │     opa-ot       │
    │      :8181          │ │     :8182        │ │     :8183        │
    │                     │ │                  │ │                  │
    │  CIS Benchmarks     │ │  ISO 27001       │ │  NERC-CIP        │
    │  NIST SP 800-53     │ │  SOC 2           │ │  (CIP-002–015)   │
    │  DISA STIGs         │ │  PCI-DSS         │ │  AI Governance   │
    │  Cloud Security     │ │  SOX / FISMA     │ │  OT Security     │
    │  Container/K8s      │ │  Corporate       │ │  AMI (Smart      │
    │  Network Devices    │ │  Sentinel        │ │    Metering)     │
    │  OS Hardening       │ │  Digital         │ │  IEC 62443       │
    │  Crypto Mining      │ │  Sovereignty     │ │  NIST SP 800-82  │
    │  Detection          │ │                  │ │                  │
    │                     │ │                  │ │                  │
    └──────────┬──────────┘ └────────┬─────────┘ └────────┬─────────┘
               │                    │                     │
               └────────────────────┼─────────────────────┘
                                    │
                                    ▼
                    ┌───────────────────────────────┐
                    │   PostgreSQL (compliance DB)  │
                    │   compliance_results (JSONB)  │
                    │   compliance_facts (JSONB)    │
                    │   Historical trending data    │
                    └───────────────────────────────┘
```

### Container Assignment by Framework

The assignment of each framework to a container is the `opa_container` field of its entry in `ansible/vars/framework_catalog.yml`, and the `opa_framework_map` in the site configuration.

| Container | Host port (single-host) | Frameworks | Catalogue bundles |
|-----------|------|-----------|---------|
| `opa-security` | 8181 | CIS Benchmarks, NIST SP 800-53 / CSF / RMF, STIGs, Cloud, Containers, Network Devices, OS, Mobile, Crypto Mining Detection | 53 |
| `opa-compliance` | 8182 | ISO 27001, SOC 2, PCI-DSS, SOX, FISMA, FedRAMP, CMMC, GDPR, HIPAA, Corporate, Sentinel Policy Enforcement, MCP Governance, Digital Sovereignty | 41 |
| `opa-ot` | 8183 | NERC-CIP (CIP-002 to CIP-015), IEC 62443, NIST SP 800-82, AMI/Smart Metering, AI Governance, NIST AI RMF | 8 |

Bundle counts are the entries per `opa_container` in `ansible/vars/framework_catalog.yml` (102 entries, counted 2026-12-15). A bundle is a policy directory, not a single file. The number of policy modules actually loaded in a container depends on which frameworks are enabled; read it from `GET /v1/policies` (see Troubleshooting).

### Choosing the Right Container

Playbooks never use a literal OPA URL. They set `framework` and include `ansible/tasks/resolve_opa_url.yml`, which looks the framework key up in `opa_framework_map`, maps the result (`security`, `compliance` or `ot`) through `opa_endpoints`, and sets `opa_server_url`:

```yaml
- hosts: localhost
  vars:
    framework: "iso27001"        # any key in opa_framework_map
  tasks:
    - include_tasks: ../tasks/resolve_opa_url.yml
    # opa_server_url now holds the endpoint of the compliance container
```

The endpoints come from the site configuration (`ansible/vars/site_config.yml`, built from `site_config.yml.example` and an environment profile in `ansible/vars/profiles/`):

```yaml
opa_endpoints:
  security:    "http://<opa-host>:8181"   # CIS Benchmarks, NIST, STIGs
  compliance:  "http://<opa-host>:8182"   # ISO 27001, SOC 2, PCI-DSS, SOX, FISMA, Digital Sovereignty
  ot:          "http://<opa-host>:8183"   # NERC-CIP, AMI, smart metering
```

A framework key that is not in `opa_framework_map` falls back to the compliance container.

### Key OPA Endpoints by Framework

Paths are relative to the container's URL (`opa_server_url`).

| Framework | Container | Endpoint |
|-----------|-----------|---------|
| CIS RHEL 9 (used by `cis_rhel9_assessment.yml`) | opa-security | `POST /v1/data/cis_rhel9/main/compliance_report` |
| CIS RHEL 9 (consumer endpoint) | opa-security | `POST /v1/data/cis_rhel9/compliance_assessment` |
| CIS RHEL 9 Extended Hardening | opa-security | `GET /v1/data/cis_rhel9/extended_hardening_summary` |
| CIS RHEL 9 Storage Encryption | opa-security | `POST /v1/data/cis_rhel9/storage_encryption/compliance_report` |
| CIS RHEL 9 Certificates | opa-security | `POST /v1/data/cis_rhel9/certificate_validation/compliance_report` |
| CIS RHEL 9 Authorized Keys (EDA) | opa-security | `POST /v1/data/cis_rhel9/authorized_keys/compliance_report` |
| NIST SP 800-53 | opa-security | `POST /v1/data/nist_800_53/main/compliance_report` |
| ISO 27001 | opa-compliance | `POST /v1/data/iso27001/main/compliance_report` |
| Digital Sovereignty | opa-compliance | `POST /v1/data/digital_sovereignty/<domain>` |
| Sentinel Ansible | opa-compliance | `POST /v1/data/sentinel/ansible/result` |
| Sentinel Terraform | opa-compliance | `POST /v1/data/sentinel/terraform/result` |
| NERC-CIP | opa-ot | `POST /v1/data/nerc_cip_main` |
| CIP-015 INSM | opa-ot | `POST /v1/data/nerc_cip_cip015/cip_015_compliance_report` |

The general form for a framework key is `POST /v1/data/<key>/main/compliance_report`.

### Data Flow

**Assessment (primary path):**
```
1. Ansible playbook runs     → Scans the target systems with Ansible fact gathering
2. OPA evaluates policy      → The playbook POSTs the facts to the framework's OPA container
3. Results stored            → Roles aac_store_results / aac_store_certification write to PostgreSQL
4. Reporting                 → Grafana dashboards query PostgreSQL
```

Fact snapshots are also kept in PostgreSQL: `host_facts` (nightly facts, `aac_gather_facts.yml`) and `compliance_facts` (facts for one framework). See [CIS RHEL 9 data flow](../architecture/cis_rhel9_data_flow.md) for one assessment traced end to end.

> **Important:** The OPA call is made from the controller or execution node (`delegate_to: localhost`), once per host per assessment, not from the managed host. OPA evaluation load is therefore the number of hosts × frameworks × run frequency; horizontal scaling of OPA is driven by that query volume.

**EDA real-time drift detection (secondary path):**
```
1. File change detected      → the rulebook source fires on /root/.ssh, /home/*/.ssh, etc.
2. EDA rulebook triggers     → launches the assessment job template for the affected host
3. OPA evaluates policy      → the job POSTs the current facts to the same OPA container
4. Drift evaluated           → Authorized keys injection? Encryption removed? Cert revoked?
5. Remediate/alert           → the OPA decision is stored and drives the response
```

The rulebooks are in `extensions/eda/rulebooks/` (for example `authorized_keys_drift.yml`).

**Drift detection trigger categories:**
| Trigger | File/Resource | Policy Module |
|---------|--------------|---------------|
| SSH key injection | `/root/.ssh/authorized_keys`, `/home/*/.ssh/authorized_keys` | `authorized_keys` |
| Storage encryption change | `/etc/crypttab`, `/etc/fstab`, LUKS volume add/remove | `storage_encryption` |
| Certificate revocation/expiry | `/etc/pki/ca-trust`, `/etc/ssl/certs` | `certificate_validation` |
| Password file modification | `/etc/passwd`, `/etc/shadow` | `pam`, `user_group` |

---

## 📦 Policy Inventory

Counts are policy `.rego` files, tests excluded, at the pinned library commit `847596d7` (counted 2026-12-15). They change with every pin bump; recount with:

```bash
find policies/<dir> -name '*.rego' -not -name '*_test.rego' -not -name 'test_*.rego' -not -path '*/tests/*' | wc -l
```

The whole submodule holds 3,073 `.rego` files, of which 1,236 are policy files and the rest are tests.

### By Library Directory

| Directory | Files | Container |
|----------|-------|-----------|
| `benchmarks/cis` | 449 | opa-security |
| `benchmarks/stig` | 285 | opa-security |
| `benchmarks/scuba`, `nsa_cisa`, `pss` | 11 | opa-security |
| `benchmarks/sap`, `supply_chain` | 16 | no catalogue entry |
| `frameworks/federal` (NIST, FISMA, FedRAMP, CMMC, ...) | 132 | opa-security / opa-compliance / opa-ot |
| `frameworks/management` (ISO 27001, SOC 2, Corporate, ...) | 75 | opa-compliance |
| `frameworks/critical_infrastructure` (NERC-CIP, AMI, IEC 62443, ...) | 59 | opa-ot |
| `frameworks/privacy` (GDPR, HIPAA, ...) | 41 | opa-compliance |
| `frameworks/regional` | 38 | opa-compliance |
| `frameworks/financial` (PCI-DSS, SOX, DORA, ...) | 33 | opa-compliance |
| `frameworks/compliance` | 27 | opa-compliance |
| `frameworks/sovereignty` | 12 | opa-compliance |
| `frameworks/regulatory` | 2 | opa-compliance |
| `governance` (AI Governance, MCP, EU AI Act, ...) | 28 | opa-ot / opa-compliance |
| `enforcement` (Sentinel, Git, ...) | 22 | opa-compliance |
| `threat_detection` | 2 | opa-security |
| `crosswalk` | 4 | not loaded as a framework bundle |

The container of each loadable bundle is the `opa_container` field in `ansible/vars/framework_catalog.yml`.

### CIS Benchmark Coverage

| Platform | Directory under `benchmarks/cis/` | Files |
|----------|-------|---------|
| RHEL 9 | `rhel_9` | 20 |
| RHEL 8 | `rhel_8` | 17 |
| Ubuntu 22.04 | `ubuntu_22_04` | 24 |
| Ubuntu 20.04 | `ubuntu_20_04` | 17 |
| Debian 11 | `debian_11` | 16 |
| Rocky Linux 8 | `rocky_linux_8` | 17 |
| Windows Server 2016 (modular) | `windows_server_2016_modular` | 11 |
| Network Devices | `network_devices` (Arista, Cisco, Fortinet, Juniper, OPNsense, Palo Alto, pfSense, VyOS) | 14 |
| Cloud (AWS/Azure/GCP) | `aws`, `azure`, `gcp` | 3 each |
| Containers (Docker/K8s) | `docker`, `kubernetes` | 2 each |
| PostgreSQL | `postgresql` (v13, v14, v15, v17), `postgresql_16`, `postgresql_18` | 5, 2, 2 |

The directory listing of `policies/benchmarks/cis/` is the full platform list. The number of controls a benchmark evaluates is the `total_controls` field of its report; for CIS RHEL 9, `data.cis_rhel9.main.compliance_report.total_controls` is 352 at the pinned commit.

### Digital Sovereignty Framework

11 domain modules in `policies/frameworks/sovereignty/digital_sovereignty/`; the library declares 140 violation rules between them (`digital_sovereignty_main.rego`):

| Domain | Key Frameworks |
|--------|----------------|
| Data Residency | GDPR Ch.V, IRAP, DPDP |
| Cryptographic Sovereignty | BSI C5, FedRAMP, ENISA |
| Infrastructure Sovereignty | GAIA-X, CLOUD Act mitigation |
| Software Sovereignty | ENISA, SBOM (CycloneDX/SPDX) |
| Operational Sovereignty | IRAP, NCSC, personnel vetting |
| Network Sovereignty | BGP/RPKI, DNSSEC, egress control |
| AI/ML Sovereignty | ENISA AI Act, shadow AI controls |
| Breach Notification Sovereignty | GDPR Art. 33, NIS2, APRA CPS 234 |
| Geopolitical Event Triggers | IRAP, NCSC, country exit procedures |
| DORA | EU Regulation 2022/2554 |
| Cyber Resilience | NIST SP 800-160 Vol. 2, NIST CSF 2.0, ISO 22301 |

Sovereignty levels (ascending): `NON_SOVEREIGN` → `LIMITED_ASSURANCE` → `MODERATE_ASSURANCE` → `HIGH_ASSURANCE` → `SOVEREIGN`

---

## 🗄️ PostgreSQL Database Architecture

### Deployed Schema

The compliance database is PostgreSQL 15. The role `aac_compliance_db` deploys it as a Podman container (port 5432) or, with `aac_db_skip_container_deploy: true`, installs the schema into an external database. The connection is set by `pg_host`, `pg_port`, `pg_db` and `pg_user` in the site configuration.

The tables below are created by `ansible/roles/aac_compliance_db/tasks/schema.yml`. Later files add columns to `compliance_results` (`policy_sha`, `project_sha`, `supersedes`, `chain_seq`, `prev_hash`, `row_hash`) and to `compliance_facts` (`is_baseline`, `baseline_label`). The full, generated list of tables and columns is [`docs/reference/DATABASE_DICTIONARY.md`](../reference/DATABASE_DICTIONARY.md); the design is in [`docs/architecture/DATABASE_ARCHITECTURE.md`](../architecture/DATABASE_ARCHITECTURE.md).

```sql
-- Compliance Results (all framework assessments stored here)
CREATE TABLE IF NOT EXISTS compliance_results (
    id                    SERIAL PRIMARY KEY,
    hostname              VARCHAR(255),
    ip_address            VARCHAR(45),
    framework             VARCHAR(100) NOT NULL,
    policy_name           VARCHAR(255),
    policy_version        VARCHAR(100),
    total_controls        INTEGER,
    passed_controls       INTEGER,
    failed_controls       INTEGER,
    compliance_percentage DECIMAL(5,2),
    compliant             BOOLEAN,
    violations            JSONB,
    metadata              JSONB,
    evaluation_timestamp  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    facts_id              INTEGER
);

-- Compliance Facts (facts collected for one framework)
CREATE TABLE IF NOT EXISTS compliance_facts (
    id              SERIAL PRIMARY KEY,
    hostname        VARCHAR(255) NOT NULL,
    ip_address      VARCHAR(45),
    framework       VARCHAR(100) NOT NULL,
    collected_at    TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    collection_job  INTEGER,
    schema_version  VARCHAR(20) DEFAULT '1.0',
    facts           JSONB NOT NULL
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_results_hostname   ON compliance_results(hostname);
CREATE INDEX IF NOT EXISTS idx_results_framework  ON compliance_results(framework);
CREATE INDEX IF NOT EXISTS idx_results_timestamp  ON compliance_results(evaluation_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_results_compliant  ON compliance_results(compliant);
CREATE INDEX IF NOT EXISTS idx_facts_hostname     ON compliance_facts(hostname);
CREATE INDEX IF NOT EXISTS idx_facts_framework    ON compliance_facts(framework);
CREATE INDEX IF NOT EXISTS idx_facts_collected    ON compliance_facts(collected_at DESC);
CREATE INDEX IF NOT EXISTS idx_facts_gin          ON compliance_facts USING gin(facts);
```

Rows are written only through the roles `aac_store_results` and `aac_store_certification`. `compliance_results` is append-only and hash-chained ([Evidence Immutability](../EVIDENCE_IMMUTABILITY.md)).

### Sample Queries

The values stored in `framework`, `policy_name` and the `metadata` keys depend on the playbook that wrote the row; check them in your own data (`SELECT DISTINCT framework FROM compliance_results;`) before reusing these filters.

```sql
-- Latest results for one framework
SELECT
    hostname,
    framework,
    compliance_percentage,
    evaluation_timestamp
FROM compliance_results
WHERE framework = 'digital_sovereignty'
ORDER BY evaluation_timestamp DESC
LIMIT 10;

-- Compliance trend for a specific framework
SELECT
    DATE_TRUNC('day', evaluation_timestamp) AS day,
    AVG(compliance_percentage) AS avg_pct,
    COUNT(*) AS runs
FROM compliance_results
WHERE framework = 'nerc_cip'
GROUP BY 1 ORDER BY 1 DESC;

-- Latest non-compliant result per system and framework
SELECT DISTINCT ON (hostname, framework)
    hostname,
    framework,
    failed_controls,
    evaluation_timestamp
FROM compliance_results
WHERE compliant = false
ORDER BY hostname, framework, evaluation_timestamp DESC;
```

### Database Sizing Requirements

#### Small Environment (1–100 Nodes)
- **PostgreSQL Instance**: 1 primary (Podman container)
- **CPU**: 4 vCPU
- **Memory**: 8 GB RAM
- **Storage**: 50 GB SSD
- **IOPS**: 3,000
- **Connections**: 100 max
- **Facts Storage**: ~5 GB (≈50 MB per 100 hosts)
- **Backup**: Daily snapshots

#### Medium Environment (100–1,000 Nodes)
- **PostgreSQL Instance**: 1 primary + 1 read replica
- **CPU**: 8 vCPU
- **Memory**: 16 GB RAM
- **Storage**: 200 GB SSD
- **IOPS**: 10,000
- **Connections**: 500 max
- **Facts Storage**: ~50 GB
- **Backup**: Hourly WAL archiving + daily snapshots

#### Large Environment (1,000–10,000 Nodes)
- **PostgreSQL Instance**: 1 primary + 2 read replicas
- **CPU**: 16 vCPU
- **Memory**: 64 GB RAM
- **Storage**: 1 TB SSD
- **IOPS**: 20,000
- **Connections**: 1,000 max (pgBouncer recommended)
- **Facts Storage**: ~500 GB
- **Backup**: Continuous WAL + hourly snapshots

#### Enterprise Environment (10,000+ Nodes)
- **PostgreSQL Instance**: 1 primary + 3+ read replicas (multi-region)
- **CPU**: 32 vCPU
- **Memory**: 128 GB RAM
- **Storage**: 5 TB SSD (auto-scaling)
- **IOPS**: 50,000+
- **Connections**: 5,000 max (pgBouncer HA)
- **Facts Storage**: ~2.5 TB (50,000 hosts × 2yr retention)
- **Backup**: Continuous replication + point-in-time recovery
- **Partitioning**: Monthly table partitions via pg_partman

### PostgreSQL Configuration (Optimized for Compliance Workloads)

```ini
# postgresql.conf

# Memory (for 64 GB host)
shared_buffers = 16GB                    # 25% of RAM
effective_cache_size = 48GB              # 75% of RAM
work_mem = 64MB
maintenance_work_mem = 2GB

# Checkpoint
checkpoint_completion_target = 0.9
wal_buffers = 16MB
max_wal_size = 4GB

# SSD optimization
random_page_cost = 1.1
effective_io_concurrency = 200

# Connections
max_connections = 1000                   # With pgBouncer
shared_preload_libraries = 'pg_stat_statements,auto_explain'

# JSONB optimization
gin_pending_list_limit = 4MB

# Logging
log_min_duration_statement = 1000
log_line_prefix = '%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h '

# Replication (for HA)
wal_level = replica
max_wal_senders = 10
hot_standby = on
```

### Connection Pooling with pgBouncer

```ini
# pgbouncer.ini

[databases]
compliance = host=postgres-primary port=5432 dbname=compliance

[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
auth_type = scram-sha-256
pool_mode = transaction
max_client_conn = 5000
default_pool_size = 100
reserve_pool_size = 25
server_lifetime = 3600
server_idle_timeout = 600
```

---

## 🎯 Complete Environment Sizing Matrix

### Small Environment (1–100 Nodes)

**OPA Tier (3 containers):**
- **Deployment**: All 3 containers on single host (same as AAP controller)
- **CPU**: 1 vCPU per container (3 vCPU total)
- **Memory**: 1 GB RAM per container (3 GB total)
- **Storage**: 5 GB SSD per container
- **Policy Evaluation**: ~100 evaluations/sec combined
- **Response Time**: <50ms

**PostgreSQL Tier:**
- **Database**: 1 primary instance (Podman container, co-located)
- **CPU**: 4 vCPU
- **Memory**: 8 GB RAM
- **Storage**: 50 GB SSD, 3,000 IOPS

**AAP Tier:**
- **AAP Workers**: 1 execution node (AAP controller)
- **CPU**: 4 vCPU
- **Memory**: 8 GB RAM
- **Facts Collection Frequency**: Weekly
- **Concurrent Collections**: 10 hosts
- **Execution Environment**: the `ee_image` set in the environment profile (definition: `ansible/execution-environments/aac-compliance-ee/`)

**High Availability**: Optional
**Estimated Monthly Cost**: $200–400 (AWS/Azure)

---

### Medium Environment (100–1,000 Nodes)

**OPA Tier (3 containers):**
- **Deployment**: 3 containers on dedicated OPA host (separate from AAP)
- **CPU**: 2 vCPU per container (6 vCPU total)
- **Memory**: 4 GB RAM per container (12 GB total)
- **Storage**: 25 GB SSD per container
- **Policy Evaluation**: ~500 evaluations/sec combined
- **Response Time**: <100ms

**PostgreSQL Tier:**
- **Database**: 1 primary + 1 read replica
- **CPU**: 8 vCPU
- **Memory**: 16 GB RAM
- **Storage**: 200 GB SSD, 10,000 IOPS
- **Backup**: Hourly WAL archiving

**AAP Tier:**
- **AAP Workers**: 2–4 execution nodes
- **CPU**: 4 vCPU per worker
- **Memory**: 8 GB RAM per worker
- **Facts Collection Frequency**: Daily
- **Concurrent Collections**: 50 hosts

**High Availability**: Required
**Estimated Monthly Cost**: $800–1,500 (AWS/Azure)

---

### Large Environment (1,000–10,000 Nodes)

**OPA Tier (3 container sets, each load-balanced):**
- **Deployment**: 3–5 instances per container type (9–15 total)
- **CPU**: 4 vCPU per instance
- **Memory**: 8 GB RAM per instance
- **Storage**: 50 GB SSD per instance
- **Policy Evaluation**: ~2,000 evaluations/sec combined
- **Response Time**: <200ms
- **Load Balancer**: HAProxy or NGINX in front of each container type

**PostgreSQL Tier:**
- **Database**: 1 primary + 2 read replicas
- **CPU**: 16 vCPU
- **Memory**: 64 GB RAM
- **Storage**: 1 TB SSD, 20,000 IOPS
- **Connection Pooling**: pgBouncer required

**AAP Tier:**
- **AAP Workers**: 4–8 execution nodes
- **CPU**: 8 vCPU per worker
- **Memory**: 16 GB RAM per worker
- **Facts Collection Frequency**: Daily (staggered by host group)
- **Concurrent Collections**: 100 hosts

**High Availability**: Multi-zone
**Estimated Monthly Cost**: $3,000–6,000 (AWS/Azure)

---

### Enterprise Environment (10,000+ Nodes)

**OPA Tier (auto-scaling per container type):**
- **Deployment**: 5–15+ instances per container type (15–45 total), Kubernetes HPA
- **CPU**: 8 vCPU per instance
- **Memory**: 16 GB RAM per instance
- **Storage**: 100 GB SSD per instance
- **Policy Evaluation**: ~5,000+ evaluations/sec combined
- **Response Time**: <300ms
- **Deploy on**: OpenShift or Kubernetes with HPA

**PostgreSQL Tier:**
- **Database**: 1 primary + 3+ read replicas (multi-region)
- **CPU**: 32 vCPU
- **Memory**: 128 GB RAM
- **Storage**: 5 TB SSD (auto-scaling), 50,000+ IOPS
- **Partitioning**: Monthly table partitions
- **Connection Pooling**: pgBouncer with HA

**AAP Tier:**
- **AAP Workers**: 10+ execution nodes (auto-scaling)
- **CPU**: 16 vCPU per worker
- **Memory**: 32 GB RAM per worker
- **Facts Collection Frequency**: Daily (continuous rolling window)
- **Concurrent Collections**: 500 hosts

**High Availability**: Global multi-region
**Estimated Monthly Cost**: $10,000–25,000 (AWS/Azure)

---

## 🏗️ Deployment Models

### Model 1: Single-Host (Development / Demo)

All components on one RHEL 9 host:

```
┌─────────────────────────────────────────┐
│       <aac-host> (8 vCPU, 32 GB)        │
│                                         │
│  ┌──────────┐ ┌──────────┐ ┌─────────┐ │
│  │   AAP    │ │ PostgreSQL│ │ Grafana │ │
│  │  (443)   │ │  (5432)  │ │ (3000)  │ │
│  └──────────┘ └──────────┘ └─────────┘ │
│                                         │
│  ┌──────────┐ ┌──────────┐ ┌─────────┐ │
│  │opa-sec   │ │opa-comp  │ │ opa-ot  │ │
│  │  (8181)  │ │  (8182)  │ │ (8183)  │ │
│  └──────────┘ └──────────┘ └─────────┘ │
│                                         │
│  ┌──────────┐                           │
│  │MCP Server│                           │
│  │  (8004)  │                           │
│  └──────────┘                           │
└─────────────────────────────────────────┘
```

**All components run as Podman containers.** The role `aac_opa_containers` (playbook `ansible/playbooks/deploy_opa_containers.yml`) creates the three OPA containers, each with a systemd unit. Suitable for proof-of-concept and demos up to ~100 nodes.

Setting `replicas` above 1 for a container in `aac_opa_containers` starts that many instances on backend ports (security from 8191, compliance from 8201, OT from 8211) and puts HAProxy on the container's usual port, so callers do not change.

### Model 2: OpenShift / Kubernetes

Each OPA container type runs as its own Deployment and Service. In the OpenShift profiles the playbooks reach them by Service name, all on 8181:

```yaml
# ansible/vars/profiles/rhpds.yml, lab.yml
opa_security_url:   "http://opa-security.aac.svc.cluster.local:8181"
opa_compliance_url: "http://opa-compliance.aac.svc.cluster.local:8181"
opa_ot_url:         "http://opa-ot.aac.svc.cluster.local:8181"
```

The manifest `install/existing-aap/extended/ocp/8-aac-opa.yml` deploys the three Deployments, Services and Routes; in that manifest the Services listen on 8181, 8182 and 8183. Use the ports of the manifest you deploy, and set them in the profile.

A Service per type lets each one scale independently.

### Model 3: Distributed Enterprise

Dedicated nodes per tier with load balancers in front of each OPA container type:

```
Internet / Corporate Network
         │
         ▼
┌─────────────────────────────────────────────────┐
│                AAP Controller Cluster            │
│           (HA — 2+ controllers + mesh)           │
└─────────────────┬───────────────────────────────┘
                  │
    ┌─────────────┼──────────────┐
    ▼             ▼              ▼
┌──────────┐  ┌──────────┐  ┌──────────┐
│ LB:8181  │  │ LB:8182  │  │ LB:8183  │
│ (sec)    │  │ (comp)   │  │ (ot)     │
│ 3-5 pods │  │ 3-5 pods │  │ 1-3 pods │
└──────────┘  └──────────┘  └──────────┘
                  │
                  ▼
      ┌──────────────────────┐
      │  PostgreSQL HA       │
      │  Primary + Replicas  │
      │  pgBouncer pooler    │
      └──────────────────────┘
```

---

## 🏗️ Horizontal Scaling (Kubernetes / OpenShift)

### OPA Deployment per Container Type

```yaml
---
# opa-compliance deployment (scales independently from opa-security)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: opa-compliance
spec:
  replicas: 3
  selector:
    matchLabels:
      app: opa-compliance
  template:
    metadata:
      labels:
        app: opa-compliance
    spec:
      containers:
      - name: opa
        image: <opa-image>   # the OPA image your install uses (role default: aac_opa_image)
        ports:
        - containerPort: 8181
        args:
          - "run"
          - "--server"
          - "--addr=0.0.0.0:8181"
        resources:
          requests:
            cpu: "2"
            memory: "4Gi"
          limits:
            cpu: "8"
            memory: "16Gi"
        livenessProbe:
          httpGet:
            path: /health
            port: 8181
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /health?ready=true
            port: 8181
          initialDelaySeconds: 5
          periodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: opa-compliance
spec:
  type: ClusterIP
  selector:
    app: opa-compliance
  ports:
  - port: 8182
    targetPort: 8181
```

### Horizontal Pod Autoscaler

```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: opa-compliance-hpa
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: opa-compliance
  minReplicas: 3
  maxReplicas: 20
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
  - type: Resource
    resource:
      name: memory
      target:
        type: Utilization
        averageUtilization: 80
  behavior:
    scaleUp:
      stabilizationWindowSeconds: 30
      policies:
      - type: Percent
        value: 100
        periodSeconds: 15
    scaleDown:
      stabilizationWindowSeconds: 300
```

### AAP site_config.yml for Scaled Deployment

```yaml
# ansible/vars/site_config.yml

# Point to load-balanced OPA endpoints (or OpenShift routes)
opa_security_url:    "http://opa-security-lb:8181"
opa_compliance_url:  "http://opa-compliance-lb:8182"
opa_ot_url:          "http://opa-ot-lb:8183"

# resolve_opa_url.yml reads this dict, so it must point at the same endpoints
opa_endpoints:
  security:    "{{ opa_security_url }}"
  compliance:  "{{ opa_compliance_url }}"
  ot:          "{{ opa_ot_url }}"

# AAP
aap_url:              "https://aap-controller.internal"
aap_project_name:     "Compliance Automation"
aap_inventory_name:   "Compliance Infrastructure"
aap_ee_name:          "AAC Compliance EE"
aap_vault_credential_name: "Ansible Vault"

# PostgreSQL
pg_host:    "postgres-pgbouncer.internal"
pg_port:    6432
pg_db:      "compliance"
```

---

## 📊 Performance Benchmarks

### Policy Evaluation Performance (Per OPA Container)

| Environment | Policies | Rules | Eval Time | Memory | CPU |
|-------------|----------|-------|-----------|--------|-----|
| 100 nodes | 42 | ~800 | 10–20ms | 1 GB | 20% |
| 1,000 nodes | 42 | ~800 | 20–50ms | 2 GB | 40% |
| 10,000 nodes | 42 | ~800 | 50–100ms | 4 GB | 60% |
| 50,000 nodes | 42 | ~800 | 100–200ms | 8 GB | 75% |

> Note: these figures were recorded for a container holding 42 policies and have not been re-measured. opa-security holds the largest policy set (the CIS and STIG benchmarks) and will trend higher for RHEL 9 assessments. OPA is not called from the managed host: the playbook posts the collected facts from the controller or execution node, once per host per assessment, so evaluation load scales with hosts × frameworks × run frequency.

### AAP Fact Collection Throughput

| Forks | Hosts/min | 1,000 Hosts | 10,000 Hosts |
|-------|-----------|-------------|--------------|
| 10 | 10 | 100 min | 1,000 min |
| 50 | 50 | 20 min | 200 min |
| 100 | 100 | 10 min | 100 min |
| 500 | 500 | 2 min | 20 min |

### Digital Sovereignty Assessment Timing

Full assessment (all 11 domains; figures recorded when the assessment had 7 domains) against opa-compliance:
- **Avg job time**: 15–25 seconds (includes one OPA query per domain + PostgreSQL INSERT)
- **OPA query time**: 2–5ms per domain
- **Bottleneck**: AAP task overhead, not OPA evaluation

---

## 🔧 Optimization Strategies

### 1. Policy Loading — Use AAP Job Template

Don't reload policies manually. Use the AAP job template:

```
AAP → Templates → AAC - Load OPA Policies
```

The template runs `ansible/playbooks/load_opa_policies.yml`, which loads policies from the project checkout into the three containers. By default (`source: database`) it loads the tenant's enabled set: the catalogue baseline (`enabled_by_default: true` in `ansible/vars/framework_catalog.yml`) plus the frameworks that discovery enrolled and the customer selected. `source: all` loads every framework and is an explicit choice for lab and demo builds. Each run also removes policy IDs that are in OPA but not in the set it loaded (`reconcile: true`). It also pushes the site waivers and the library's golden benchmark parameters as OPA data. Run it after the AAP project has synced a change of the `policies/` pin.

### 2. Bundle Management Optimization

```yaml
# OPA config.yaml for bundle-based policy loading (production alternative to REST API)
bundles:
  compliance-policies:
    resource: "/v1/bundles/policies"
    persist: true
    polling:
      min_delay_seconds: 300
      max_delay_seconds: 600
    caching:
      max_size_bytes: 1073741824  # 1 GB cache
```

### 3. Memory Optimization

```yaml
# Kubernetes env vars for OPA container
env:
  - name: GOMEMLIMIT
    value: "14GiB"  # Leave 2 GB headroom for OS
  - name: GOGC
    value: "100"    # Standard GC pressure
```

### 4. Decision Logging (Production)

```yaml
decision_logs:
  console: false  # Disable console logging in production
  service: "decision-log-service"
  reporting:
    min_delay_seconds: 60
    max_delay_seconds: 120
    upload_size_limit_bytes: 1048576
  mask_decision: true
```

### 5. NGINX Load Balancer for OPA Containers

```nginx
upstream opa_compliance {
    least_conn;
    keepalive 32;
    server opa-compliance-1:8181 max_fails=3 fail_timeout=30s;
    server opa-compliance-2:8181 max_fails=3 fail_timeout=30s;
    server opa-compliance-3:8181 max_fails=3 fail_timeout=30s;
}

server {
    listen 8182;
    location / {
        proxy_pass http://opa_compliance;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_connect_timeout 5s;
        proxy_read_timeout 10s;
    }
}
```

---

## 🌐 Multi-Region Deployment

For global enterprises with Digital Sovereignty requirements, deploy OPA containers in-region to keep policy evaluation within the approved jurisdiction:

```yaml
# AU Region — for IRAP/Digital Sovereignty assessments
opa_compliance_au: "http://opa-compliance.ap-southeast-2.internal:8182"

# EU Region — for GDPR/ENISA assessments
opa_compliance_eu: "http://opa-compliance.eu-central-1.internal:8182"

# US Region — for FedRAMP/FISMA assessments
opa_compliance_us: "http://opa-compliance.us-east-1.internal:8182"
```

> **Digital Sovereignty note**: When assessing digital sovereignty, the OPA container itself must run in the approved jurisdiction. Sending regulated data to an OPA instance in a foreign region violates the very controls being evaluated.

### Traffic Routing (Istio)

```yaml
apiVersion: networking.istio.io/v1beta1
kind: VirtualService
metadata:
  name: opa-compliance-routing
spec:
  hosts:
  - opa-compliance
  http:
  - match:
    - headers:
        jurisdiction: { exact: AU }
    route:
    - destination: { host: opa-compliance-au }
  - match:
    - headers:
        jurisdiction: { exact: EU }
    route:
    - destination: { host: opa-compliance-eu }
  - route:
    - destination: { host: opa-compliance-us }
      weight: 100
```

---

## 📈 Monitoring and Metrics

### Prometheus Scrape Config

```yaml
scrape_configs:
- job_name: 'opa-security'
  static_configs:
  - targets: ['opa-security:8181']
  metrics_path: /metrics

- job_name: 'opa-compliance'
  static_configs:
  - targets: ['opa-compliance:8182']
  metrics_path: /metrics

- job_name: 'opa-ot'
  static_configs:
  - targets: ['opa-ot:8183']
  metrics_path: /metrics
```

### Key Grafana PromQL Queries

```promql
# Request rate per container
rate(opa_http_request_duration_seconds_count[5m])

# 95th percentile latency
histogram_quantile(0.95, rate(opa_http_request_duration_seconds_bucket[5m]))

# Error rate
rate(opa_http_request_duration_seconds_count{code!~"2.."}[5m]) /
rate(opa_http_request_duration_seconds_count[5m])

# Policy count per container
opa_info
```

### Grafana Compliance Dashboards

AAC ships with pre-built Grafana dashboards connected to PostgreSQL (`grafana/dashboards/`):

| Dashboard UID | Name | Data Source |
|---------------|------|-------------|
| `aac-compliance-001` | AAC Infrastructure Compliance | PostgreSQL |
| `ami-compliance-001` | AMI Compliance Dashboard | PostgreSQL |
| `ami-001` | AMI / Smart Grid Compliance Dashboard | PostgreSQL |
| `digital-sovereignty-001` | Digital Sovereignty Compliance | PostgreSQL |
| `ncsc-caf-001` | NCSC CAF 4.0 Compliance Dashboard | PostgreSQL |
| `nerc-cip-001` | NERC CIP Compliance Dashboard | PostgreSQL |
| `nerc-cip-unified` | NERC-CIP — AAC + OpenShift Compliance Operator | PostgreSQL |
| `aac-tech-debt-001` | AAC Technical Debt Heatmap | PostgreSQL |

Access at the `grafana_url` of your site configuration (default port 3000). The admin password is `grafana_admin_password` in the vault.

---------------|------|-------------|
| `aac-compliance-001` | AAC Compliance Overview | PostgreSQL |
| `ami-compliance-001` | AMI / Smart Metering | PostgreSQL |
| `nerc-cip-001` | NERC-CIP Critical Infrastructure | PostgreSQL |

Access at: `http://<opa-host>:3000` (admin / $GRAFANA_PASSWORD)

---

## 🔄 Disaster Recovery

### Policy Backup

OPA policies live in git — the repository IS the backup:

```bash
# Policies are in git; recovery is a fresh load
git clone https://github.com/ansible-automated-compliance/aac.git

# Reload all policies via AAP
# Templates → AAC - Load OPA Policies → Launch
```

### Container Recovery

```bash
# Recreate all three OPA containers
# Templates → AAC - Deploy OPA Containers → Launch

# Or manually with podman, as the role aac_opa_containers does it.
# OPA_IMAGE is the role's aac_opa_image; /etc/opa is aac_opa_policy_base_dir.
podman run -d --name opa-security   -p 8181:8181 --restart=always \
  -v /etc/opa/security:/policies:ro,z   "$OPA_IMAGE" run --server --addr :8181 /policies
podman run -d --name opa-compliance -p 8182:8181 --restart=always \
  -v /etc/opa/compliance:/policies:ro,z "$OPA_IMAGE" run --server --addr :8181 /policies
podman run -d --name opa-ot         -p 8183:8181 --restart=always \
  -v /etc/opa/ot:/policies:ro,z         "$OPA_IMAGE" run --server --addr :8181 /policies
```

### PostgreSQL Backup

```bash
# AAP backup (before any DB changes):
cd <aap-containerized-setup-bundle-dir>
ansible-playbook -i inventory \
  collections/ansible_collections/ansible/containerized_installer/playbooks/backup.yml

# Manual PostgreSQL backup (container name: aac_db_container_name, default "postgresql"):
podman exec postgresql pg_dump -U postgres compliance | \
  gzip > compliance-$(date +%Y%m%d).sql.gz

# Or the shipped script, which backs up the vault file and the compliance database:
scripts/backup.sh --dest ~/aac-backups
```

---

## 💰 Cost Optimization

### Instance Sizing (AWS EC2 Reference)

| Instance | vCPU | Memory | Monthly | Recommended Use |
|----------|------|--------|---------|----------------|
| t3.medium | 2 | 4 GB | $30 | Development OPA container |
| t3.large | 2 | 8 GB | $60 | Single OPA container, small env |
| m5.large | 2 | 8 GB | $70 | OPA container, medium env |
| m5.xlarge | 4 | 16 GB | $140 | Per OPA container, large env |
| m5.2xlarge | 8 | 32 GB | $280 | Enterprise OPA container |
| r5.xlarge | 4 | 32 GB | $185 | PostgreSQL primary |
| r5.2xlarge | 8 | 64 GB | $370 | PostgreSQL large env |

### Spot Instance Strategy

OPA is stateless — all policy state is re-loadable from git. Spot instances are safe for OPA containers (not for PostgreSQL primary):

```yaml
# Karpenter provisioner — prefer spot for OPA workloads
spec:
  requirements:
    - key: "karpenter.sh/capacity-type"
      operator: In
      values: ["spot", "on-demand"]
  weight: 10  # Prefers spot
```

---

## 🚨 Troubleshooting

### Check Container Health

```bash
# Verify all three OPA containers healthy (single-host ports; use your profile's URLs otherwise)
curl -s http://<opa-host>:8181/health && echo " opa-security OK"
curl -s http://<opa-host>:8182/health && echo " opa-compliance OK"
curl -s http://<opa-host>:8183/health && echo " opa-ot OK"

# Policy counts
curl -s http://<opa-host>:8181/v1/policies | python3 -c "import sys,json; print('security:', len(json.load(sys.stdin)['result']))"
curl -s http://<opa-host>:8182/v1/policies | python3 -c "import sys,json; print('compliance:', len(json.load(sys.stdin)['result']))"
curl -s http://<opa-host>:8183/v1/policies | python3 -c "import sys,json; print('ot:', len(json.load(sys.stdin)['result']))"
```

### Reload Policies After git Push

Always push to git before syncing AAP — AAP pulls from GitHub:

```bash
git push origin main
# Then: AAP → Projects → Compliance Automation → Sync
# Then: AAP → Templates → AAC - Load OPA Policies → Launch
```

### High Latency

```bash
# Check OPA metrics
curl http://<opa-host>:8182/metrics | grep latency

# Check container resource usage
podman stats opa-compliance --no-stream
```

### Policy Evaluation Returns Empty Result

Common causes:
1. **Policy not loaded** — check `GET /v1/policies` for the policy ID
2. **Wrong container** — Digital Sovereignty is on the compliance container, not the security container; let `resolve_opa_url.yml` choose
3. **Rego v1 `report` undefined** — query package root, not `/report` suffix (known Rego v1 behavior)
4. **Input structure mismatch** — verify `input` key wraps the data in POST body

---

## 📋 Capacity Planning Checklist

- [ ] Three OPA containers sized and deployed (security / compliance / OT)
- [ ] The enabled frameworks loaded via the job template AAC - Load OPA Policies
- [ ] PostgreSQL schema initialized (job template AAC - Initialize PostgreSQL Database)
- [ ] Grafana dashboards deployed (`grafana/dashboards/`) and checked with `ansible/playbooks/grafana_dashboard_coverage.yml`
- [ ] AAP execution environment set to the `ee_image` of the environment profile
- [ ] Vault credential attached to all assessment job templates
- [ ] Auto-scaling configured (if Kubernetes/OpenShift deployment)
- [ ] Load balancers configured per OPA container type (large+ environments)
- [ ] PostgreSQL pgBouncer deployed (large+ environments)
- [ ] Backup and DR procedures tested
- [ ] Monitoring (Prometheus/Grafana) operational
- [ ] Network bandwidth to OPA containers verified (<10ms latency)
- [ ] Load testing conducted at target concurrent assessment volume

---

This guide was written for AAC v2.3.x (March 2026) and reviewed against AAC 2.8.0 on 2026-12-15.
For installation, see [`install/README.md`](../../install/README.md).
For the job templates an install creates, see the install path you used under `install/`.
