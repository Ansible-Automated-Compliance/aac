# AAP + OPA + PostgreSQL Integration Architecture

**Version:** 2.1
**Last Updated:** March 27, 2026
**Last reviewed:** 2026-12-15
**Owner:** Tim Coulter & Claude AI
**Review Cycle:** Quarterly

> [!NOTE]
> **Not re-verified (2026-12-15):** the per-system fact size (about 180 KB) and the dated environment record in the last section — these can only be measured on a running controller, OPA and database. Everything else was checked against the tree on that date.

---

## 🏗️ Architecture Overview

AAC is a **policy-as-code compliance platform** built on three tightly integrated components: Ansible Automation Platform (AAP; 2.6 or later, 2.7 is the reference) for orchestration and fact collection, Open Policy Agent (OPA) for policy evaluation, and PostgreSQL for historical compliance tracking. An MCP client such as Claude Code integrates via an OPA-governed MCP server whose tools are generated from the AAP Controller OpenAPI document and served over streamable HTTP (see [AAP MCP Server Capabilities](../reference/AAP_MCP_CAPABILITIES.md)).

### Services

The table shows a single-host container deployment (`ansible/roles/aac_opa_containers`, `aac_compliance_db`, `aac_mcp_server`). On OpenShift the three OPA services are told apart by name and each listens on 8181; playbooks never carry a literal OPA URL in either case (see *Routing* below).

| Service | Host:Port | Protocol | Purpose |
|---------|-----------|----------|---------|
| AAP Gateway | `<controller-host>`:443 | HTTPS | Controller API, EDA, Hub |
| OPA security service (`opa-security`) | `<opa-host>`:8181 | HTTP | CIS, NIST, STIGs |
| OPA compliance service (`opa-compliance`) | `<opa-host>`:8182 | HTTP | ISO 27001, SOC 2, PCI-DSS, SOX, FISMA, enforcement gates, sovereignty |
| OPA OT service (`opa-ot`) | `<opa-host>`:8183 | HTTP | NERC-CIP, AMI, IEC 62443, AI governance |
| MCP Server | `<mcp-host>`:8004 | HTTP (streamable, `/mcp`) | MCP client integration |
| PostgreSQL | `<db-host>`:5432 | TCP | Compliance facts + results (internal only) |
| Grafana | `<grafana-host>`:3000 | HTTP | Compliance dashboards |

How many policy bundles each service can load is defined by `ansible/vars/framework_catalog.yml`: 53 bundles for security, 41 for compliance and 8 for OT at 2026-12-15 (102 in all, 9 of them enabled by default). A new install loads the default set plus what discovery and the operator add, never every bundle.

---

## 🔄 Data Flow Architecture

AAC scans technology components with Ansible fact gathering and has two ways of taking the facts to OPA:

- **Assess in one job.** A framework playbook such as `ansible/playbooks/cis_rhel9_assessment.yml` collects facts from the host, builds the OPA input, posts it to the resolved OPA service and stores the result through the `aac_store_results` role.
- **Evaluate stored facts.** `ansible/playbooks/aac_gather_facts.yml` stores facts in the `host_facts` and `compliance_facts` tables; `ansible/playbooks/evaluate_stored_facts.yml` later reads the snapshots from `compliance_facts` and evaluates them against OPA with no connection to the host. In this pattern OPA is not on the collection path, so evaluation volume follows query frequency, not managed host count.

The diagram shows the stored-facts pattern.

### Batch Compliance Assessment (Stored-Facts Path)

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              AAP Controller                             │
│                                                                          │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  1. FACT COLLECTION (SSH/WinRM)                                  │    │
│  │     AAP playbooks gather system state from managed hosts         │    │
│  │     (filesystem mounts, services, SSH config, users, ...)        │    │
│  └────────────────────────────┬────────────────────────────────────┘    │
│                               │                                          │
│                               ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  2. FACT STORAGE (PostgreSQL :5432)                              │    │
│  │     host_facts + compliance_facts (JSONB, ~180 KB/system)        │    │
│  └────────────────────────────┬────────────────────────────────────┘    │
│                               │                                          │
│        ┌──────────────────────┼──────────────────────┐                  │
│        ▼                      ▼                       ▼                  │
│  ┌──────────┐          ┌──────────┐           ┌──────────┐              │
│  │  3. OPA  │          │  3. OPA  │           │  3. OPA  │              │
│  │ Security │          │Compliance│           │   OT     │              │
│  │ service  │          │ service  │           │ service  │              │
│  └────┬─────┘          └────┬─────┘           └────┬─────┘              │
│       │                     │                       │                    │
│       └─────────────────────┼───────────────────────┘                   │
│                             ▼                                            │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  4. RESULT STORAGE (PostgreSQL :5432)                            │    │
│  │     compliance_results via the aac_store_results role            │    │
│  └────────────────────────────┬────────────────────────────────────┘    │
│                               │                                          │
│                               ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  5. REPORTING (Grafana :3000 → PostgreSQL)                       │    │
│  │     Historical trends, audit evidence, executive dashboards      │    │
│  └─────────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────┘
```

### EDA Drift Detection (Secondary Path)

For high-priority security events, Event-Driven Ansible (EDA) rulebooks in `extensions/eda/rulebooks/` launch an assessment job template for the affected host without waiting for a scheduled batch run. `authorized_keys_drift.yml`, for example, watches `authorized_keys` files and launches the "CIS RHEL 9 Assessment" job template limited to the host that changed, throttled to once a minute per host:

```
  File system change detected (ansible.eda.file_watch)
          │
          ▼
  EDA rulebook fires → run_job_template, limited to the host
          │
          ▼
  The assessment collects current state and posts it to the OPA service
          │
          ├─→ COMPLIANT → result stored in PostgreSQL
          └─→ VIOLATION → result stored; alert or remediation workflow follows

  Trigger categories:
  ┌──────────────────────────────────────────────────────────────────┐
  │ /root/.ssh/authorized_keys, /home/*/.ssh/authorized_keys        │
  │   → authorized_keys module: detect injected SSH keys             │
  │                                                                   │
  │ /etc/crypttab, /etc/fstab, LUKS volume changes                  │
  │   → storage_encryption module: detect encryption bypass          │
  │                                                                   │
  │ /etc/pki/ca-trust, /etc/ssl/certs                               │
  │   → certificate_validation module: detect rogue CAs              │
  │                                                                   │
  │ /etc/passwd, /etc/shadow, /etc/sudoers                          │
  │   → user_group + sudo modules: detect privilege escalation       │
  └──────────────────────────────────────────────────────────────────┘
```

---

## 🧱 Component Architecture

### Full Stack Diagram

```
┌──────────────────────────────────────────────────────────────────┐
│                      Claude Code / AI Agents                      │
│  • MCP Server integration                                         │
│  • Natural language automation                                    │
│  • Intelligent policy management                                  │
└────────────────────────────┬─────────────────────────────────────┘
                             │ HTTP :8004 /mcp
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│              MCP Server (Model Context Protocol)                   │
│  • AAP Controller API bridge — tools from the OpenAPI document   │
│  • GET and POST operations only; privileged operations removed    │
│  • Every call checked by OPA and written to the decision log      │
└────────────────────────────┬─────────────────────────────────────┘
                             │ HTTPS :443
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│              Ansible Automation Platform                           │
│  • Automation Controller — REST API, RBAC, scheduling             │
│  • Event-Driven Ansible (EDA) — drift detection rulebooks         │
│  • Automation Hub — execution environment registry                │
│  • Execution Environments — aac-compliance-ee and others         │
└──────┬──────────────────┬──────────────────────────┬─────────────┘
       │                  │                           │
       │ fact collection  │ policy evaluation         │ results storage
       │ SSH/WinRM        │ HTTP REST                 │ TCP
       ▼                  ▼                           ▼
┌─────────────┐  ┌────────────────────────────┐  ┌───────────────┐
│   Managed   │  │  Three-Container OPA Tier   │  │  PostgreSQL   │
│   Systems   │  │                             │  │     :5432     │
│             │  │  opa-security               │  │               │
│  RHEL 9     │  │    CIS, NIST, STIGs         │  │ host_facts    │
│  Ubuntu     │  │                             │  │ (JSONB)       │
│  Windows    │  │  opa-compliance             │  │               │
│  AWS EC2    │  │    ISO 27001, SOC 2,        │  │ compliance_   │
│  Kubernetes │  │    PCI-DSS, FISMA,          │  │ results       │
│  Network    │  │    enforcement gates        │  │ (JSONB)       │
│  OT/SCADA   │  │                             │  │               │
│             │  │  opa-ot                     │  │ compliance_   │
│             │  │    NERC-CIP, AMI, AI Gov    │  │ certifications│
│             │  │                             │  │ sidecar_      │
│             │  │                             │  │ datasets      │
└─────────────┘  └────────────────────────────┘  └───────────────┘
```

---

## 🗄️ Three-Container OPA Architecture

### Routing

Playbooks set `framework` and include `ansible/tasks/resolve_opa_url.yml`. The task looks the framework key up in `opa_framework_map` (security, compliance or ot), maps that name through `opa_endpoints`, and sets `opa_server_url`. Both maps come from the site configuration (`ansible/vars/site_config.yml.example` shows their shape) or the environment profile in `ansible/vars/profiles/`.

### Service Assignment by Framework

| Service | Port on a single host | Frameworks |
|-----------|------|-----------|
| `opa-security` | 8181 | CIS Benchmarks, NIST SP 800-53, DISA STIGs, cloud, containers, network, crypto miner detection |
| `opa-compliance` | 8182 | ISO 27001, SOC 2, PCI-DSS, SOX, FISMA, corporate, enforcement gates (Ansible, Terraform, Dockerfile, Kubernetes), Digital Sovereignty |
| `opa-ot` | 8183 | NERC-CIP (CIP-002–015), AMI/Smart Metering, IEC 62443, AI Governance |

The authoritative assignment is `opa_framework_map`; the table lists the main groups.

### Key OPA Endpoints

Paths are relative to the resolved `opa_server_url`. The standard report address for a framework is `/v1/data/<framework key>/main/compliance_report`.

| Framework | Service | Endpoint |
|-----------|-----------|---------|
| CIS RHEL 9 (report stored by the assessment playbook) | opa-security | `POST /v1/data/cis_rhel9/main/compliance_report` |
| CIS RHEL 9 (summary object) | opa-security | `POST /v1/data/cis_rhel9/compliance_assessment` |
| CIS RHEL 9 Extended Hardening | opa-security | `POST /v1/data/cis_rhel9/extended_hardening_summary` |
| CIS RHEL 9 Storage Encryption | opa-security | `POST /v1/data/cis_rhel9/storage_encryption/compliance_report` |
| CIS RHEL 9 Certificate Validation | opa-security | `POST /v1/data/cis_rhel9/certificate_validation/compliance_report` |
| CIS RHEL 9 Authorized Keys (EDA) | opa-security | `POST /v1/data/cis_rhel9/authorized_keys/compliance_report` |
| NIST SP 800-53 | opa-security | `POST /v1/data/nist_800_53/main/compliance_report` |
| ISO 27001 | opa-compliance | `POST /v1/data/iso27001/main/compliance_report` |
| SOC 2 | opa-compliance | `POST /v1/data/soc2/main/compliance_report` |
| Digital Sovereignty | opa-compliance | `POST /v1/data/digital_sovereignty/<domain>` |
| Enforcement gate (Ansible) | opa-compliance | `POST /v1/data/sentinel/ansible/result` |
| Enforcement gate (Terraform) | opa-compliance | `POST /v1/data/sentinel/terraform/result` |
| NERC-CIP (full) | opa-ot | `POST /v1/data/nerc_cip_main` |
| CIP-015 INSM | opa-ot | `POST /v1/data/nerc_cip_cip015/cip_015_compliance_report` |
| AI Governance | opa-ot | `POST /v1/data/ai_governance` |
| MCP tool-call governance | the service the MCP server's `OPA_URL` points at | `POST /v1/data/ai_governance/mcp/response` |

### Policy Library Structure

The `policies/` directory is a **git submodule** → [ynotbhatc/rego_policy_libraries](https://github.com/ynotbhatc/rego_policy_libraries). Counts below were measured at the commit pinned on 2026-12-15 and change with every pin bump; recount with `find policies -name '*.rego'`.

```
policies/                          ← submodule (1,236 policy files, 3,073 incl. tests)
├── benchmarks/
│   ├── cis/                       ← CIS Benchmarks (449 policy files)
│   │   ├── rhel_9/                ← 20 files: 14 core sections + Level 2 + 3 extended hardening
│   │   │                              (storage_encryption, certificate_validation,
│   │   │                               authorized_keys) + complete rollup + main report
│   │   ├── rhel_8/                ← 17 files
│   │   ├── ubuntu_22_04/          ← 24 files
│   │   ├── windows_server_*/      ← Server 2016/2019/2022/2025, Windows 10/11 (modular)
│   │   ├── aws/ azure/ gcp/ oci/  ← cloud foundations
│   │   ├── docker/ kubernetes/ openshift/ eks/ aks/ gke/
│   │   ├── mysql/ oracle/ postgresql*/ sql_server_*/
│   │   └── network_devices/       ← Cisco, Juniper, Palo Alto, Fortinet, Arista, pfSense, OPNsense, VyOS
│   ├── stig/                      ← DISA STIGs (285 policy files)
│   └── nsa_cisa/ pss/ sap/ scuba/ supply_chain/
│
├── frameworks/
│   ├── federal/                   ← NIST, FISMA, FedRAMP, CMMC, PQC, …
│   ├── management/                ← ISO 27001, SOC 2, Corporate, …
│   ├── financial/                 ← PCI-DSS, SOX, DORA, …
│   ├── privacy/                   ← GDPR, HIPAA, …
│   ├── critical_infrastructure/   ← NERC-CIP, IEC 62443, AMI/NIST IR 7628, NIST 800-82
│   ├── compliance/ regional/ regulatory/
│   └── sovereignty/               ← Digital Sovereignty
│
├── enforcement/                   ← gates: Ansible, Terraform, Dockerfile, Kubernetes, Git, …
├── governance/                    ← AI governance, MCP tool-call enforcement, …
└── threat_detection/              ← Crypto miner detection
```

---

## 🔑 CIS RHEL 9 Policy Architecture

The policy implements CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0 (`policies/benchmarks/cis/rhel_9/`). The number of controls in a report is not fixed: `total_controls` is the count of recommendations applicable to the profile selected by `input.profile` (`level1_server`, `level2_server`, `level1_workstation`, `level2_workstation`). Measured coverage per framework is in [FRAMEWORK_COVERAGE.md](../reference/FRAMEWORK_COVERAGE.md).

### 14 Core Section Modules

| # | Module | Area |
|---|--------|------|
| 1 | `filesystem_validation` | Partitioning, mount options |
| 2 | `initial_setup_validation` | Banners, GPG, crypto policy |
| 3 | `boot_security_validation` | AIDE, GRUB, process hardening |
| 4 | `selinux_validation` | SELinux enforcing |
| 5 | `service_validation` | Unnecessary services |
| 6 | `network_validation` | Firewall, kernel params |
| 7 | `auditd_validation` | Audit rules |
| 8 | `logging_validation` | rsyslog, journald |
| 9 | `cron_validation` | Job scheduler permissions |
| 10 | `ssh_validation` | SSH server hardening |
| 11 | `sudo_validation` | Privilege escalation |
| 12 | `pam_validation` | Password policies, account lockout |
| 13 | `file_permissions_validation` | System file permissions |
| 14 | `user_group_validation` | User/group security |

`l2_validation` holds Level 2 checks, `cis_rhel9_complete` rolls the sections up (package `cis_rhel9`), and `cis_rhel9_main` (package `cis_rhel9.main`) produces the `compliance_report` the assessment playbook stores.

### 3 Extended Hardening Modules (STIG/NIST — separate from CIS score)

These modules cover controls from DISA STIG and NIST SP 800-53 that are not CIS RHEL 9 recommendations. They are evaluated via `extended_hardening_summary` and do not affect the CIS `compliant` rule.

| Module | Standards | Primary EDA Drift Trigger |
|--------|-----------|--------------------------|
| `storage_encryption_validation` | STIG RHEL-09-231xxx/672xxx, NIST SC-28 | `/etc/crypttab`, LUKS volume changes |
| `certificate_validation` | NIST SC-17/IA-5/SC-13, CIS 1.8 | `/etc/pki/ca-trust`, `/etc/ssl/certs` |
| `authorized_keys_validation` | CIS 5.2, STIG RHEL-09-255xxx, NIST IA-3 | `/root/.ssh/authorized_keys`, `/home/*/.ssh/authorized_keys` |

**Rollup rules (package `cis_rhel9`, relative to `opa_server_url`):**
```
POST /v1/data/cis_rhel9/compliant                        → true/false (CIS only)
POST /v1/data/cis_rhel9/hardening_compliant              → true/false (extended only)
POST /v1/data/cis_rhel9/fully_hardened_compliant         → true/false (CIS + extended)
POST /v1/data/cis_rhel9/extended_hardening_summary       → full extended report
POST /v1/data/cis_rhel9/compliance_assessment            → CIS summary object
POST /v1/data/cis_rhel9/main/compliance_report           → the report the playbook stores
```

---

## 🔌 MCP Server Integration

The MCP server (`services/mcp-server/server_opa.py`, deployed by the `aac_mcp_server` role) gives an MCP client governed access to the AAP Controller API. Its tools are generated from the Controller OpenAPI document; only `GET` and `POST` operations are offered, a fixed list of privileged operations is removed, every call is checked by OPA, and every verdict can be written to the `ai_action_log` decision log. The capabilities and limits are in [AAP MCP Server Capabilities](../reference/AAP_MCP_CAPABILITIES.md).

### MCP Client Configuration (Claude Code example)

```json
{
  "mcpServers": {
    "aap": {
      "type": "http",
      "url": "http://<mcp-host>:8004/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

**Note:** The MCP token is a gateway-issued bearer token. Rotate it with `ansible/playbooks/rotate_mcp_token.yml` (job template "AAC - Rotate MCP Token") when it expires. The server runs the `streamable-http` transport, so the endpoint is `/mcp`; `/sse` returns 404.

---

## 🗄️ PostgreSQL Schema

The schema is created by the `aac_compliance_db` Ansible role (`ansible/roles/aac_compliance_db/tasks/schema.yml`), which is idempotent. The two tables below are shown as that file creates them; later tasks in the same file add columns and the other tables. The full, generated description is in [DATABASE_DICTIONARY.md](../reference/DATABASE_DICTIONARY.md) and the design in [DATABASE_ARCHITECTURE.md](DATABASE_ARCHITECTURE.md).

```sql
-- compliance_results: one row per OPA evaluation, written only by the aac_store_results role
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

-- compliance_facts: fact snapshots stored before OPA evaluation (read by evaluate_stored_facts.yml)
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

-- host_facts: the fact store written by aac_gather_facts.yml (view: host_facts_latest)
-- sidecar_datasets: organisation-context data alongside host facts (view: sidecar_datasets_latest)
-- compliance_certifications: signed audit artifacts written by the aac_store_certification role
```

### Key Indexes

```sql
CREATE INDEX IF NOT EXISTS idx_results_hostname   ON compliance_results(hostname);
CREATE INDEX IF NOT EXISTS idx_results_framework  ON compliance_results(framework);
CREATE INDEX IF NOT EXISTS idx_results_timestamp  ON compliance_results(evaluation_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_results_compliant  ON compliance_results(compliant);
CREATE INDEX IF NOT EXISTS idx_facts_hostname     ON compliance_facts(hostname);
CREATE INDEX IF NOT EXISTS idx_facts_framework    ON compliance_facts(framework);
CREATE INDEX IF NOT EXISTS idx_facts_collected    ON compliance_facts(collected_at DESC);
CREATE INDEX IF NOT EXISTS idx_facts_gin          ON compliance_facts USING gin(facts);
```

---

## 📡 Event-Driven Ansible (EDA) Integration

EDA connects system events to AAC policy evaluation. The rulebooks are in `extensions/eda/rulebooks/`. An abridged extract of `authorized_keys_drift.yml`:

```yaml
- name: Authorized Keys Injection Detection
  hosts: all
  sources:
    - name: authorized_keys_watch
      ansible.eda.file_watch:
        paths:
          - /root/.ssh/authorized_keys
          - /root/.ssh/
          - /home/
        recursive: true

  rules:
    - name: Root Authorized Keys Modified
      condition: event.path is search("/root/\\.ssh/authorized_keys")
      throttle:
        once_within: 1 minutes
        group_by_attributes:
          - event.meta.host
      action:
        run_job_template:
          name: "CIS RHEL 9 Assessment"
          organization: Default
          job_args:
            limit: "{{ event.meta.host }}"
            extra_vars:
              drift_trigger: authorized_keys_injection
              changed_file: "{{ event.path }}"
```

The launched assessment collects the host's current state and evaluates it; the `authorized_keys` module is available at `/v1/data/cis_rhel9/authorized_keys/compliance_report` on the security service. It reports freshly added keys, keys outside the approved fingerprint list, weak key types and wrong ownership or permissions.

---

## 🔄 Deployment Architecture

### `aac_opa_containers` Role

Manages all three OPA containers via the `aac_opa_containers` Ansible role. Supports horizontal scaling via HAProxy when `replicas > 1`:

```yaml
# Scale security tier to 3 replicas (HAProxy auto-deployed on :8181)
aac_opa_containers:
  - name: opa-security
    port: 8181
    policy_subdir: security
    replicas: 3                # backends: 8191, 8192, 8193
    backend_base_port: 8191
  - name: opa-compliance
    port: 8182
    policy_subdir: compliance
    replicas: 1
    backend_base_port: 8201
  - name: opa-ot
    port: 8183
    policy_subdir: ot
    replicas: 1
    backend_base_port: 8211
```

When `replicas > 1`, HAProxy sits on the canonical port; callers see no URL change.

### Ansible Roles for Infrastructure

| Role | Called By | Purpose |
|------|-----------|---------|
| `aac_opa_containers` | `deploy_opa_containers.yml`, `deploy_infrastructure.yml` | Deploy 3 OPA containers, dirs, SELinux, health check, systemd |
| `aac_compliance_db` | `deploy_infrastructure.yml` | Deploy PostgreSQL, initialize schema, `compliance_reader` and `compliance_writer` roles |
| `aac_mcp_server` | `deploy_mcp_server.yml`, `deploy_infrastructure.yml` | Deploy `aap-mcp` container, token via env file, systemd linger |

All roles are described in [`ansible/roles/README.md`](../../ansible/roles/README.md).

---

## 🔐 Security Configuration

### Credential Management

Secrets come from an AAP credential (recommended) or from `ansible/vars/vault_secrets.yml` for command-line runs. That file is gitignored and created from `vault_secrets.yml.example`; only the example, with placeholders, is in the repository. On a customer install it must be encrypted with `ansible-vault` (`install/existing-aap/README.md` §6.1):

```bash
# Encrypt once
ansible-vault encrypt ansible/vars/vault_secrets.yml

# View or edit afterwards (prompts for the vault password)
ansible-vault view ansible/vars/vault_secrets.yml
ansible-vault edit ansible/vars/vault_secrets.yml
```

| Variable | Purpose |
|----------|---------|
| `compliance_db_password` | PostgreSQL connection user |
| `compliance_reader_password` | PostgreSQL read-only user |
| `compliance_writer_password` | PostgreSQL evidence writer (INSERT and SELECT only) |
| `vault_aap_local_mcp_token` | MCP Bearer token |
| `aws_lab_access_key` / `aws_lab_secret_key` | AWS API credentials (optional) |
| `grafana_admin_password` | Grafana admin |
| `caa_signing_private_key` | cosign key that signs `compliance_certifications` rows |

### RBAC

AAP credentials used by job templates (ids are assigned by each controller; refer to them by name):
- **Ansible Vault** — decrypts `vault_secrets.yml`
- **Machine credential** — SSH or WinRM access to the assessed hosts
- **Cloud credentials** (optional) — for example AWS API keys for cloud targets
- **Execution environment** — `aac-compliance-ee` (`ansible/execution-environments/aac-compliance-ee/`), which carries `community.postgresql` and the assessment tools

---

## 📊 Monitoring

### Verify All Services

The post-install gate is `ansible/playbooks/verify_install.yml`; `ansible/playbooks/aac_daily_health_check.yml` repeats the checks on a schedule. By hand, on a single-host container deployment:

```bash
# OPA health (all three services)
for port in 8181 8182 8183; do
  echo -n "OPA :$port → "
  curl -s -o /dev/null -w '%{http_code}\n' http://<opa-host>:$port/health
done

# OPA policy counts
curl -s http://<opa-host>:8181/v1/policies | python3 -c "import sys,json; print('security:', len(json.load(sys.stdin)['result']))"
curl -s http://<opa-host>:8182/v1/policies | python3 -c "import sys,json; print('compliance:', len(json.load(sys.stdin)['result']))"
curl -s http://<opa-host>:8183/v1/policies | python3 -c "import sys,json; print('ot:', len(json.load(sys.stdin)['result']))"

# MCP server (requires auth; any HTTP answer other than a connection error means it is up)
curl -s -o /dev/null -w '%{http_code}\n' --max-time 5 -X POST \
  -H "Authorization: Bearer $AAP_TOKEN" -H "Content-Type: application/json" \
  http://<mcp-host>:8004/mcp

# AAP controller
curl -s -H "Authorization: Bearer $AAP_TOKEN" \
  https://<controller-host>/api/controller/v2/ping/ | python3 -m json.tool
```

### AAP Job Templates for Infrastructure Management

Template ids are assigned by each controller; the names and playbooks are the stable reference.

| Playbook (`ansible/playbooks/`) | Purpose |
|----|---------|
| `opa_policy_report.yml` | Policy load counts by framework |
| `load_opa_policies.yml` | Load the enabled policy bundles into the three services |
| `deploy_opa_containers.yml` | Recreate all three OPA containers |
| `rotate_mcp_token.yml` | MCP token rotation |
| `deploy_infrastructure.yml` | PostgreSQL + OPA + MCP in one run |
| `verify_install.yml` | Post-install gate for all services |

---

## 🔗 Reference Environment Record (March 27, 2026)

Historical: what was running in the maintainers' reference environment (AAP 2.6, single-host containers) when version 2.0 of this document was written. Policy counts and controller object ids from that record have been removed because they describe one environment on one date.

| Component | State on that date |
|-----------|---------|
| AAP Gateway | Healthy |
| OPA security, compliance and OT services | Healthy |
| PostgreSQL | Healthy — `compliance_results`, `compliance_facts`, `host_facts`, `sidecar_datasets` |
| MCP Server | Healthy |
| Grafana | Healthy |
| CIS RHEL 9 | Core sections + 3 extended hardening modules |
| NERC-CIP | End-to-end assessment working, CIP-002 through CIP-015 |
| Enforcement gates | 5 enforcement points (the demo scripts now live in the aac-demos repository) |
| EDA Drift Detection | authorized_keys, storage_encryption, certificate_validation |

---

**Architecture Owner:** Tim Coulter & Claude AI
**Last Updated:** March 27, 2026
**Policy Library:** git submodule → ynotbhatc/rego_policy_libraries (count the files at the pinned commit)
