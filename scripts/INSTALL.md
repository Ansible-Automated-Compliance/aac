# Ansible Automated Compliance (AAC) — Installation Guide

**Version:** see the `VERSION` file at the repository root | **Updated:** April 2026
**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** the Red Hat download and documentation links and the AAP installer steps (Phase 1), the AAP user-interface menu paths (Phase 2 and "Credential Rotation"), the firewalld behaviour described under "Firewall Configuration", the Red Hat backup playbook path, and the sample output of `backup.sh` and **AAC - Verify Installation** (the line formats were matched to the code; the values come from a running system). Scripts, playbook names, template names, flags, paths and ports were checked against the tree on that date.

This guide covers the script-driven install on a single RHEL 9 host that runs AAP in containers. It is one of several install paths; [`install/README.md`](../install/README.md) lists them all and [`install/SUPPORT_MATRIX.md`](../install/SUPPORT_MATRIX.md) says which are supported.

AAC runs on top of Ansible Automation Platform (AAP 2.6 or later; 2.7 is the reference). Installation has three phases:

1. **Check Requirements** — verify server meets all prerequisites
2. **Install AAP** — Red Hat containerized installer
3. **Deploy AAC** — load this repository into AAP

---

## Phase 0 — Check Requirements

Run this first on the target server before touching anything else:

```bash
git clone --recurse-submodules https://github.com/ansible-automated-compliance/aac.git
cd aac
bash scripts/check_requirements.sh --fqdn aap.example.com
```

The script validates the requirements below (hostname, operating system, subscription, CPU, RAM, disk, tools, ports, outbound network) and prints a fix for each failure. Options: `--mcp` also checks port 8004, `--skip-ports` and `--skip-specs` skip the port and the CPU/RAM/disk checks.

---

## Pre-Installation Planning

### FQDN (Required Before Installing AAP)

AAP uses TLS certificates tied to the server's hostname. **Set the FQDN before running the AAP installer** — changing it afterward requires certificate regeneration.

```bash
# Set the hostname
hostnamectl set-hostname aap.example.com

# Add to /etc/hosts if not in DNS
echo "$(hostname -I | awk '{print $1}') aap.example.com" >> /etc/hosts

# Verify
hostname -f   # must return aap.example.com, not 'localhost'
```

> **Important:** `localhost` does not work for AAP. AAP's gateway, controller, and
> execution nodes communicate using the FQDN. Using `localhost` causes certificate
> validation failures and routing errors between components.

### Port Planning

All ports must be available on the server before installation. Check for conflicts:

```bash
ss -tlnp | grep -E ':80 |:443 |:5432 |:818[1-3] '
```

#### Required Ports

| Port | Service | Traffic | Notes |
|------|---------|---------|-------|
| **80** | AAP Gateway | Inbound | HTTP → redirects to 443 |
| **443** | AAP Gateway | Inbound | Main UI and API (HTTPS) |
| **5432** | PostgreSQL | Internal only | Compliance history database — do not expose externally |
| **8181** | OPA Security | Internal only | CIS Benchmarks, NIST, STIGs |
| **8182** | OPA Compliance | Internal only | ISO 27001, SOC 2, PCI-DSS, SOX, FISMA |
| **8183** | OPA OT | Internal only | NERC-CIP, AI Governance |

The three host ports are how a single-host container deployment tells the three OPA services apart (`scripts/install_opa.sh`, role `aac_opa_containers`). On OpenShift each OPA is its own Service on 8181, told apart by name. Playbooks never carry either form: they resolve the endpoint from `ansible/vars/site_config.yml` or the environment profile.

#### Optional: MCP Server Port (Claude Code Integration)

| Port | Service | Traffic | Notes |
|------|---------|---------|-------|
| **8004** | AAP MCP Server | Inbound from dev workstation only | Required only for Claude Code + AAP integration |

> **Security note:** Port 8004 provides full AAP API access via Bearer token.
> Restrict it to your developer workstation IP — never open it broadly.

---

### Firewall Configuration

Configure firewalld after the OS is installed but **before** running the AAP installer.

#### Required Rules (all deployments)

```bash
# Allow AAP web UI and API
firewall-cmd --permanent --add-service=http
firewall-cmd --permanent --add-service=https

# Apply changes
firewall-cmd --reload

# Verify
firewall-cmd --list-all
```

> **Do not** add firewalld rules for ports 5432, 8181, 8182, or 8183.
> These are internal-only — AAP playbooks reach them from the same host, at the address set in `aac_host` (`ansible/vars/site_config.yml`).
> Opening them to the network would expose compliance data and policy decisions.

#### Optional: MCP Server Rule (Claude Code integration only)

```bash
# Replace 203.0.113.10 with your actual developer workstation IP
DEV_IP="203.0.113.10"

firewall-cmd --permanent --add-rich-rule="rule family='ipv4' source address='${DEV_IP}/32' port port='8004' protocol='tcp' accept"
firewall-cmd --reload

# Verify the rule was added
firewall-cmd --list-rich-rules
```

> If your workstation IP changes (e.g. on a laptop), update the rule:
> ```bash
> # Remove old rule
> firewall-cmd --permanent --remove-rich-rule="rule family='ipv4' source address='OLD.IP/32' port port='8004' protocol='tcp' accept"
> # Add new rule
> firewall-cmd --permanent --add-rich-rule="rule family='ipv4' source address='NEW.IP/32' port port='8004' protocol='tcp' accept"
> firewall-cmd --reload
> ```

#### Complete Port Reference

| Port | Service | Firewall Rule | Direction |
|------|---------|--------------|-----------|
| 80 | AAP Gateway (HTTP) | `--add-service=http` | Inbound (all) |
| 443 | AAP Gateway (HTTPS) | `--add-service=https` | Inbound (all) |
| 5432 | PostgreSQL | **None — internal only** | Localhost only |
| 8181 | OPA Security | **None — internal only** | Localhost only |
| 8182 | OPA Compliance | **None — internal only** | Localhost only |
| 8183 | OPA OT | **None — internal only** | Localhost only |
| 8004 | MCP Server *(optional)* | Rich rule: dev IP only | Inbound (restricted) |

### Hardware Requirements

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| OS | RHEL 9.x | RHEL 9.x (latest minor) |
| Red Hat subscription | Active + AAP entitlement | — |
| CPU | 4 vCPUs | 8 vCPUs |
| RAM | 16 GB | 32 GB |
| Disk (`/`) | 40 GB free | 80 GB free |
| Podman | 4.x (included with RHEL 9) | — |

`scripts/check_requirements.sh` applies these thresholds: CPU fails below 4 vCPUs and warns below 8; RAM fails below 8 GB and warns below 16 GB; free disk on `/` fails below 40 GB and warns below 60 GB; Podman fails below 4.x. It accepts RHEL 9 (and Rocky Linux 9), and warns on RHEL 8.

---

## Phase 1 — Install Ansible Automation Platform (Containerized)

### Step 1 — Download the AAP Installer

Log in to the Red Hat Customer Portal and download the **AAP Containerized Setup Bundle** for your release (2.6 or later):

```
https://access.redhat.com/downloads/content/480
```

Select: **Ansible Automation Platform Containerized Setup Bundle** (2.6 or 2.7)

### Step 2 — Follow the Red Hat Containerized Install Guide

Red Hat's official documentation covers the full installation (the link is the 2.6 edition; pick your release in the version selector):

```
https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.6/html/containerized_installation
```

Key steps in the Red Hat guide:
1. Extract the installer bundle
2. Edit the `inventory` file — set your **FQDN** (not `localhost`), passwords, and subscription credentials
3. Run `ansible-playbook -i inventory ansible.containerized_installer.install`
4. Access the AAP Gateway UI at `https://<your-fqdn>/`

> **Note:** The Red Hat guide is the authoritative source. The scripts in this
> repository do not replace the official AAP installer — they deploy AAC on top
> of an already-running AAP.

### Step 3 — Verify AAP is Running

Once the installer completes, confirm AAP is healthy:

```bash
# Replace with your actual FQDN
AAP_FQDN="aap.example.com"

curl -sk "https://${AAP_FQDN}/api/gateway/v1/ping/"
curl -sk "https://${AAP_FQDN}/api/controller/v2/ping/"
```

Both should return HTTP 200 with JSON.

### 🔒 Checkpoint — Backup AAP Installer Inventory

The AAP installer `inventory` file contains all passwords set during installation.
Back it up immediately after a successful install — it cannot be recovered later.

```bash
# Back up the installer inventory (contains passwords — store securely)
bash scripts/backup.sh --skip-postgres --skip-vault

# Validate the backup was created
bash scripts/backup.sh --validate-only --skip-postgres --skip-vault
```

> Store the backup in a secure location outside this server (e.g. encrypted S3 bucket,
> secrets manager, or offline encrypted storage). Do not commit it to git.

---

## Phase 2 — Deploy AAC on Top of AAP

Once AAP is installed and healthy, deploy AAC by loading this repository as an AAP Project.

First create the local configuration. `scripts/aac-configure.sh` copies `install/aac-install-inventory`, `ansible/vars/site_config.yml` and `ansible/vars/vault_secrets.yml` from their `.example` files (all three are git-ignored); edit them and encrypt the vault file with `ansible-vault encrypt`.

Steps 1 to 3 below are the manual route through the AAP UI. The scripted route does the same work:

```bash
# OPA containers + PostgreSQL container on this host, then the AAP project,
# the bootstrap job templates and their first run.
# Passwords are prompted for when not supplied; do not put them on the command line.
bash scripts/install.sh --init-schema --configure-aap --aap-host aap.example.com
```

`scripts/install.sh` calls `install_opa.sh`, `install_postgres.sh` and, with `--configure-aap`, `configure_aap.sh`. `install_postgres.sh` creates a starter schema only; the full schema comes from the role `aac_compliance_db` (template **AAC - Initialize PostgreSQL Database** below). `configure_aap.sh` creates the project `Compliance Automation` and four job templates (**AAC - Load OPA Policies**, **AAC - Deploy OPA Containers**, **AAC - Seed Phase 2 Templates**, **AAC - Verify Installation**); it reads the AAP admin password from the `AAC_AAP_PASSWORD` environment variable or prompts for it. `bash scripts/install.sh --help` lists every option, including `--pg-host` for an external PostgreSQL.

> **Role documentation:** For detailed variable references and advanced usage of the
> AAC Ansible roles (`aac_opa_containers`, `aac_compliance_db`, `aac_mcp_server`,
> `aac_store_results`, `aac_facts_collector`), see **[ROLES.md](ROLES.md)**.

### Step 1 — Add the AAC Project to AAP

In the AAP UI:

1. Go to **Automation Execution → Projects → Create project** (**Resources → Projects → Add** on older releases)
2. Set:
   - **Name:** Compliance Automation
   - **Source Control Type:** Git
   - **Source Control URL:** `https://github.com/ansible-automated-compliance/aac.git`
   - **Source Control Branch:** `main`
3. Save and sync the project

### Step 2 — Add the Ansible Vault Credential

AAC uses Ansible Vault to encrypt all secrets (passwords, API keys, certificates).

1. Go to **Automation Execution → Infrastructure → Credentials → Create credential** (**Resources → Credentials → Add** on older releases)
2. **Credential Type:** Vault
3. **Vault Password:** obtain from your AAC administrator
4. Save as: `Ansible Vault`

### Step 3 — Run the AAC Setup Jobs

A project sync does not create job templates. `scripts/configure_aap.sh` creates the ones marked "script" below; create the other two by hand from the playbook shown (inventory `localhost`, the AAC execution environment, the `Ansible Vault` credential). Find templates by name: the numeric ids differ on every controller. Run them in order:

| Order | Template | Playbook | Created by | Role | Purpose |
|-------|----------|----------|-----------|------|---------|
| 1 | **AAC - Initialize PostgreSQL Database** | `ansible/playbooks/postgres_database_init.yml` | by hand | `aac_compliance_db` | Deploy PostgreSQL container, create the compliance schema (34 tables and 8 views, listed in `ansible/roles/aac_compliance_db/README.md`), create `compliance_reader` role |
| 2 | **AAC - Deploy OPA Containers** | `ansible/playbooks/deploy_opa_containers.yml` | script | `aac_opa_containers` | Deploy `opa-security :8181`, `opa-compliance :8182`, `opa-ot :8183` |
| 3 | **AAC - Load OPA Policies** | `ansible/playbooks/load_opa_policies.yml` | script | *(playbook)* | Load the Rego library (the `policies/` submodule at its pinned commit) into the three OPA containers |
| 4 | **AAC - Seed Rotation Workflow** | `ansible/playbooks/seed_rotation_workflow.yml` | by hand | *(playbook)* | Create the credential rotation workflow in AAP |
| 5 | **AAC - Verify Installation** | `ansible/playbooks/verify_installation.yml` | script | *(playbook)* | Confirm all services are healthy (GO/NO-GO) |

### 🔒 Checkpoint — Initial AAC Backup

After the setup jobs complete successfully, take an initial backup of all AAC components:

```bash
# Full backup: vault + PostgreSQL + AAP inventory
bash scripts/backup.sh

# Validate everything backed up correctly
bash scripts/backup.sh --validate-only
```

Expected output (paths, sizes and counts will differ):
```
✅ Vault backup created: ~/aac-backups/<timestamp>/vault_secrets_<timestamp>.yml (<n> bytes)
✅ Vault backup decryption: OK
✅ PostgreSQL backup created: ~/aac-backups/<timestamp>/compliance_<timestamp>.sql.gz (<n> bytes)
✅ PostgreSQL backup integrity: OK (gzip valid)
✅ Backup contains data (<n> INSERT statements)
✅ AAP inventory backed up: ~/aac-backups/<timestamp>/aap_inventory_<timestamp>.ini (<n> bytes)
✅ Backup complete and validated
```

The script reads the vault password from `~/.vault_pass` (`--vault-pass-file` to change it) and writes to `~/aac-backups` (`--dest` to change it).

If any step fails, resolve it before proceeding.

### Step 4 — Verify the Installation

Run **AAC - Verify Installation** from the AAP UI. It checks all services and prints a GO / NO-GO report:

```
✅ OPA Security   (:8181) — CIS, NIST, STIGs — <n> policies
✅ OPA Compliance (:8182) — ISO 27001, SOC 2, PCI-DSS, FISMA — <n> policies
✅ OPA OT         (:8183) — NERC-CIP, AI Governance — <n> policies
✅ PostgreSQL (:5432) — compliance database — <n> tables, <n> rows
✅ AAP Gateway
✅ AAP Controller — v4.x.x
✅ AAP MCP Token — authenticated as admin
✅ MCP Server (:8004)
✅ Ansible Vault — encrypted

🟢 GO — AAC is fully operational
```

The policy counts are whatever each OPA has loaded; they change with the pinned library commit. If any item shows ❌, re-run the relevant setup job then re-run **AAC - Verify Installation**.

A newer, profile-driven verifier also ships: `ansible/playbooks/verify_install.yml` (template **AAC - Verify Install**, seeded by the standard install path). `install/README.md` describes it and names `verify_installation.yml` as the legacy verifier.

---

## Ongoing Backups

### What Gets Backed Up

| Component | Backup Method | Frequency | Notes |
|-----------|--------------|-----------|-------|
| Ansible Vault | `scripts/backup.sh` | Daily | Contains all secrets — most critical |
| PostgreSQL | `scripts/backup.sh` | Daily | Compliance history and audit evidence |
| OPA Policies | Git push | On every change | Git is the backup |
| AAP Platform | Red Hat installer backup playbook | Weekly | Job templates, credentials, inventories |
| AAP Inventory | `scripts/backup.sh` | After any change | Installer inventory with passwords |

### Schedule Daily Backups via AAP

Add a scheduled job in AAP to run backups automatically:

1. Create a job template using the playbook `ansible/playbooks/backup_compliance_db.yml` (its header names the template `AAC_Infra_BackupDatabase`). It runs `scripts/backup.sh` on the controller host; survey variables `backup_dest`, `skip_postgres` and `skip_vault` are optional
2. Set a schedule: **Daily at 02:00**
3. `backup.sh` checks each backup as it writes it (vault decryption, gzip integrity), and the job fails if a step fails

Or run manually at any time:

```bash
# Full backup + validate
bash scripts/backup.sh

# Validate existing backups without creating new ones
bash scripts/backup.sh --validate-only

# Backup only the vault (fast — run before any vault changes)
bash scripts/backup.sh --skip-postgres
```

### AAP Platform Backup (Red Hat)

The Red Hat containerized installer includes its own backup playbook that captures
job templates, credentials, inventories, and AAP configuration:

```bash
cd /opt/ansible-automation-platform/<installer-bundle-dir>
ansible-playbook -i inventory \
  collections/ansible_collections/ansible/containerized_installer/playbooks/backup.yml
```

Run this **before any AAP upgrade or major configuration change**.

### Backup Retention

`scripts/backup.sh` automatically removes backups older than 30 days from `~/aac-backups/`.
For longer retention, copy backups to external storage before they expire.

### Restore Procedures

**Restore Ansible Vault:**
```bash
# Copy backup to vault location
cp ~/aac-backups/<timestamp>/vault_secrets_<timestamp>.yml \
   ansible/vars/vault_secrets.yml

# Verify it decrypts correctly
ansible-vault view ansible/vars/vault_secrets.yml \
  --vault-password-file ~/.vault_pass
```

**Restore PostgreSQL:**
```bash
# Restore from backup (this overwrites the current compliance database)
zcat ~/aac-backups/<timestamp>/compliance_<timestamp>.sql.gz | \
  podman exec -i postgresql psql -U postgres compliance

# Verify row count
podman exec postgresql psql -U postgres compliance \
  -c "SELECT COUNT(*) FROM compliance_results;"
```

The same restore is available as a playbook, `ansible/playbooks/restore_compliance_db.yml` (template `AAC_Infra_RestoreDatabase` in its header).

---

## Credential Rotation

### Why Rotate Credentials

Rotating credentials limits the blast radius of a compromise. If a credential is
stolen, it is only useful until the next rotation. AAC enforces rotation by storing
all credentials in Ansible Vault and using a workflow to rotate, validate, and
re-commit them in a single auditable operation.

### Rotation Schedule

| Credential | Location | Rotate Every | Impact if Compromised |
|------------|----------|-------------|----------------------|
| AAP MCP Token | Vault + `~/.claude.json` + MCP container | 90 days | Full AAP API access from Claude Code |
| PostgreSQL password | Vault + PostgreSQL container | 90 days | Compliance database read/write |
| Grafana admin password | Vault + Grafana container | 90 days | Dashboard access |
| Ansible Vault password | `~/.vault_pass` (offline) | 180 days | Decrypts all other secrets |
| AAP admin password | AAP installer inventory | 90 days | Full platform administration |

> **Note:** The Ansible Vault password and AAP admin password are rotated manually
> (offline procedures). All other credentials are rotated via the AAP workflow.

### AAP Credential Rotation Workflow

AAC includes a 7-step workflow that rotates credentials, validates them, updates the
vault, commits to git, and takes a backup — all in a single auditable job.

**Setup (run once):**

```
AAP UI → Templates → AAC - Seed Rotation Workflow → Launch
```

(The template runs `ansible/playbooks/seed_rotation_workflow.yml`; see Phase 2, Step 3.) This creates the seven `AAC - Rotation: …` job templates and the `AAC - Rotate Credentials` workflow template with all 7 nodes.

**To rotate credentials:**

```
AAP UI → Templates → AAC - Rotate Credentials → Launch
```

Survey prompts:
- Which credentials to rotate (MCP Token / PostgreSQL / Grafana)
- AAP admin password (needed to create the new token)

**Workflow steps:**

| Step | Job Template | Purpose |
|------|-------------|---------|
| 1 | AAC - Rotation: Pre-Backup | Backup vault before any changes |
| 2 | AAC - Rotation: MCP Token | Generate + apply new AAP Bearer token |
| 3 | AAC - Rotation: PostgreSQL Password | Generate + apply new DB password |
| 4 | AAC - Rotation: Grafana Password | Generate + apply new Grafana password |
| 5 | AAC - Rotation: Update Vault | Write new values to vault, commit to git |
| 6 | AAC - Rotation: Validate | Test all rotated credentials work |
| 7 | AAC - Rotation: Post-Backup | Final backup + secure temp cleanup |

If any step fails, the workflow stops. Preceding steps are already applied to the
running services, so check the job output and re-run from the failed node.

### After MCP Token Rotation

The MCP server gets the new token automatically, but `~/.claude.json` on your Mac
must be updated manually (the server cannot reach your workstation):

```bash
# Get the new token from the server
ssh <ssh-user>@aap.example.com "sudo cat /opt/aap-mcp-server/mcp.env"

# Update ~/.claude.json with the new token
python3 -c "
import json
with open('/Users/YOUR_USER/.claude.json', 'r') as f: d = json.load(f)
d['projects']['/path/to/project']['mcpServers']['aap']['headers']['Authorization'] = 'Bearer NEW_TOKEN'
with open('/Users/YOUR_USER/.claude.json', 'w') as f: json.dump(d, f, indent=2)
"

# Restart Claude Code to establish a fresh MCP session
```

### Ansible Vault Password Rotation (Manual)

This is done offline — do not automate vault password rotation:

```bash
# On the AAP server
cd /path/to/aac

# Re-encrypt vault with new password
ansible-vault rekey ansible/vars/vault_secrets.yml \
  --vault-password-file ~/.vault_pass \
  --new-vault-password-file /tmp/new_vault_pass

# Update the password file
cp /tmp/new_vault_pass ~/.vault_pass
chmod 600 ~/.vault_pass
shred -u /tmp/new_vault_pass

# Commit the re-encrypted vault to your site's own private repository
# (aac_vault_repo_url / git_repo_url in site_config.yml), never to the public
# upstream; rotation_update_vault.yml refuses that push for the same reason.
git add ansible/vars/vault_secrets.yml
git commit -m "Security: rekey Ansible Vault"
git push

# Update the AAP Vault credential with the new password
# AAP UI → Resources → Credentials → Ansible Vault → Edit
```

---

## Troubleshooting

| Symptom | Likely Cause | Fix |
|---------|-------------|-----|
| AAP installer fails on certificate step | Hostname is `localhost` or unresolvable | Set FQDN first: `hostnamectl set-hostname aap.example.com` |
| OPA container won't start | Port 8181/8182/8183 already in use | `ss -tlnp \| grep 818` to find conflict |
| PostgreSQL container won't start | Port 5432 already in use | Check for existing PostgreSQL: `ss -tlnp \| grep 5432` |
| AAP Gateway unreachable | Port 443 blocked by firewalld | `firewall-cmd --permanent --add-service=https && firewall-cmd --reload` |
| `hostname -f` returns `localhost` | FQDN not set | `hostnamectl set-hostname aap.example.com` |

---

## Getting Help

- **Red Hat AAP Documentation:** https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.6/ (pick your release in the version selector)
- **Other install paths:** [`install/README.md`](../install/README.md)
- **AAC Repository:** https://github.com/ansible-automated-compliance/aac
- **Requirements Check:** `bash scripts/check_requirements.sh`
- **Post-Install Verify:** Run **AAC - Verify Installation** in AAP
