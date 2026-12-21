> [!NOTE]
> **Not re-verified (2026-12-15):** every AAP web UI step (menu paths, field names, the Visualizer, schedules, project webhooks in Part 10), and the controller-host commands in Part 11 and Part 13 that name AAP's own containers, project directory and `awx-manage` — these depend on a running AAP installation and cannot be checked from this repository. Everything else was checked against the tree on that date.

# AAP Integration Guide - Compliance System
## Ansible Automation Platform Configuration

**Last Updated**: April 2026
**Last reviewed:** 2026-12-15
**AAP Version**: 2.6 or later (2.7 is the reference; see `install/SUPPORT_MATRIX.md`)
**AAP Host**: `<controller-host>`
**Repository**: github.com:ansible-automated-compliance/aac

---

## Overview

This guide provides step-by-step instructions to configure AAP by hand for the OPA compliance automation system. The install paths under [`install/`](../../install/README.md) and the seed playbooks (`ansible/playbooks/seed_*.yml`, `scripts/configure_aap.sh`) create the same objects for you; use this guide to understand them or to set up a controller manually. It covers:
1. GitHub repository integration
2. Project creation
3. Inventory configuration
4. Credential setup
5. Job template creation
6. Workflow templates

---

## Prerequisites

### 1. AAP Access
- **URL**: `https://<controller-host>`
- **User**: an AAP account that may create projects, credentials and templates
- **Password**: from your AAP installation; keep it in a vault, never in a file under `/tmp`

### 2. GitHub Repository
- **Repository**: github.com:ansible-automated-compliance/aac
- **Branch**: main
- **Playbooks Path**: `ansible/playbooks/`
- **Submodule**: `policies/` (the Rego policy library)
- **Access**: Public or private (with credentials)

### 3. System Requirements
- Passwordless sudo configured for the SSH user on the hosts to assess (`scripts/setup_passwordless_sudo.sh`)
- PostgreSQL compliance database operational (`ansible/playbooks/postgres_database_init.yml`)
- The three OPA services running and loaded (`opa-security`, `opa-compliance`, `opa-ot`; `ansible/playbooks/deploy_opa_containers.yml`, `load_opa_policies.yml`)
- The `AAC Compliance EE` execution environment available to the controller
- `ansible/vars/site_config.yml` (from `site_config.yml.example`) or an environment profile from `ansible/vars/profiles/` in place: playbooks read the OPA and database addresses from it

---

## Part 1: GitHub Integration

### Step 1: Create GitHub Credentials (if private repo)

**If your repository is private, you'll need to create credentials:**

1. **Log into AAP**:
   ```
   https://<controller-host>
   Username: <aap-user>
   Password: <from your vault>
   ```

2. **Navigate to Credentials**:
   - Left menu → **Resources** → **Credentials**
   - Click **Add** button

3. **Configure GitHub Credential**:
   - **Name**: `GitHub Compliance Repo`
   - **Description**: `Access to ansible-automated-compliance/aac repository`
   - **Organization**: Default
   - **Credential Type**: `Source Control`

4. **Authentication Method** (choose one):

   **Option A: Personal Access Token (Recommended)**
   - **Username**: `your_github_username`
   - **Password**: `<GitHub Personal Access Token>`
   - **SCM Private Key**: (leave empty)

   To create GitHub token:
   ```
   1. Go to: https://github.com/settings/tokens
   2. Click "Generate new token (classic)"
   3. Name: "AAP Compliance Integration"
   4. Scopes: Select "repo" (full control of private repositories)
   5. Click "Generate token"
   6. Copy the token immediately (it won't be shown again)
   ```

   **Option B: SSH Key**
   - **Username**: `git`
   - **SCM Private Key**:
     ```bash
     # Generate SSH key on AAP server
     ssh <controller-host>
     sudo -u <aap-user> ssh-keygen -t ed25519 -C "aap@<controller-host>" -f ~/.ssh/id_aap_github

     # Display public key (add to GitHub)
     sudo -u <aap-user> cat ~/.ssh/id_aap_github.pub

     # Display private key (paste into AAP credential)
     sudo -u <aap-user> cat ~/.ssh/id_aap_github
     ```

   Then add public key to GitHub:
   ```
   1. Go to: https://github.com/settings/keys
   2. Click "New SSH key"
   3. Title: "AAP Server <controller-host>"
   4. Paste public key
   5. Click "Add SSH key"
   ```

5. **Click Save**

---

## Part 2: Create AAP Project

### Step 2: Create Project for Compliance Playbooks

1. **Navigate to Projects**:
   - Left menu → **Resources** → **Projects**
   - Click **Add** button

2. **Configure Project**:
   - **Name**: `Compliance Automation`
   - **Description**: `OPA-based compliance automation playbooks and policies`
   - **Organization**: Default
   - **Execution Environment**: `AAC Compliance EE`
   - **Source Control Type**: `Git`

3. **Source Control Details**:

   **For Public Repository**:
   ```
   Source Control URL: https://github.com/ansible-automated-compliance/aac.git
   Source Control Branch/Tag/Commit: main
   Source Control Credential: (leave empty)
   ```

   **For Private Repository**:
   ```
   Source Control URL: https://github.com/ansible-automated-compliance/aac.git
   # OR your fork or mirror

   Source Control Branch/Tag/Commit: main
   Source Control Credential: GitHub Compliance Repo
   ```

4. **Options** (check these boxes):
   - ✅ **Clean**: Delete any local modifications prior to performing an update
   - ✅ **Delete**: Delete the local repository before performing an update
   - ✅ **Update Revision on Launch**: Update the revision before running any job
   - ✅ **Track submodules**: the Rego library is the `policies/` submodule (the config-as-code definitions set `scm_track_submodules: true`)

5. **Click Save**

6. **Sync Project**:
   - After saving, click the **Sync** button (circular arrows icon)
   - Wait for sync to complete (status shows green checkmark)
   - Verify: Last Job Status should show "Successful"

---

## Part 3: Configure Inventory

### Step 3: Create the Compliance Inventory

1. **Navigate to Inventories**:
   - Left menu → **Resources** → **Inventories**
   - Click **Add** → **Add inventory**

2. **Configure Inventory**:
   - **Name**: `Compliance Infrastructure` (the default `aap_inventory_name`; the seed playbooks look the inventory up by this name)
   - **Description**: `RHEL systems for CIS compliance scanning`
   - **Organization**: Default
   - **Instance Groups**: (leave default)
   - **Variables**: (leave empty for now)

3. **Click Save**

### Step 4: Add Host to Inventory

1. **Within the Compliance Infrastructure inventory**:
   - Click **Hosts** tab
   - Click **Add** button

2. **Configure Host**:
   - **Name**: `<target-host>`
   - **Description**: `RHEL 9 system to assess`
   - **Variables** (YAML format):
     ```yaml
     ---
     ansible_host: <target-host>
     ansible_user: <ssh-user>
     ansible_python_interpreter: /usr/bin/python3
     platform_type: rhel
     ```

3. **Click Save**

### Step 5: Create Groups (Optional but Recommended)

1. **Click Groups tab**:
   - Click **Add** button

2. **Create RHEL Hosts Group**:
   - **Name**: `os_rhel9` (the group `ansible/playbooks/seed_inventory_groups.yml` creates and uses as the limit of the CIS RHEL 9 template)
   - **Description**: `RHEL 9 CIS/STIG targets`
   - **Variables**:
     ```yaml
     ---
     platform_type: rhel
     ansible_python_interpreter: /usr/bin/python3
     ```

3. **Click Save**

4. **Add Host to Group**:
   - Select the `os_rhel9` group
   - Click **Hosts** tab
   - Click **Add** → **Add existing host**
   - Select `<target-host>`
   - Click **Save**

---

## Part 4: Configure Credentials

### Step 6: Create Machine Credential (SSH)

1. **Navigate to Credentials**:
   - Left menu → **Resources** → **Credentials**
   - Click **Add** button

2. **Configure SSH Credential**:
   - **Name**: `Compliance SSH Credential` (the default `aap_ssh_credential_name`)
   - **Description**: `SSH access with passwordless sudo for compliance scanning`
   - **Organization**: Default
   - **Credential Type**: `Machine`

3. **Type Details**:
   - **Username**: `<ssh-user>`
   - **Password**: (leave empty - using SSH keys)
   - **SSH Private Key**:
     ```bash
     # Get SSH private key from your local machine
     cat ~/.ssh/id_rsa
     # OR
     cat ~/.ssh/id_ed25519

     # Paste the private key into the credential. AAP stores it encrypted.
     ```
   - **Private Key Passphrase**: (if your SSH key has a passphrase)
   - **Privilege Escalation Method**: `sudo`
   - **Privilege Escalation Username**: (leave empty - defaults to root)
   - **Privilege Escalation Password**: (leave empty - passwordless sudo configured)

4. **Click Save**

5. **Create the vault credential**: the playbooks read secrets such as `compliance_db_password` from `ansible/vars/vault_secrets.yml`. Add a credential of type `Vault` named `Ansible Vault` (the default `aap_vault_credential_name`) that holds the vault password, and attach it to every template below. Credentials are attached per template, not per project.

### Step 7: Test Credential (Manual Test)

```bash
# From your local machine
ssh -i ~/.ssh/id_rsa <ssh-user>@<target-host> "sudo -n whoami"
# Should return: root

# If this fails, passwordless sudo is not configured correctly
# Re-run the setup script from the repository on the target host:
sudo bash scripts/setup_passwordless_sudo.sh
```

---

## Part 5: Create Job Templates

`ansible/playbooks/seed_phase2_templates.yml` creates both templates below, with their surveys and credentials, through the controller API. The manual steps show what it creates.

### Step 8: Create Facts Collection Job Template

1. **Navigate to Templates**:
   - Left menu → **Resources** → **Templates**
   - Click **Add** → **Add job template**

2. **Configure Job Template**:
   - **Name**: `AAC - Collect Facts`
   - **Description**: `Collect a complete fact snapshot and store it in compliance_facts (PostgreSQL). No OPA evaluation`
   - **Job Type**: `Run`
   - **Inventory**: `Compliance Infrastructure`
   - **Project**: `Compliance Automation`
   - **Execution Environment**: `AAC Compliance EE`
   - **Playbook**: `ansible/playbooks/collect_all_facts.yml`
   - **Credentials**:
     - Click **Select** → Choose `Compliance SSH Credential` and `Ansible Vault`
   - **Survey / Variables** (YAML format):
     ```yaml
     ---
     target_hosts: linux      # inventory group to collect from
     ```
     The database address (`pg_host`, `pg_port`, `pg_db`) comes from `site_config.yml` or the environment profile, and the password from the vault. Do not put them in the template.

3. **Options** (check these):
   - ✅ **Privilege Escalation**: Enabled
   - ✅ **Enable Webhook**: (optional - for GitHub webhook triggers)

4. **Click Save**

### Step 9: Create OPA Evaluation Job Template

1. **Create new Job Template**:
   - Click **Add** → **Add job template**

2. **Configure**:
   - **Name**: `AAC - Evaluate Stored Facts`
   - **Description**: `Read fact snapshots from compliance_facts, evaluate them in OPA, store results in compliance_results`
   - **Job Type**: `Run`
   - **Inventory**: `Compliance Infrastructure`
   - **Project**: `Compliance Automation`
   - **Execution Environment**: `AAC Compliance EE`
   - **Playbook**: `ansible/playbooks/evaluate_stored_facts.yml`
   - **Credentials**: `Ansible Vault` (no SSH credential: this job does not connect to the hosts)
   - **Survey / Variables**:
     ```yaml
     ---
     target_hostname: all          # a hostname, or all stored hosts
     target_policy: all            # all, CIS RHEL 9, CIS Ubuntu 22.04, CIS Amazon Linux 2023, CIS Windows Server 2022
     facts_snapshot: latest        # latest, or a date YYYY-MM-DD
     cis_rhel9_profile: level1_server
     ```
     The OPA address is not a template variable. The playbook takes it from the environment profile (`opa_security_url`, `opa_compliance_url`, `opa_ot_url`).

3. **Options**:
   - Privilege escalation is not needed: the job runs on the controller side only

4. **Click Save**

---

## Part 6: Create Workflow Template (Advanced)

### Step 10: Create End-to-End Compliance Workflow

1. **Navigate to Templates**:
   - Left menu → **Resources** → **Templates**
   - Click **Add** → **Add workflow template**

2. **Configure Workflow**:
   - **Name**: `Complete Compliance Scan - CIS RHEL 9`
   - **Description**: `Collect facts → Evaluate with OPA → Generate report`
   - **Organization**: Default
   - **Inventory**: `Compliance Infrastructure`
   - **Variables**:
     ```yaml
     ---
     target_hostname: all
     target_policy: "CIS RHEL 9"
     ```

3. **Click Save**

4. **Build Workflow** (in Visualizer):
   - Click **Visualizer** tab
   - Click **Start** button

   **Node 1: Facts Collection**
   - Click **+** on Start
   - **Node Type**: Job Template
   - **Job Template**: `AAC - Collect Facts`
   - **Convergence**: Any
   - Click **Save**

   **Node 2: OPA Evaluation**
   - Click **+** on "AAC - Collect Facts" node
   - **Run**: On Success
   - **Node Type**: Job Template
   - **Job Template**: `AAC - Evaluate Stored Facts`
   - Click **Save**

   **Node 3: Notification (Optional)**
   - Click **+** on "AAC - Evaluate Stored Facts" node
   - **Run**: Always
   - **Node Type**: Job Template
   - **Job Template**: (a notification job, for example one on `ansible/playbooks/notify_servicenow_violations.yml`)
   - Click **Save**

5. **Save Workflow**

---

## Part 7: The Playbooks Behind the Templates

No additional playbooks need to be written. Earlier editions of this guide asked you to create `playbooks/opa_evaluation.yml` around a helper script in `/tmp`; neither is part of this repository, and the playbooks below replace them.

| Playbook | What it does |
|---|---|
| `ansible/playbooks/collect_all_facts.yml` | Connects to the managed Linux hosts, scans them with Ansible fact gathering (`ansible/tasks/collect_linux_compliance_facts.yml`) and stores the snapshot in `compliance_facts`. No OPA call |
| `ansible/playbooks/evaluate_stored_facts.yml` | Reads snapshots from `compliance_facts`, evaluates them in OPA, stores results in `compliance_results` and updates `remediation_status`. No connection to the hosts |
| `ansible/playbooks/cis_rhel9_assessment.yml` | The direct path: collect, evaluate and store in one job. Stores through the role `aac_store_results` |

Playbooks do not carry a literal OPA address. The three OPA URLs come from the environment profile, and a playbook that serves several frameworks sets `framework` and includes `ansible/tasks/resolve_opa_url.yml` to obtain `opa_server_url`. See the [AAP + OPA Integration Guide](AAP_OPA_INTEGRATION_GUIDE.md).

---

## Part 8: Testing the Integration

### Step 11: Test Facts Collection Job

1. **Navigate to Templates**:
   - Select `AAC - Collect Facts`
   - Click **Launch** button (rocket icon)

2. **Verify Job Execution**:
   - Watch the job output in real-time
   - Should show:
     - ✅ Ansible connecting to `<target-host>`
     - ✅ Gathering facts
     - ✅ Storing facts in PostgreSQL
     - ✅ Play recap showing success

3. **Verify in Database**:
   ```bash
   # On the host that runs the compliance database container.
   # <db-container> is the container name: `postgresql` by default in the role
   # aac_compliance_db, `aac-postgresql` in install/existing-aap.
   podman exec <db-container> psql -U postgres -d compliance -c \
     "SELECT id, hostname, framework, collected_at FROM compliance_facts ORDER BY collected_at DESC LIMIT 5;"
   ```

### Step 12: Test OPA Evaluation Job

1. **Launch OPA Evaluation Job**:
   - Select `AAC - Evaluate Stored Facts`
   - Click **Launch**

2. **Verify Execution**:
   - Check job output
   - Should show compliance percentage
   - Should show violations stored

3. **Verify Results in Database**:
   ```bash
   podman exec -i <db-container> psql -U postgres -d compliance << 'EOF'
   SELECT
     hostname,
     policy_name,
     compliance_percentage,
     passed_controls,
     failed_controls,
     evaluation_timestamp
   FROM compliance_results
   ORDER BY evaluation_timestamp DESC
   LIMIT 5;
   EOF
   ```

### Step 13: Test Complete Workflow

1. **Launch Workflow**:
   - Select `Complete Compliance Scan - CIS RHEL 9`
   - Click **Launch**

2. **Watch Workflow Progress**:
   - Visualizer shows each step executing
   - AAC - Collect Facts → Success (green)
   - AAC - Evaluate Stored Facts → Success (green)

3. **Review Output**:
   - Click on each completed job in workflow
   - Review stdout for each step
   - Verify no errors

---

## Part 9: Schedule Automated Scans

### Step 14: Create Schedule for Daily Scans

1. **Navigate to Templates**:
   - Select `Complete Compliance Scan - CIS RHEL 9` workflow

2. **Create Schedule**:
   - Click **Schedules** tab
   - Click **Add** button

3. **Configure Schedule**:
   - **Name**: `Daily CIS Compliance Scan`
   - **Description**: `Run full compliance scan daily at 2 AM`
   - **Start Date/Time**: Select tomorrow's date at 02:00
   - **Local Time Zone**: Select your timezone
   - **Repeat frequency**: `Daily`
   - **Run every**: `1 day`
   - **On days**: Every day
   - **End**: Never

4. **Variables** (optional overrides):
   ```yaml
   ---
   # Override any workflow variables here
   ```

5. **Click Save**

---

## Part 10: GitHub Webhook Integration (Optional)

### Step 15: Configure GitHub Webhook for Auto-Updates

This allows GitHub to notify AAP when code changes, triggering auto-sync.

1. **Get Webhook URL from AAP**:
   - In AAP, go to **Projects**
   - Select `Compliance Automation`
   - Copy the **Webhook URL** (if available)

2. **Configure in GitHub**:
   - Go to: https://github.com/ansible-automated-compliance/aac/settings/hooks
   - Click **Add webhook**
   - **Payload URL**: (paste AAP webhook URL)
   - **Content type**: `application/json`
   - **Secret**: (webhook secret from AAP)
   - **Events**: Select `Just the push event`
   - Click **Add webhook**

3. **Enable in AAP Project**:
   - Projects → `Compliance Automation`
   - Check: ✅ **Update Revision on Launch**
   - Save

Now, when you push to GitHub, AAP will automatically sync the project.

---

## Part 11: Troubleshooting

### Common Issues and Solutions

#### Issue 1: Project Sync Fails

**Symptoms**: Red X on project sync status

**Solutions**:
```bash
# Check if AAP can reach GitHub
ssh <controller-host>
sudo -u <aap-user> curl -I https://github.com

# Check DNS resolution
sudo -u <aap-user> nslookup github.com

# Check if credential is correct
# Re-create credential with correct token/key

# Check AAP logs
ssh <controller-host>
sudo -u <aap-user> podman logs awx_task 2>&1 | grep -i error
```

#### Issue 2: Job Fails - SSH Connection

**Symptoms**: "Failed to connect to host"

**Solutions**:
```bash
# Test SSH connection manually
ssh -i ~/.ssh/id_rsa <ssh-user>@<target-host>

# Verify SSH key in AAP credential matches
# Check /var/log/secure on target for SSH errors
ssh <target-host>
sudo tail -f /var/log/secure

# Verify ansible_host variable in inventory
# Check firewall rules
```

#### Issue 3: Job Fails - Sudo Permission Denied

**Symptoms**: "sudo: a password is required"

**Solutions**:
```bash
# Re-verify passwordless sudo
ssh <target-host> "sudo -n whoami"

# Check sudoers file
ssh <target-host>
sudo cat /etc/sudoers.d/<ssh-user>

# Re-run setup if needed (from the repository)
sudo bash scripts/setup_passwordless_sudo.sh
```

#### Issue 4: Playbook Not Found

**Symptoms**: "Could not find playbook"

**Solutions**:
```bash
# Verify playbook exists in GitHub repo
# Check path in job template matches repo structure
# Sync project again (click sync button)

# Playbook paths are relative to the repository root, for example
#   ansible/playbooks/collect_all_facts.yml

# Check AAP project directory
ssh <controller-host>
sudo -u <aap-user> ls -la /var/lib/awx/projects/
```

#### Issue 5: Database Connection Fails

**Symptoms**: "could not connect to server"

**Solutions**:
```bash
# Verify PostgreSQL container is running (on the database host)
podman ps | grep postgresql

# Verify database is accessible
podman exec <db-container> psql -U postgres -d compliance -c "SELECT 1;"

# Check pg_host in site_config.yml or the environment profile: it must be an
# address the execution environment can reach. Check that the vault credential
# is attached to the template (it supplies compliance_db_password).
```

---

## Part 12: Best Practices

### Security Best Practices

1. **Rotate Database Passwords**:
   Database passwords live in the vault (`ansible/vars/vault_secrets.yml`), never in a command line or a document. Rotate them with the credential rotation workflow `AAC - Rotate Credentials` (`ansible/playbooks/seed_rotation_workflow.yml`, step `rotation_postgres.yml`), which generates a new password, applies it, validates the connection and updates the vault.

2. **Use AAP Credentials for Secrets**:
   - Store DB passwords in AAP credentials, not in plain text
   - Use credential injection in job templates

3. **Rotate SSH Keys Regularly**:
   - Generate new SSH key every 90 days
   - Update AAP credential

4. **Enable Audit Logging**:
   - AAP logs all job executions
   - Review logs periodically

### Operational Best Practices

1. **Version Control Everything**:
   - All playbooks in Git
   - Tag releases (v1.0, v1.1, etc.)
   - Use branches for testing

2. **Test in Dev First**:
   - Create separate inventory for dev/test
   - Test changes before running in prod

3. **Monitor Job Success Rates**:
   - Check AAP dashboard regularly
   - Set up notifications for failures

4. **Backup AAP Configuration**:
   ```bash
   # Export AAP configuration
   awx-manage export --all > /tmp/aap_backup.json
   ```
   Back up the compliance database and the vault with `ansible/playbooks/backup_compliance_db.yml`.

---

## Part 13: Quick Reference

### Essential URLs

| Service | URL | Credentials |
|---------|-----|-------------|
| AAP Web UI | `https://<controller-host>` | your AAP account (password in your vault) |
| GitHub Repo | https://github.com/ansible-automated-compliance/aac | (your GitHub account) |
| OPA services | `opa_security_url`, `opa_compliance_url`, `opa_ot_url` from the environment profile | (no auth) |
| PostgreSQL | `pg_host`:`pg_port` from the environment profile, database `compliance` | from the vault |

### Key AAP Commands (CLI)

```bash
# SSH to AAP server
ssh <controller-host>

# Check AAP containers
sudo -u <aap-user> podman ps

# View AAP logs
sudo -u <aap-user> podman logs awx_task
sudo -u <aap-user> podman logs awx_web

# Restart AAP (if needed)
sudo -u <aap-user> podman restart awx_task awx_web

# Backup AAP database
sudo -u <aap-user> podman exec postgresql pg_dump -U awx awx > /tmp/aap_backup.sql
```

### Common Workflow

**Daily Operations**:
1. Log into AAP: `https://<controller-host>`
2. Check dashboard for job status
3. Review any failed jobs
4. Launch manual scans if needed

**After Code Changes**:
1. Push to GitHub
2. AAP auto-syncs project (if webhook configured)
3. Test job template with new code
4. Schedule/run production jobs

**Monthly Maintenance**:
1. Review audit logs
2. Check database size
3. Backup compliance database
4. Update playbooks as needed

---

## Part 14: Next Steps

### After Integration Complete

1. **✅ Extend to More Hosts**:
   - Add additional RHEL systems to inventory
   - Run facts collection across fleet
   - Compare compliance across systems

2. **✅ Add More Policies**:
   - NIST 800-53
   - PCI-DSS
   - HIPAA
   - SOC 2

3. **✅ Create Dashboards**:
   - Grafana dashboard for compliance trends (`ansible/playbooks/deploy_grafana_dashboard.yml`)
   - Query the `compliance_results` table
   - Visualize compliance over time

4. **✅ Automated Remediation**:
   - Create remediation playbooks
   - Link to violations
   - Auto-fix common issues

5. **✅ Reporting**:
   - Weekly compliance reports
   - Email notifications
   - Export to PDF/CSV

---

## Support

**Documentation References**:
- Main README: [`README.md`](../../README.md)
- Compliance system overview: [`docs/operations/COMPLIANCE_SYSTEM_README.md`](../archive/COMPLIANCE_SYSTEM_README.md)
- OPA Scaling Guide: [`docs/operations/OPA_SCALING_GUIDE.md`](../operations/OPA_SCALING_GUIDE.md)
- This Guide: `docs/integration/AAP_INTEGRATION_GUIDE.md`

**Troubleshooting**:
- Check AAP logs: `sudo -u <aap-user> podman logs awx_task`
- Check PostgreSQL: `podman logs <db-container>`
- Check OPA: `curl <opa-security-url>/health` (the URL is `opa_security_url` in the environment profile)

**Repository**: github.com:ansible-automated-compliance/aac

---

*Last Updated: April 2026*
*Maintained by: Claude & Tim Coulter*
