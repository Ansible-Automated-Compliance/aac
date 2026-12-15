# Ubuntu 22.04 LTS CIS Compliance Setup Guide

**Author:** Tim Coulter & Claude
**Date:** November 24, 2025
**Repository:** ansible-automated-compliance/aac
**Last reviewed:** 2026-12-15

---

## Overview

CIS compliance assessment for **Ubuntu 22.04 LTS** using modular OPA policies and Ansible automation via SSH.

**Current state (checked 2026-12-15).** The policy module covers every recommendation of CIS Ubuntu Linux
22.04 LTS Benchmark v3.0.0. Two collectors feed it:

- `ansible/playbooks/cis_ubuntu_22_04_assessment.yml` (this guide) gathers Ansible facts and a short set of
  read-only commands, evaluates them and stores the result. Its payload was written for the earlier
  hand-written modules and carries one of the input keys the v3.0.0 module reads
  (`disabled_filesystem_modules`); every recommendation whose facts are not sent is reported as
  `evidence missing` and counted as failed, never as a pass. Evaluated with that payload shape, the report lists
  20 of the 21 sections in `sections_not_assessed`.
- `ansible/playbooks/collect_all_facts.yml` followed by `ansible/playbooks/evaluate_stored_facts.yml` (job
  templates "AAC - Collect Facts" and "AAC - Evaluate Stored Facts", registered by
  `ansible/playbooks/seed_phase2_templates.yml`) collects with the shared Linux collector
  `ansible/tasks/collect_linux_compliance_facts.yml` and evaluates Ubuntu 22.04 hosts against the same
  entrypoint (registry entry "CIS Ubuntu 22.04").

### Architecture

```
Ubuntu Servers → SSH → Ansible (fact collection) → OPA (policy evaluation) → Reports
```

---

## Policy Modules (21 Section Modules)

Located in `policies/benchmarks/cis/ubuntu_22_04/` (the `policies/` submodule), generated from the CIS
Ubuntu Linux 22.04 LTS Benchmark v3.0.0 workbook by `tools/cis_generators/gen_ubuntu_22_04.py`. All 306
recommendations: 290 Automated, decided from collected facts, and 16 Manual, which are attestations
(`input.attest.<name>`). The module's `README.md` holds the full input contract and the per-profile totals.

1. **`filesystem.rego`** - 1.1 Filesystem (kernel modules, partitions, mount options)
2. **`package_management.rego`** - 1.2 Package management (apt)
3. **`apparmor.rego`** - 1.3 AppArmor mandatory access control
4. **`bootloader.rego`** - 1.4 Bootloader
5. **`process_hardening.rego`** - 1.5 Additional process hardening
6. **`banners.rego`** - 1.6 Command line warning banners
7. **`gdm.rego`** - 1.7 GNOME Display Manager
8. **`services.rego`** - 2.1-2.2 Server and client services
9. **`time_sync.rego`** - 2.3 Time synchronization
10. **`job_schedulers.rego`** - 2.4 Job schedulers (cron, at)
11. **`network.rego`** - 3 Network
12. **`firewall.rego`** - 4 Host based firewall (ufw)
13. **`ssh.rego`** - 5.1 SSH server
14. **`sudo.rego`** - 5.2 Privilege escalation
15. **`pam.rego`** - 5.3 Pluggable Authentication Modules
16. **`accounts.rego`** - 5.4 User accounts and environment
17. **`logging.rego`** - 6.1 System logging (journald, rsyslog)
18. **`auditd.rego`** - 6.2 System auditing
19. **`integrity.rego`** - 6.3 Integrity checking (AIDE)
20. **`file_permissions.rego`** - 7.1 System file and directory access
21. **`user_group.rego`** - 7.2 Local user and group settings

### Roll-up and Entrypoint
- **Roll-up:** `cis_ubuntu_22_04.rego` (package `cis_ubuntu_22_04`)
- **Report entrypoint:** `cis_ubuntu_22_04_main.rego`, queried as
  `POST /v1/data/cis_ubuntu_22_04/main/compliance_report` on the security OPA service (`opa_security_url`)
- **Framework key:** `cis_ubuntu_2204` (`cis_ubuntu_2204_key_main.rego`,
  `POST /v1/data/cis_ubuntu_2204/main/compliance_report`); this is the key in `opa_framework_map` and in
  `ansible/vars/framework_catalog.yml`
- **Profile:** `input.profile` is `level1_server`, `level2_server`, `level1_workstation` or
  `level2_workstation`

---

## Prerequisites

### Ubuntu Server Requirements

1. **Ubuntu 22.04 LTS** (Jammy Jellyfish)
2. **Python 3.10+** (included by default in Ubuntu 22.04)
3. **SSH server enabled** (`openssh-server` package)
4. **Sudo privileges** for the Ansible user
5. **Network connectivity** to Ansible controller on port 22

### Ansible Controller Requirements

1. **ansible-core 2.15+** (what the `aac-compliance-ee` execution environment installs)
2. **SSH key-based authentication** (recommended) or password authentication
3. **Network access** to Ubuntu servers on SSH port 22

---

## Ubuntu Server Configuration

### Step 1: Install SSH Server (if not already installed)

```bash
# Update package list
sudo apt update

# Install OpenSSH server
sudo apt install -y openssh-server

# Enable and start SSH service
sudo systemctl enable ssh
sudo systemctl start ssh

# Verify SSH is running
sudo systemctl status ssh
```

### Step 2: Configure Ansible User

#### Option A: Create dedicated Ansible user (Recommended)

```bash
# Create ansible user
sudo useradd -m -s /bin/bash ansible
sudo passwd ansible

# Add to sudo group
sudo usermod -aG sudo ansible

# Configure passwordless sudo (for automation)
echo "ansible ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/ansible
sudo chmod 0440 /etc/sudoers.d/ansible
```

#### Option B: Use existing user with sudo privileges

```bash
# Verify user has sudo access
sudo -l

# If needed, add user to sudo group
sudo usermod -aG sudo $USER
```

### Step 3: Setup SSH Key Authentication (Recommended)

On the Ansible controller:

```bash
# Generate SSH key pair (if you don't have one)
ssh-keygen -t rsa -b 4096 -f ~/.ssh/ubuntu_ansible_key

# Copy public key to Ubuntu server
ssh-copy-id -i ~/.ssh/ubuntu_ansible_key.pub ansible@<ubuntu-server-ip>

# Test SSH connection
ssh -i ~/.ssh/ubuntu_ansible_key ansible@<ubuntu-server-ip>
```

### Step 4: Configure Firewall (UFW)

```bash
# Enable UFW firewall
sudo ufw enable

# Allow SSH
sudo ufw allow 22/tcp

# Check status
sudo ufw status
```

---

## Ansible Controller Configuration

### Install Dependencies

```bash
# Ansible is already available on AAP server
# Verify SSH connectivity
ssh ansible@<ubuntu-server-ip>
```

### Configure Ansible Inventory

Edit `ansible/inventory/ubuntu_22_04_test.yml`:

```yaml
all:
  hosts:
    ubuntu-server-01:
      ansible_host: 192.0.2.30
      ansible_user: ansible
      ansible_ssh_private_key_file: ~/.ssh/ubuntu_ansible_key
      ansible_become: yes

  vars:
    target_platform: "ubuntu_22_04"
    compliance_framework: "cis"
```

The OPA address is not an inventory setting for this playbook. It loads `ansible/vars/site_config.yml`
(git-ignored; create it from `ansible/vars/site_config.yml.example`) and uses `opa_security_url` from it.
Set `opa_server_url` (inventory or extra var) only to point one run at a different OPA service. The report
directory is fixed in the playbook (`assessment_report_dir`, `reports/` at the repository root); `report_dir`
is not read.

### Test Connectivity

```bash
cd ansible   # from the repository root

# Test SSH connectivity
ansible -i inventory/ubuntu_22_04_test.yml all -m ping

# Expected output:
# ubuntu-server-01 | SUCCESS => {
#     "changed": false,
#     "ping": "pong"
# }

# Test sudo access
ansible -i inventory/ubuntu_22_04_test.yml all -m shell -a "whoami" --become

# Expected output:
# ubuntu-server-01 | CHANGED | rc=0 >>
# root
```

---

## Running Compliance Assessment

The supported way to assess real hosts is an AAP job template (see
[AAP Job Template Configuration](#aap-job-template-configuration)). The shell form below works from a
development checkout that has `ansible/vars/site_config.yml`, the vault file or database settings that role
`aac_store_results` needs, and the `policies/` submodule loaded into OPA.

### Full Assessment

```bash
cd ansible   # from the repository root

# Run complete CIS Ubuntu 22.04 assessment
ansible-playbook -i inventory/ubuntu_22_04_test.yml \
  playbooks/cis_ubuntu_22_04_assessment.yml

# With verbose output
ansible-playbook -i inventory/ubuntu_22_04_test.yml \
  playbooks/cis_ubuntu_22_04_assessment.yml -v
```

### Query OPA Directly

```bash
# The security OPA service (the value of opa_security_url for your install)
OPA=http://<opa-host>:8181

# Check if policies are loaded (policy ids are ubuntu_22_04_<module>)
curl -s $OPA/v1/policies | jq '.result[].id' | grep ubuntu_22_04

# Query the report entrypoint with sample data (facts not supplied are reported as evidence missing)
curl -s -X POST $OPA/v1/data/cis_ubuntu_22_04/main/compliance_report \
  -H 'Content-Type: application/json' \
  -d '{
    "input": {
      "system_info": {
        "hostname": "ubuntu-test",
        "distribution": "Ubuntu",
        "distribution_version": "22.04"
      }
    }
  }' | jq

# Check specific module
curl -s $OPA/v1/data/cis_ubuntu_22_04/filesystem | jq
```

`cis_ubuntu_2204` is not enabled by default in `ansible/vars/framework_catalog.yml`. If the first command
lists nothing, run "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`) with
`source: extra_vars` and `frameworks_to_load: cis_ubuntu_2204`, or enable the framework for the tenant.

---

## Reports

Assessment reports are saved to `reports/` at the repository root, on the control node (inside the execution
environment when the playbook runs as an AAP job, where the files do not outlive the job). The record that
lasts is the row role `aac_store_results` writes to `compliance_results` (framework `cis_ubuntu_2204`),
with the Certifiable Audit Artifact:

- **Facts:** `<hostname>_ubuntu_22_04_facts_<timestamp>.json`
- **Compliance Report:** `<hostname>_ubuntu_22_04_compliance_report_<timestamp>.json`

### Report Structure

The report is the flat object `cis_ubuntu_22_04.main.compliance_report` returns (keys as in
`cis_ubuntu_22_04_main.rego`; values below are illustrative):

```json
{
  "framework": "cis_ubuntu_22_04",
  "benchmark": "CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0",
  "version": "v3.0.0",
  "profile": "level1_server",
  "total_controls": 246,
  "standard_total": 306,
  "controls_basis": "CIS recommendations applicable to the selected profile (every one evaluated)",
  "passed_controls": 246,
  "failed_controls": 0,
  "compliance_percentage": 100,
  "section_compliance_percentage": 100,
  "compliant": true,
  "violations": [],
  "violation_count": 0,
  "section_results": {},
  "sections_not_assessed": [],
  "missing_inputs": [],
  "assessment_coverage_percentage": 100
}
```

---

## Integration with AAP Workflow

### PostgreSQL Tracking

The playbook stores its own result; no separate storing playbook is needed:

1. Facts are collected and saved as JSON
2. OPA evaluates them (`cis_ubuntu_22_04/main/compliance_report`); no report from OPA fails the job, nothing is
   stored
3. Role `aac_store_results` writes the row to `compliance_results` (framework `cis_ubuntu_2204`, policy name
   "CIS Ubuntu 22.04") and the Certifiable Audit Artifact (`aac_caa_enabled: true`)
4. Reporting from the stored rows: [Compliance Reporting](../operations/COMPLIANCE_REPORTING.md)

### AAP Job Template Configuration

No seeder playbook in this repository registers a template for this playbook; create it in the controller
(or evaluate Ubuntu 22.04 hosts with the seeded "AAC - Collect Facts" and "AAC - Evaluate Stored Facts"
templates).

**Job Template: "CIS Ubuntu 22.04 - Assessment"**
- **Playbook:** `ansible/playbooks/cis_ubuntu_22_04_assessment.yml`
- **Inventory:** Ubuntu 22.04 inventory
- **Credentials:** SSH credential (private key or password), plus the vault and evidence-database
  credentials your install uses for `aac_store_results`
- **Variables:** none required; `opa_security_url` comes from `ansible/vars/site_config.yml` in the project
  checkout. Optional:
  ```yaml
  opa_server_url: http://<opa-host>:8181   # only to override opa_security_url for this template
  ```

---

## Troubleshooting

### SSH Connection Failed

**Error:** `Connection refused` or `Permission denied`

**Solutions:**
1. Verify SSH is running: `sudo systemctl status ssh`
2. Check firewall: `sudo ufw status`
3. Test SSH locally: `ssh localhost`
4. Verify SSH key permissions: `chmod 600 ~/.ssh/ubuntu_ansible_key`

### Authentication Failed

**Error:** `Permission denied (publickey,password)`

**Solutions:**
1. Verify SSH key is correct: `ssh -i ~/.ssh/ubuntu_ansible_key ansible@<server-ip>`
2. Check `/var/log/auth.log` on Ubuntu server for details
3. Ensure public key is in `~/.ssh/authorized_keys`
4. Verify user exists: `id ansible`

### Sudo Password Required

**Error:** `Missing sudo password`

**Solutions:**
1. Configure passwordless sudo: `/etc/sudoers.d/ansible`
2. Or provide sudo password in inventory:
   ```yaml
   ansible_become_password: "{{ vault_sudo_password }}"
   ```

### Python Not Found

**Error:** `python: not found`

**Solution:** Ubuntu 22.04 uses Python 3 by default. Ensure ansible_python_interpreter is set:
```yaml
ansible_python_interpreter: /usr/bin/python3
```

### AppArmor Module Errors

**Error:** `apparmor_status: command not found`

**Solution:** The playbook handles this gracefully. AppArmor may not be installed on minimal Ubuntu installations. Install it:
```bash
sudo apt install -y apparmor apparmor-utils
```

---

## Security Best Practices

### Production Deployment

1. **Use Ansible Vault** for credentials:
   ```bash
   ansible-vault encrypt_string --stdin-name 'ansible_password'   # reads the value from stdin
   ```

2. **Restrict SSH access** by IP in `/etc/ssh/sshd_config`:
   ```
   AllowUsers ansible@192.0.2.0/24
   ```

3. **Use SSH key authentication only** (disable password auth):
   ```
   PasswordAuthentication no
   ```

4. **Limit sudo commands** (if full passwordless sudo is too permissive):
   ```
   ansible ALL=(ALL) NOPASSWD: /usr/bin/apt, /usr/bin/systemctl
   ```

5. **Enable SSH logging**:
   ```
   # In /etc/ssh/sshd_config
   LogLevel INFO
   ```

6. **Rotate SSH keys regularly**:
   ```bash
   # Generate new key
   ssh-keygen -t ed25519 -f ~/.ssh/ubuntu_ansible_key_new

   # Copy to servers
   ssh-copy-id -i ~/.ssh/ubuntu_ansible_key_new.pub ansible@<server-ip>
   ```

---

## Module Expansion

The modules are not stubs: every recommendation has an evidence rule and a pass rule, and facts that were not
collected fail as `evidence missing`. They are generated, so they are not edited by hand:

1. The module files in `policies/benchmarks/cis/ubuntu_22_04/` are written by
   `tools/cis_generators/gen_ubuntu_22_04.py` in the policy library (the `policies/` submodule's own
   repository); a change is made there and arrives here as a submodule pin update
2. What remains to expand is collection: port the fact gathering in
   `ansible/playbooks/cis_ubuntu_22_04_assessment.yml` to the input contract in the module's `README.md`
3. Reload policies into OPA with "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`,
   `frameworks_to_load: cis_ubuntu_2204`)

---

## Multi-OS Platform Status

Measured in the `policies/` submodule at the pinned commit on 2026-12-15 (the benchmark named is the one
each module's report states; the count is what the module reports, not a quoted figure):

| OS | Policy directory under `policies/benchmarks/cis/` | Benchmark the module reports | Recommendations in the module | Assessment playbook |
|----|----|----|----|----|
| RHEL 9 | `rhel_9/` | CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0 | 352 | `cis_rhel9_assessment.yml` |
| RHEL 8 | `rhel_8/` | CIS Red Hat Enterprise Linux 8 Benchmark v4.0.0 | 322 | `cis_rhel8_assessment.yml` |
| Rocky Linux 8 | `rocky_linux_8/` | CIS Rocky Linux 8 Benchmark v3.0.0 | 322 | `cis_rocky_linux_8_assessment.yml` |
| Ubuntu 20.04 | `ubuntu_20_04/` | CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 | 163 control ids evaluated | `cis_ubuntu_20_04_assessment.yml` |
| Ubuntu 22.04 | `ubuntu_22_04/` | CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0 | 306 | `cis_ubuntu_22_04_assessment.yml` |
| Debian 11 | `debian_11/` | Derived from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (not authored against a Debian 11 benchmark) | 163 control ids evaluated | `cis_debian_11_assessment.yml` |
| Windows Server 2019 | `windows_server_2019_modular/` | CIS Microsoft Windows Server 2019 Benchmark v5.0.0 | 400 | `cis_windows_server_2019_assessment.yml` |
| Windows Server 2022 | `windows_server_2022_modular/` | CIS Microsoft Windows Server 2022 Benchmark v5.1.0 | 408 | `cis_windows_server_2022_assessment.yml` |

How much of each module a dedicated playbook's fact collection feeds differs per operating system; each
setup guide in this directory states it for its own playbook.

---

## Additional Resources

### CIS Benchmark
- Download: [CIS Ubuntu Linux 22.04 LTS Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux)

### Ubuntu Documentation
- SSH Server: https://ubuntu.com/server/docs/service-openssh
- UFW Firewall: https://help.ubuntu.com/community/UFW
- AppArmor: https://ubuntu.com/server/docs/security-apparmor

### Ansible Documentation
- Ansible for Ubuntu: https://docs.ansible.com/ansible/latest/collections/ansible/builtin/
- SSH Connection: https://docs.ansible.com/ansible/latest/user_guide/connection_details.html

---

**Last Updated:** November 24, 2025
**Status:** Policy module covers all 306 recommendations of v3.0.0; the dedicated playbook's fact collection is not yet ported to the module's input contract
**Next Steps:** Port the playbook's fact collection to the v3.0.0 input contract
