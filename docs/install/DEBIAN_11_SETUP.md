# Debian 11 CIS Compliance Setup Guide

**Author:** Tim Coulter & Claude
**Date:** November 24, 2025
**Repository:** ansible-automated-compliance/aac
**Last reviewed:** 2026-12-15

---

## Overview

CIS compliance assessment for **Debian 11** using modular OPA policies and Ansible automation via SSH.

**Current state (checked 2026-12-15).** The policy modules are a derived set (see [Policy Modules](#policy-modules-14-modules)). `ansible/playbooks/cis_debian_11_assessment.yml` gathers Ansible
facts and a short set of read-only commands, sends them to `cis_debian_11/compliance_assessment` and writes the
facts and the report as JSON files. The modules fail closed: a recommendation whose facts the playbook does
not send is reported as a finding, never as a pass, so a run of this playbook alone reports findings for the
facts it does not collect. The playbook does not write to the evidence database.

**Known defect (2026-12-15).** The playbook's first task, "Verify this is Debian 11", asserts
`ansible_distribution_version` is both `>= 11` and `< 11`, which no host satisfies, so a run stops there until
the upper bound in `ansible/playbooks/cis_debian_11_assessment.yml` is corrected to `12`. The policy modules
can be queried directly in the meantime (see [Query OPA Directly](#query-opa-directly)).

### Architecture

```
Debian Servers → SSH → Ansible (fact collection) → OPA (policy evaluation) → Reports
```

---

## Policy Modules (14 Modules)

These modules are a **derived** set: the controls of `policies/benchmarks/cis/ubuntu_20_04/` (CIS Ubuntu Linux
20.04 LTS Benchmark v3.0.0, 163 control ids) applied to Debian 11. They are not authored against a CIS Debian
11 benchmark, and every report says so in its `benchmark` field; the module's `README.md` gives the provenance.

Located in `policies/benchmarks/cis/debian_11/` (the `policies/` submodule):

1. **`filesystem_validation.rego`** - Filesystem partitioning, mount options, USB storage
2. **`initial_setup_validation.rego`** - System initialization and configuration
3. **`services_validation.rego`** - Unnecessary service checks
4. **`network_validation.rego`** - Network parameters and firewall (UFW)
5. **`logging_validation.rego`** - Rsyslog and system logging
6. **`auditd_validation.rego`** - Audit daemon configuration
7. **`ssh_validation.rego`** - SSH server hardening
8. **`pam_validation.rego`** - Password policies and authentication
9. **`sudo_validation.rego`** - Privilege escalation settings
10. **`apparmor_validation.rego`** - AppArmor mandatory access control (Debian default)
11. **`user_group_validation.rego`** - User and group security
12. **`cron_validation.rego`** - Scheduled job security
13. **`boot_security_validation.rego`** - Boot loader and process hardening
14. **`file_permissions_validation.rego`** - System file permissions

### Master Orchestrator
- **File:** `cis_debian_11_complete.rego`
- **API Endpoint:** `POST /v1/data/cis_debian_11/compliance_assessment` on the security OPA service
  (`opa_security_url`); this is the endpoint the playbook queries
- **Report entrypoint:** `POST /v1/data/cis_debian_11/main/compliance_report` (flat report: `total_controls` 163,
  `passed_controls`, `failed_controls`, `compliance_percentage`, `violations`)
- **Framework key:** `cis_debian_11`

---

## Prerequisites

### Debian Server Requirements

1. **Debian 11** (Bullseye)
2. **Python 3.9+** (Debian 11 ships Python 3.9)
3. **SSH server enabled** (`openssh-server` package)
4. **Sudo privileges** for the Ansible user
5. **Network connectivity** to Ansible controller on port 22

### Ansible Controller Requirements

1. **ansible-core 2.15+** (what the `aac-compliance-ee` execution environment installs)
2. **SSH key-based authentication** (recommended) or password authentication
3. **Network access** to Debian servers on SSH port 22

---

## Debian Server Configuration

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
ssh-keygen -t rsa -b 4096 -f ~/.ssh/debian_ansible_key

# Copy public key to Debian server
ssh-copy-id -i ~/.ssh/debian_ansible_key.pub ansible@<debian-server-ip>

# Test SSH connection
ssh -i ~/.ssh/debian_ansible_key ansible@<debian-server-ip>
```

### Step 4: Configure Firewall (UFW)

```bash
# UFW is not installed by default on Debian
sudo apt install -y ufw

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
ssh ansible@<debian-server-ip>
```

### Configure Ansible Inventory

Edit `ansible/inventory/debian_11_test.yml`:

```yaml
all:
  hosts:
    debian-server-01:
      ansible_host: 192.0.2.30
      ansible_user: ansible
      ansible_ssh_private_key_file: ~/.ssh/debian_ansible_key
      ansible_become: yes

  vars:
    opa_security_url: "http://<opa-host>:8181"   # the security OPA service
    target_platform: "debian_11"
    compliance_framework: "cis"
    report_dir: "/tmp/compliance_assessments"
```

The playbook sets `opa_server_url` itself from `opa_security_url` (a play variable, so an `opa_server_url` in
the inventory is not used) and does not load `ansible/vars/site_config.yml`: supply `opa_security_url` in the
inventory, as above, or as an extra variable. `report_dir` is optional; `/tmp/compliance_assessments` is the
default.

### Test Connectivity

```bash
cd ansible   # from the repository root

# Test SSH connectivity
ansible -i inventory/debian_11_test.yml all -m ping

# Expected output:
# debian-server-01 | SUCCESS => {
#     "changed": false,
#     "ping": "pong"
# }

# Test sudo access
ansible -i inventory/debian_11_test.yml all -m shell -a "whoami" --become

# Expected output:
# debian-server-01 | CHANGED | rc=0 >>
# root
```

---

## Running Compliance Assessment

The supported way to assess real hosts is an AAP job template (see
[AAP Job Template Configuration](#aap-job-template-configuration)). The shell form below is for a development
checkout with the `policies/` submodule loaded into OPA.

### Full Assessment

```bash
cd ansible   # from the repository root

# Run complete CIS Debian 11 assessment
ansible-playbook -i inventory/debian_11_test.yml \
  playbooks/cis_debian_11_assessment.yml

# With verbose output
ansible-playbook -i inventory/debian_11_test.yml \
  playbooks/cis_debian_11_assessment.yml -v
```

### Query OPA Directly

```bash
# The security OPA service (the value of opa_security_url for your install)
OPA=http://<opa-host>:8181

# Check if policies are loaded (policy ids are debian_11_<module>)
curl -s $OPA/v1/policies | jq '.result[].id' | grep debian_11

# Test orchestrator with sample data
curl -s -X POST $OPA/v1/data/cis_debian_11/compliance_assessment \
  -H 'Content-Type: application/json' \
  -d '{
    "input": {
      "system_info": {
        "hostname": "debian-test",
        "distribution": "Debian",
        "distribution_version": "11"
      }
    }
  }' | jq

# Check specific module
curl -s $OPA/v1/data/cis_debian_11/filesystem | jq
```

`cis_debian_11` is not enabled by default in `ansible/vars/framework_catalog.yml`. If the first command lists
nothing, run "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`) with `source: extra_vars`
and `frameworks_to_load: cis_debian_11`, or enable the framework for the tenant.

---

## Reports

Assessment reports are saved to `/tmp/compliance_assessments/` (or `report_dir`) on the control node; inside
the execution environment when the playbook runs as an AAP job, where the files do not outlive the job:

- **Facts:** `<hostname>_debian_11_facts_<timestamp>.json`
- **Compliance Report:** `<hostname>_debian_11_compliance_report_<timestamp>.json`

### Report Structure

```json
{
  "assessment_metadata": {
    "hostname": "debian-server-01",
    "benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (see README)",
    "target_platform": "Debian 11",
    "assessment_time": 1764000000000000000
  },
  "system_info": {
    "distribution": "Debian",
    "distribution_version": "11",
    "kernel": "5.4.0-...",
    "architecture": "x86_64"
  },
  "compliance_summary": {
    "overall_compliance": "compliant",
    "compliance_percentage": 100,
    "total_violations": 0,
    "risk_level": "low"
  },
  "module_status": [
    {
      "module": "filesystem",
      "compliant": true,
      "violations": 0
    }
  ],
  "violations": []
}
```

---

## Integration with AAP Workflow

### Add to PostgreSQL Tracking

This playbook does not store its result in the evidence database:

1. Facts and the report are written as JSON files (see [Reports](#reports))
2. `store_compliance_facts.yml` and `store_compliance_results.yml` read
   `<hostname>_facts_<timestamp>.json` and `<hostname>_compliance_report_<timestamp>.json`; this playbook
   writes `<hostname>_debian_11_facts_...` and `<hostname>_debian_11_compliance_report_...`, so those two playbooks
   do not pick its files up
3. Results in this repository are stored through role `aac_store_results` (as
   `cis_ubuntu_22_04_assessment.yml` and `cis_windows_server_2022_assessment.yml` do); this playbook does not
   call it yet
4. Reporting from stored rows: [Compliance Reporting](../operations/COMPLIANCE_REPORTING.md)

### AAP Job Template Configuration

**Job Template: "CIS Debian 11 - Assessment"**
- **Playbook:** `ansible/playbooks/cis_debian_11_assessment.yml`
- **Inventory:** Debian 11 inventory
- **Credentials:** SSH credential (private key or password)
- **Variables:**
  ```yaml
  opa_security_url: http://<opa-host>:8181   # required: the playbook does not load site_config.yml
  ```

No seeder playbook in this repository registers this template; create it in the controller.

---

## Troubleshooting

### SSH Connection Failed

**Error:** `Connection refused` or `Permission denied`

**Solutions:**
1. Verify SSH is running: `sudo systemctl status ssh`
2. Check firewall: `sudo ufw status`
3. Test SSH locally: `ssh localhost`
4. Verify SSH key permissions: `chmod 600 ~/.ssh/debian_ansible_key`

### Authentication Failed

**Error:** `Permission denied (publickey,password)`

**Solutions:**
1. Verify SSH key is correct: `ssh -i ~/.ssh/debian_ansible_key ansible@<server-ip>`
2. Check `/var/log/auth.log` on Debian server for details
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

**Solution:** Debian 11 uses Python 3 by default. Ensure ansible_python_interpreter is set:
```yaml
ansible_python_interpreter: /usr/bin/python3
```

### AppArmor Module Errors

**Error:** `apparmor_status: command not found`

**Solution:** The playbook handles this gracefully. AppArmor may not be installed on minimal Debian installations. Install it:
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
   ssh-keygen -t ed25519 -f ~/.ssh/debian_ansible_key_new

   # Copy to servers
   ssh-copy-id -i ~/.ssh/debian_ansible_key_new.pub ansible@<server-ip>
   ```

---

## Module Expansion

The modules are not stubs: they are hand-written rules that fail closed (with no facts the report is
0 of 163 passed). To change or extend them:

1. The module files live in `policies/benchmarks/cis/debian_11/`, in the policy library (the `policies/`
   submodule's own repository); a change is made there, with its tests, and arrives here as a submodule pin
   update
2. To raise what a run can decide, extend the fact gathering in
   `ansible/playbooks/cis_debian_11_assessment.yml` to the facts the modules read
3. Reload policies into OPA with "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`,
   `frameworks_to_load: cis_debian_11`)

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
- Download: [CIS Debian Linux 11 Benchmark](https://www.cisecurity.org/benchmark/debian_linux) (the modules here are derived from the Ubuntu 20.04 benchmark, see [Policy Modules](#policy-modules-14-modules))

### Debian Documentation
- SSH Server: https://wiki.debian.org/SSH
- UFW Firewall: https://wiki.debian.org/Uncomplicated%20Firewall%20%28ufw%29
- AppArmor: https://wiki.debian.org/AppArmor

### Ansible Documentation
- Ansible for Debian: https://docs.ansible.com/ansible/latest/collections/ansible/builtin/
- SSH Connection: https://docs.ansible.com/ansible/latest/user_guide/connection_details.html

---

**Last Updated:** November 24, 2025
**Status:** 14 hand-written modules, 163 control ids evaluated, fail closed; the playbook writes JSON reports and does not store to the evidence database
**Next Steps:** Extend the playbook's fact collection to the modules' inputs and store results through `aac_store_results`
