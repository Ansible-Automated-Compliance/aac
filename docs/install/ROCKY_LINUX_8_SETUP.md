# Rocky Linux 8 CIS Compliance Setup Guide

**Author:** Tim Coulter & Claude
**Date:** November 24, 2025
**Repository:** ansible-automated-compliance/aac
**Last reviewed:** 2026-12-15

---

## Overview

CIS compliance assessment for **Rocky Linux 8** using modular OPA policies and Ansible automation via SSH.

**Current state (checked 2026-12-15).** The policy module covers every recommendation of CIS Rocky Linux 8
Benchmark v3.0.0. `ansible/playbooks/cis_rocky_linux_8_assessment.yml` gathers Ansible facts (`setup`),
the modprobe configuration, `sestatus` and the firewalld state, sends them to
`cis_rocky_linux_8/compliance_assessment` and writes the facts and a report as JSON files (it also reads
`findmnt`, `sshd_config` and `auditd.conf`, which are not yet part of the payload). Its payload was written for the earlier hand-written modules: the v3.0.0 module reads
the input contract of `policies/benchmarks/cis/rhel_8/`, so most recommendations are reported as
`evidence missing` and counted as failed, never as a pass (evaluated with this payload shape, 13 of the 14
sections are listed in `sections_not_assessed`). The playbook does not write to the evidence database.

Rocky Linux is a community-driven, enterprise-grade operating system designed to be 100% bug-for-bug compatible with Red Hat Enterprise Linux 8, providing a free RHEL alternative.

### Architecture

```
Rocky Linux Servers → SSH → Ansible (fact collection) → OPA (policy evaluation) → Reports
```

---

## Policy Modules (14 Modules)

Located in `policies/benchmarks/cis/rocky_linux_8/` (the `policies/` submodule), generated from the CIS Rocky
Linux 8 Benchmark v3.0.0 workbook by `tools/cis_generators/gen_rocky_linux_8.py`. All 322 recommendations:
299 Automated, decided from collected facts, and 23 Manual, which are attestations (`input.attest.<name>`).

1. **`filesystem_validation.rego`** - 1.1 Filesystem
2. **`initial_setup_validation.rego`** - 1.2, 1.6-1.8 Packages, crypto policy, banners, GDM
3. **`services_validation.rego`** - 2.1-2.3 Services, clients, time synchronization
4. **`network_validation.rego`** - 3, 4 Network, firewalld
5. **`logging_validation.rego`** - 6.2 Logging (journald, rsyslog)
6. **`auditd_validation.rego`** - 6.3 auditd
7. **`ssh_validation.rego`** - 5.1 SSH server
8. **`pam_validation.rego`** - 5.3, 5.4 PAM, user accounts and environment
9. **`sudo_validation.rego`** - 5.2 Privilege escalation
10. **`selinux_validation.rego`** - 1.3 SELinux
11. **`user_group_validation.rego`** - 7.2 Local users and groups
12. **`cron_validation.rego`** - 2.4 Job schedulers
13. **`boot_security_validation.rego`** - 1.4, 1.5, 6.1 Bootloader, process hardening, AIDE
14. **`file_permissions_validation.rego`** - 7.1 System file permissions

`l2_validation.rego` (`cis_rocky_linux_8.l2`) is a view of the Level 2 - Server recommendations.

### Master Orchestrator
- **File:** `cis_rocky_linux_8_complete.rego` (roll-up, package `cis_rocky_linux_8`)
- **API Endpoint:** `POST /v1/data/cis_rocky_linux_8/compliance_assessment` on the security OPA service
  (`opa_security_url`); this is the endpoint the playbook queries
- **Report entrypoint:** `cis_rocky_linux_8_main.rego`,
  `POST /v1/data/cis_rocky_linux_8/main/compliance_report`
- **Framework key:** `cis_rocky_linux_8`
- **Profile:** `input.profile` is `level1_server` (257 recommendations), `level2_server` (322),
  `level1_workstation` (252) or `level2_workstation` (317)

---

## Prerequisites

### Rocky Linux Requirements

1. **Rocky Linux 8.x** (any point release)
2. **Python 3.6+** (included by default)
3. **SSH server enabled** (`openssh-server`)
4. **Sudo privileges** for Ansible user
5. **Network connectivity** to Ansible controller on port 22

### Ansible Controller Requirements

1. **ansible-core 2.15+** (what the `aac-compliance-ee` execution environment installs)
2. **SSH key-based authentication** (recommended)
3. **Network access** to Rocky Linux servers on port 22

---

## Rocky Linux Server Configuration

### Step 1: Install SSH Server

```bash
# SSH is installed by default on Rocky Linux
# Verify it's running
sudo systemctl status sshd

# If not installed
sudo dnf install -y openssh-server
sudo systemctl enable sshd
sudo systemctl start sshd
```

### Step 2: Configure Ansible User

```bash
# Create ansible user
sudo useradd -m ansible
sudo passwd ansible

# Add to wheel group for sudo
sudo usermod -aG wheel ansible

# Configure passwordless sudo
echo "ansible ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/ansible
sudo chmod 0440 /etc/sudoers.d/ansible
```

### Step 3: Setup SSH Key Authentication

```bash
# On Ansible controller
ssh-keygen -t rsa -b 4096 -f ~/.ssh/rocky_ansible_key
ssh-copy-id -i ~/.ssh/rocky_ansible_key.pub ansible@<rocky-server-ip>

# Test connection
ssh -i ~/.ssh/rocky_ansible_key ansible@<rocky-server-ip>
```

### Step 4: Configure Firewall

```bash
# Firewalld is default on Rocky Linux
sudo firewall-cmd --permanent --add-service=ssh
sudo firewall-cmd --reload
```

---

## Ansible Controller Configuration

### Configure Inventory

Edit `ansible/inventory/rocky_linux_8_test.yml`:

```yaml
all:
  hosts:
    rocky-server-01:
      ansible_host: 192.0.2.40
      ansible_user: ansible
      ansible_ssh_private_key_file: ~/.ssh/rocky_ansible_key
      ansible_become: yes

  vars:
    opa_security_url: "http://<opa-host>:8181"   # the security OPA service
    target_platform: "rocky_linux_8"
    compliance_framework: "cis"
```

The playbook sets `opa_server_url` itself from `opa_security_url` (a play variable, so an `opa_server_url` in
the inventory is not used) and does not load `ansible/vars/site_config.yml`: supply `opa_security_url` in the
inventory, as above, or as an extra variable.

### Test Connectivity

```bash
cd ansible   # from the repository root

# Test SSH connectivity
ansible -i inventory/rocky_linux_8_test.yml all -m ping

# Test sudo access
ansible -i inventory/rocky_linux_8_test.yml all -m shell -a "whoami" --become
```

---

## Running Compliance Assessment

The supported way to assess real hosts is an AAP job template (see [AAP Job Template](#aap-job-template)).
The shell form below is for a development checkout with the `policies/` submodule loaded into OPA. The
playbook accepts hosts whose distribution is Rocky, CentOS or OracleLinux with major version 8.

### Full Assessment

```bash
cd ansible   # from the repository root

# Run complete CIS Rocky Linux 8 assessment
ansible-playbook -i inventory/rocky_linux_8_test.yml \
  playbooks/cis_rocky_linux_8_assessment.yml

# With verbose output
ansible-playbook -i inventory/rocky_linux_8_test.yml \
  playbooks/cis_rocky_linux_8_assessment.yml -v
```

### Query OPA Directly

```bash
# The security OPA service (the value of opa_security_url for your install)
OPA=http://<opa-host>:8181

# Check if policies are loaded (policy ids are rocky_linux_8_<module>)
curl -s $OPA/v1/policies | jq '.result[].id' | grep rocky_linux_8

# Test with sample data (facts not supplied are reported as evidence missing)
curl -s -X POST $OPA/v1/data/cis_rocky_linux_8/compliance_assessment \
  -H 'Content-Type: application/json' \
  -d '{
    "input": {
      "system_info": {
        "hostname": "rocky-test",
        "distribution": "Rocky",
        "distribution_version": "8.5"
      }
    }
  }' | jq
```

`cis_rocky_linux_8` is not enabled by default in `ansible/vars/framework_catalog.yml`. If the first command
lists nothing, run "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`) with
`source: extra_vars` and `frameworks_to_load: cis_rocky_linux_8`, or enable the framework for the tenant.

---

## Reports

Assessment reports are saved to `reports/` at the repository root (`report_dir`, overridable as an extra
variable) on the control node; inside the execution environment when the playbook runs as an AAP job, where
the files do not outlive the job:

- **Facts:** `<hostname>_rocky_linux_8_facts_<timestamp>.json`
- **Compliance Report:** `<hostname>_rocky_linux_8_compliance_report_<timestamp>.json`

---

## Integration with AAP Workflow

This playbook does not store its result in the evidence database:

1. `store_compliance_facts.yml` and `store_compliance_results.yml` read
   `<hostname>_facts_<timestamp>.json` and `<hostname>_compliance_report_<timestamp>.json`; this playbook
   writes `<hostname>_rocky_linux_8_facts_...` and `<hostname>_rocky_linux_8_compliance_report_...`, so those
   two playbooks do not pick its files up
2. Results in this repository are stored through role `aac_store_results` (as
   `cis_ubuntu_22_04_assessment.yml` and `cis_windows_server_2022_assessment.yml` do); this playbook does not
   call it yet
3. Reporting from stored rows: [Compliance Reporting](../operations/COMPLIANCE_REPORTING.md)

### AAP Job Template

**Job Template: "CIS Rocky Linux 8 - Assessment"**
- **Playbook:** `ansible/playbooks/cis_rocky_linux_8_assessment.yml`
- **Inventory:** Rocky Linux 8 inventory
- **Credentials:** SSH credential
- **Variables:**
  ```yaml
  opa_security_url: http://<opa-host>:8181   # required: the playbook does not load site_config.yml
  ```

No seeder playbook in this repository registers this template; create it in the controller.

---

## Rocky Linux vs RHEL

### Compatibility

Rocky Linux 8 is designed to be **100% bug-for-bug compatible** with RHEL 8:
- Same kernel version
- Same package versions
- Same security features (SELinux, firewalld, etc.)
- CIS publishes a separate Rocky Linux 8 benchmark; v3.0.0 carries the same 322 recommendation ids as CIS Red Hat
  Enterprise Linux 8 v4.0.0 (compared in the module's `README.md`)

### Key Differences

- **Branding:** Rocky Linux branding instead of Red Hat
- **Support:** Community-driven (no paid support)
- **Package repos:** Rocky Linux mirrors instead of Red Hat CDN
- **No subscription required**

### CIS Compliance

The policy module is generated from the CIS Rocky Linux 8 Benchmark v3.0.0 workbook; its logic, layout and
input contract are those of `policies/benchmarks/cis/rhel_8/`, so one collector can feed both. Both use:
- SELinux for mandatory access control
- firewalld for network filtering
- Same filesystem structure
- Same service names and configurations

---

## Troubleshooting

### SSH Connection Failed

**Solutions:**
1. Verify sshd is running: `sudo systemctl status sshd`
2. Check firewall: `sudo firewall-cmd --list-services`
3. Test locally: `ssh localhost`

### SELinux Denials

**Check SELinux status:**
```bash
getenforce
sudo ausearch -m avc -ts recent
```

**Temporarily set to permissive (testing only):**
```bash
sudo setenforce 0
```

### Python Not Found

Rocky Linux 8 uses Python 3.6 by default. If issues occur:
```bash
sudo dnf install -y python3
sudo alternatives --set python /usr/bin/python3
```

---

## Security Best Practices

1. **Use Ansible Vault** for credentials
2. **Restrict SSH** to key-based auth only
3. **Keep SELinux enforcing** (never disable permanently)
4. **Use firewalld** to limit network access
5. **Regular updates:** `sudo dnf update -y`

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

### Rocky Linux
- Website: https://rockylinux.org
- Documentation: https://docs.rockylinux.org
- Migration Guide: https://docs.rockylinux.org/guides/migrate2rocky/

### CIS Benchmark
- Download: [CIS Rocky Linux Benchmarks](https://www.cisecurity.org/benchmark/rocky_linux)
- Note: the module follows CIS Rocky Linux 8 Benchmark v3.0.0, which carries the same recommendation ids as
  the RHEL 8 benchmark v4.0.0

---

**Last Updated:** November 24, 2025
**Status:** Policy module covers all 322 recommendations of v3.0.0; the playbook's fact collection is not yet ported to the module's input contract and it does not store to the evidence database
**Next Steps:** Port the playbook's fact collection to the RHEL 8 / Rocky Linux 8 input contract and store results through `aac_store_results`
