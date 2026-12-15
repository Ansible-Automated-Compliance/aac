# Ansible Role: gather_auditd_facts

**Last reviewed:** 2026-12-15

Gathers comprehensive auditd (Linux Audit Framework) configuration facts for CIS RHEL 9 compliance validation. Part of the `aac.host_facts` collection; the role only gathers, it holds no policy logic.

## Description

This role collects detailed information about the Linux Audit Framework configuration including:
- Auditd package installation status
- Auditd service status (enabled/running)
- Auditd configuration parameters from `/etc/audit/auditd.conf`
- Active audit rules from `auditctl -l`
- On-disk audit rules from `/etc/audit/rules.d/`
- GRUB audit configuration (audit=1, audit_backlog_limit)
- Privileged command detection for audit rule coverage (SUID/SGID files on local filesystems, first 100)
- Runtime vs on-disk configuration synchronization (a comparison of rule counts)

## Requirements

- RHEL 9 or compatible system
- ansible-core 2.15 or higher (`meta/main.yml`)
- Root or sudo privileges
- Fact gathering enabled in the play (the role reads `ansible_date_time`)
- `grubby` on the target (used to read the kernel command line)

## Role Variables

Available variables are listed below, along with default values (see `defaults/main.yml`):

```yaml
# Directory where audit rules are stored
audit_rules_dir: /etc/audit/rules.d

# Main audit configuration file
auditd_conf_file: /etc/audit/auditd.conf

# Audit control file (defined, not read by the tasks)
audit_rules_file: /etc/audit/audit.rules

# Whether to check if running config matches on-disk config
check_config_sync: true

# Grub configuration file locations (defined, not read by the tasks:
# the kernel command line is read with `grubby --info=ALL`)
grub_defaults_file: /etc/default/grub
grub_config_file: /boot/grub2/grub.cfg

# Rules looked for in the output of `auditctl -l`. Each entry is a name and a
# literal pattern; the name becomes a key of rule_coverage. 16 entries:
# sudoers_changes, user_emulation, sudo_log, time_change, system_locale,
# privileged_commands, unauthorized_access, identity_changes, perm_mod, mounts,
# session, logins, delete, mac_policy, modules, immutable
required_audit_rules:
  - name: sudoers_changes
    pattern: "-w /etc/sudoers -p wa -k scope"
  # ... see defaults/main.yml
```

## Dependencies

None.

## Example Playbook

```yaml
---
- name: Gather auditd facts for compliance
  hosts: all
  become: yes
  roles:
    - aac.host_facts.gather_auditd_facts

- name: Display collected auditd facts
  hosts: all
  tasks:
    - name: Show auditd configuration
      debug:
        var: host_auditd_facts
```

## Facts Generated

This role sets the following fact variable: `host_auditd_facts`

### Structure:

```yaml
host_auditd_facts:
  package_installed: true/false
  service_enabled: "enabled" | "disabled" | "unknown"   # "N/A" when the audit package is not installed
  service_running: "active" | "inactive" | "unknown"    # "N/A" when the audit package is not installed
  auditd_config:
    max_log_file: "8"
    max_log_file_action: "keep_logs"
    space_left_action: "email"
    action_mail_acct: "root"
    admin_space_left_action: "halt"
    # ... other auditd.conf parameters
  active_audit_rules:
    - "-w /etc/sudoers -p wa -k scope"
    - "-a always,exit -F arch=b64 ..."
    # ... all active rules from auditctl -l
  disk_audit_rules:
    - "-w /etc/sudoers -p wa -k scope"
    # ... rules from *.rules files (comment and blank lines removed)
  audit_grub_configured: true/false
  audit_backlog_limit: 8192        # 0 when the kernel command line does not set it
  privileged_commands:
    - "/usr/bin/sudo"
    - "/usr/bin/su"
    # ... SUID/SGID files (find / -xdev), first 100
  config_synced: true/false        # "not_checked" when check_config_sync is false
  rule_coverage:
    sudoers_changes: true/false
    user_emulation: true/false
    sudo_log: true/false
    time_change: true/false
    # ... one key per entry of required_audit_rules
  collection_timestamp: "2025-10-15T12:34:56Z"
```

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls. The numbers follow the earlier edition of the benchmark the role was written against (system auditing as section 4.1). The Rego library pinned in this repository implements CIS RHEL 9 v3.0.0, where system auditing is section 6.2 (`policies/benchmarks/cis/rhel_9/auditd_validation.rego`).

- **4.1.1.1**: whether the audit package is installed (rpm query)
- **4.1.1.2**: the enabled state and active state of the auditd service
- **4.1.1.3**: whether the kernel command line carries audit=1, read with grubby
- **4.1.1.4**: the audit_backlog_limit value on the kernel command line, read with grubby
- **4.1.2.1**: the log-size settings in the auditd configuration file
- **4.1.2.2**: the log-rotation (max_log_file_action) setting in the auditd configuration file
- **4.1.2.3**: the disk-full and disk-error action settings in the auditd configuration file
- **4.1.3.1 - 4.1.3.20**: Various audit rules for system events
- **4.1.4.1**: whether the count of rules loaded by auditctl equals the count of rules in the rules directory

**Total: 28 controls** (4 + 3 + 20 + 1)

## Usage with OPA

The facts collected by this role can be posted to OPA for policy evaluation. Set `opa_url` to your OPA service and `auditd_policy_path` to a policy written for this dictionary; do not hard-code the address:

```yaml
- name: Evaluate auditd facts with OPA
  ansible.builtin.uri:
    url: "{{ opa_url }}/v1/data/{{ auditd_policy_path }}"
    method: POST
    body_format: json
    body:
      input: "{{ host_auditd_facts }}"
    return_content: true
  register: opa_audit_result
```

The CIS RHEL 9 auditd module in the pinned Rego library (package `cis_rhel9.auditd`) reads a different input document (`input.auditd`, `input.services`, `input.packages`), so it does not evaluate this dictionary as posted above; map the facts into that document first, or evaluate them with a policy of your own.

## License

Apache-2.0
## Author Information

Created for CIS RHEL 9 compliance automation.
