> [!WARNING]
> **STALE — flagged by the handover audit (2026-08-31).** Not verified against the current
> architecture (post-CRC lab on OpenShift Services, AAP 2.7). Findings to check: none specific — unreviewed for 320 days.
> Treat specifics as unreliable until reviewed — see
> `docs/reports/HANDOVER_AUDIT_2026-08-31.md`. Remove this banner after review.

# Ansible Role: gather_ssh_config

Gathers comprehensive SSH server configuration facts for CIS RHEL 9 compliance validation.

## Description

This role collects detailed SSH configuration information including:
- SSH package installation status
- SSH service status (enabled/running)
- Complete sshd_config parameter parsing
- SSH host key file permissions (public and private)
- Cipher suite analysis (weak vs strong)
- MAC algorithm analysis
- Key exchange algorithm analysis
- Security-critical settings validation

## Requirements

- RHEL 9 or compatible system
- Ansible 2.9 or higher
- Root or sudo privileges

## Role Variables

See `defaults/main.yml` for configurable weak/strong algorithm lists.

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls:

- **5.2.1**: owner, group and mode of the sshd_config file
- **5.2.2**: owner, group and mode of each private host key file found under the host key directory
- **5.2.3**: owner, group and mode of each public host key file found under the host key directory
- **5.2.4**: the AllowUsers, AllowGroups, DenyUsers and DenyGroups directives, present in the parsed ssh_config dictionary when set in sshd_config
- **5.2.5**: the LogLevel value set in sshd_config
- **5.2.6**: the UsePAM value set in sshd_config
- **5.2.7**: the PermitRootLogin value set in sshd_config
- **5.2.8**: the HostbasedAuthentication value set in sshd_config
- **5.2.9**: the PermitEmptyPasswords value set in sshd_config
- **5.2.10**: the PermitUserEnvironment value set in sshd_config
- **5.2.11**: the IgnoreRhosts value set in sshd_config
- **5.2.12**: the X11Forwarding value set in sshd_config
- **5.2.13**: the Ciphers list from sshd_config, with any entry that matches the role's weak-cipher list reported
- **5.2.14**: the MACs list from sshd_config, with any entry that matches the role's weak-MAC list reported
- **5.2.15**: the KexAlgorithms list from sshd_config, with any entry that matches the role's weak-key-exchange list reported
- **5.2.16**: the ClientAliveInterval and ClientAliveCountMax values set in sshd_config
- **5.2.17**: the LoginGraceTime value set in sshd_config
- **5.2.18**: the Banner value set in sshd_config
- **5.2.19**: the MaxAuthTries value set in sshd_config
- **5.2.20**: the MaxStartups value set in sshd_config
- **5.2.21**: the MaxSessions value set in sshd_config

**Total: 21 controls**

## Example Playbook

```yaml
---
- name: Gather SSH configuration facts
  hosts: all
  become: yes
  roles:
    - gather_ssh_config

- name: Display SSH security status
  hosts: all
  tasks:
    - name: Show weak algorithms
      debug:
        msg:
          - "Weak ciphers found: {{ host_ssh_facts.ciphers.weak_found }}"
          - "Weak MACs found: {{ host_ssh_facts.macs.weak_found }}"
          - "Weak KEX found: {{ host_ssh_facts.kex_algorithms.weak_found }}"
```

## Facts Generated

This role sets the `host_ssh_facts` variable with comprehensive SSH configuration data.

## License

Apache-2.0
## Author Information

Created for CIS RHEL 9 compliance automation.
