# Ansible Role: gather_ssh_config

**Last reviewed:** 2026-12-15

Gathers comprehensive SSH server configuration facts for CIS RHEL 9 compliance validation. Part of the `aac.host_facts` collection; the role only gathers, it holds no policy logic.

## Description

This role collects detailed SSH configuration information including:
- SSH package installation status
- SSH service status (enabled/running)
- Complete sshd_config parameter parsing (the file named in `sshd_config_file`; keywords are stored in lower case)
- SSH host key file permissions (public and private)
- Cipher suite analysis (weak vs strong)
- MAC algorithm analysis
- Key exchange algorithm analysis
- Security-critical settings validation

## Requirements

- RHEL 9 or compatible system
- ansible-core 2.15 or higher (`meta/main.yml`)
- Root or sudo privileges
- Fact gathering enabled in the play (the role reads `ansible_date_time`)

## Role Variables

Defaults (see `defaults/main.yml` for the full lists):

| Variable | Default | Purpose |
|---|---|---|
| `sshd_config_file` | `/etc/ssh/sshd_config` | Configuration file that is read and parsed |
| `ssh_host_keys_dir` | `/etc/ssh` | Directory searched for `ssh_host_*_key*` files |
| `weak_ciphers` | 10 entries (CBC ciphers, arcfour) | Ciphers reported in `ciphers.weak_found` |
| `weak_macs` | 14 entries (MD5, SHA-1, RIPEMD-160, UMAC) | MACs reported in `macs.weak_found` |
| `weak_kex` | 3 entries (SHA-1 Diffie-Hellman groups) | Key exchange algorithms reported in `kex_algorithms.weak_found` |
| `recommended_ciphers`, `recommended_macs`, `recommended_kex` | 6, 4 and 6 entries | Reference lists; defined, not read by the tasks |

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls. The numbers follow the earlier edition of the benchmark the role was written against (SSH server as section 5.2). The Rego library pinned in this repository implements CIS RHEL 9 v3.0.0, where the SSH server is section 5.1 (`policies/benchmarks/cis/rhel_9/ssh_validation.rego`).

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
    - aac.host_facts.gather_ssh_config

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

### Structure:

```yaml
host_ssh_facts:
  package_installed: true/false          # rpm -q openssh-server
  service_enabled: "enabled" | "disabled" | "unknown"   # "N/A" when the package is not installed
  service_running: "active" | "inactive" | "unknown"    # "N/A" when the package is not installed
  config_file:
    path: "/etc/ssh/sshd_config"
    owner: "root"
    group: "root"
    mode: "0600"
    permissions_octal: "600"
  ssh_config:                            # every keyword set in the file, lower-cased
    permitrootlogin: "no"
    # ...
  ssh_host_keys:
    - path: "/etc/ssh/ssh_host_ed25519_key"
      private: true/false
      owner: "root"
      group: "ssh_keys"
      mode: "0640"
      permissions_octal: "640"
  ciphers:
    configured: []                       # the Ciphers list, empty when not set in the file
    weak_found: []
    using_weak: true/false
  macs:            { configured: [], weak_found: [], using_weak: true/false }
  kex_algorithms:  { configured: [], weak_found: [], using_weak: true/false }
  security_checks:                       # value from the file, or "not set"
    permit_root_login: "no"
    password_authentication: "not set"
    permit_empty_passwords: "no"
    x11_forwarding: "no"
    use_pam: "yes"
    log_level: "INFO"
    max_auth_tries: "4"
    client_alive_interval: "15"
    client_alive_count_max: "3"
    login_grace_time: "60"
    banner: "/etc/issue.net"
    hostbased_authentication: "no"
    ignore_rhosts: "yes"
    permit_user_environment: "no"
    max_sessions: "10"
    max_startups: "10:30:60"
  collection_timestamp: "2025-10-15T12:34:56Z"
```

## License

Apache-2.0
## Author Information

Created for CIS RHEL 9 compliance automation.
