# Ansible Role: gather_service_config

**Authors:** Tim Coulter & Claude
**Date:** October 15, 2025
**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** the run time under "Performance Considerations" and the values in "Example Output" come from a live host and were not repeated (the layout of the output was matched to the summary task); "Security Rationale", "Remediation Examples" and "Advanced Service Hardening" describe RHEL services and CVEs, not this role. Everything else was checked against the role on that date.

Gathers comprehensive service configuration for CIS RHEL 9 compliance validation. Part of the `aac.host_facts` collection.

## Description

This role performs extensive service and package analysis including:
- Automounter (autofs) status
- Time synchronization configuration (chronyd/ntpd)
- Unnecessary service detection
- Web server presence
- Client package audit
- X11 packages (for server systems)
- Mail Transfer Agent (MTA) configuration
- Complete enabled/active service inventory

## Requirements

- RHEL 9 or compatible system
- ansible-core 2.15 or higher (`meta/main.yml`)
- Fact gathering enabled in the play (the role reads `ansible_date_time`)
- Root or sudo privileges

## Role Variables

Available variables with defaults (see `defaults/main.yml`):

```yaml
# Services that should be disabled (CIS 2.x)
unnecessary_services:
  - autofs              # Automounter
  - avahi-daemon        # Avahi Server
  - cups                # CUPS print server
  - dhcpd               # DHCP Server
  - slapd               # LDAP server
  - nfs-server          # NFS server
  - rpcbind             # RPC
  - bind                # DNS Server
  - vsftpd              # FTP Server
  - httpd               # Apache web server
  - dovecot             # IMAP/POP3 server
  - smb                 # Samba file server
  - squid               # HTTP Proxy
  - snmpd               # SNMP Server
  - ypserv              # NIS Server
  - rsh.socket          # RSH server
  - rlogin.socket       # rlogin server
  - rexec.socket        # rexec server
  - telnet.socket       # Telnet server
  - tftp.socket         # TFTP server
  - rsyncd              # rsync server
  - postfix             # May need to be enabled for local mail

# Services that should be enabled (defined, not read by the tasks)
required_services:
  - chronyd             # Time synchronization
  - systemd-journald    # Logging
  - rsyslog             # Logging
  - auditd              # Auditing
  - firewalld           # Firewall

# Time synchronization services (each name is used for both the rpm query
# and the systemd state)
time_sync_services:
  - chronyd
  - ntpd
  - systemd-timesyncd

# Client packages that should be removed
unnecessary_client_packages:
  - telnet
  - rsh
  - talk
  - ypbind
  - tftp

# X11 packages (for server systems)
x11_packages:
  - xorg-x11-server-common
  - xorg-x11-server-Xorg
  - xorg-x11-server-Xwayland

# chrony configuration file that is read and parsed
chrony_config_file: /etc/chrony.conf
```

`defaults/main.yml` also defines `acceptable_mta`, `chrony_required_options` and `ntp_drift_file`; the tasks do not read them. The web server packages (`httpd`, `nginx`), the MTA packages (`postfix`, `sendmail`, `exim`) and the MTA services (`postfix`, `sendmail`) are fixed lists in `tasks/main.yml`.

## Dependencies

None.

## Example Playbook

```yaml
---
- name: Gather service configuration
  hosts: rhel9_servers
  become: yes
  roles:
    - aac.host_facts.gather_service_config

- name: Display service issues
  hosts: rhel9_servers
  tasks:
    - name: Show active unnecessary services
      debug:
        var: item
      loop: "{{ host_service_facts.unnecessary_services.non_compliant }}"

    - name: Show time sync issues
      debug:
        msg:
          - "Active service: {{ host_service_facts.time_synchronization.active_service }}"
          - "Compliant: {{ host_service_facts.time_synchronization.compliant }}"
      when: not host_service_facts.time_synchronization.compliant

    - name: Show installed client packages
      debug:
        var: host_service_facts.client_packages.installed_packages
      when: host_service_facts.client_packages.any_installed
```

## Facts Generated

This role sets the following fact variable: `host_service_facts`

### Structure (abbreviated):

```yaml
host_service_facts:
  autofs:
    installed: false
    active: false
    enabled: false
    compliant: true

  time_synchronization:
    packages:                          # rpm -q of each name in time_sync_services
      - package: chronyd
        installed: true
        version: "chrony-4.3-1.el9.x86_64"
      - package: ntpd
        installed: false
    services:
      - service: chronyd
        active: true
        enabled: true
        state: active
    active_service: chronyd
    has_active_service: true
    compliant: true

  chronyd:
    installed: true
    version: "chrony-4.3-1.el9.x86_64"
    service_active: true
    service_enabled: true
    config:
      servers:
        - 0.rhel.pool.ntp.org
        - 1.rhel.pool.ntp.org
      pools:
        - 2.rhel.pool.ntp.org
      options: [...]
    servers_configured: 2
    pools_configured: 1
    has_time_sources: true
    compliant: true

  unnecessary_services:
    analysis:
      - service: avahi-daemon
        found: true
        active: true
        enabled: true
        state: active
        unit_file_state: enabled
        compliant: false
        risk_level: high
      - service: cups
        found: true
        active: false
        enabled: false
        compliant: true
        risk_level: low
      # a unit systemd does not know: found: false, compliant: true, risk_level: none
    total_checked: 22
    found_active: 1
    found_enabled: 1
    non_compliant:
      - service: avahi-daemon
        active: true
        enabled: true
        compliant: false
        risk_level: high
    non_compliant_count: 1
    all_compliant: false

  webserver:
    packages:
      - package: httpd
        installed: false
        compliant: true
      - package: nginx
        installed: false
        compliant: true
    any_installed: false
    compliant: true

  client_packages:
    analysis:
      - package: telnet
        installed: false
        compliant: true
        severity: none
    any_installed: false
    installed_packages: []
    compliant: true

  x11:
    packages:
      - package: xorg-x11-server-common
        installed: false
    any_installed: false
    compliant: true

  mta:
    packages:
      - package: postfix
        installed: true
        version: "postfix-3.5.9-19.el9.x86_64"
    services:
      - service: postfix
        active: true
        enabled: true
        state: active
    active_mta: postfix
    has_mta: true

  all_services:
    enabled:
      services: [chronyd, firewalld, rsyslog, ...]
      count: 42
    active:
      services: [chronyd, firewalld, rsyslog, ...]
      count: 38

  compliance_checks:
    autofs_disabled: true
    time_sync_configured: true
    chronyd_running: true
    chronyd_has_servers: true
    no_unnecessary_services: false
    no_webserver: true
    no_client_packages: true
    no_x11: true

  collection_timestamp: "2025-10-15T12:34:56Z"
```

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls. The numbers follow the earlier edition of the benchmark the role was written against. The Rego library pinned in this repository implements CIS RHEL 9 v3.0.0, where server services, client services and time synchronization are sections 2.1 to 2.3 (`policies/benchmarks/cis/rhel_9/service_validation.rego`).

**Section 1.1.23 - Disable Automounting:**
- **1.1.23**: the systemd state of the autofs service

**Section 2.1.x - Time Synchronization (2 controls):**
- **2.1.1**: which of chronyd, ntpd and systemd-timesyncd are installed (rpm query) and the systemd state of each
- **2.1.1.1**: the chrony package, the chronyd service state, and the server and pool directives parsed from /etc/chrony.conf

**Section 2.2.x - Special Purpose Services (18 controls):**
- **2.2.1**: whether the X11 server packages in x11_packages are installed (rpm query)
- **2.2.2**: the systemd state of the avahi-daemon service, from the unnecessary_services list
- **2.2.3**: the systemd state of the cups service, from the unnecessary_services list
- **2.2.4**: the systemd state of the dhcpd service, from the unnecessary_services list
- **2.2.5**: the systemd state of the slapd service, from the unnecessary_services list
- **2.2.6**: the systemd state of the bind service, from the unnecessary_services list
- **2.2.7**: the systemd state of the vsftpd service, from the unnecessary_services list
- **2.2.8**: whether the web server packages are installed (rpm query), plus the systemd state of httpd
- **2.2.9**: the systemd state of the dovecot service, from the unnecessary_services list
- **2.2.10**: the systemd state of the smb service, from the unnecessary_services list
- **2.2.11**: the systemd state of the squid service, from the unnecessary_services list
- **2.2.12**: the systemd state of the snmpd service, from the unnecessary_services list
- **2.2.13**: the systemd state of the ypserv service, from the unnecessary_services list
- **2.2.14**: the systemd state of the telnet.socket service, from the unnecessary_services list
- **2.2.15**: the installed MTA packages (postfix, sendmail, exim) and the systemd state of the postfix and sendmail services (`acceptable_mta` is defined in the defaults; the tasks do not compare against it)
- **2.2.16**: the systemd state of the rsyncd service, from the unnecessary_services list
- **2.2.17**: the systemd state of the nfs-server service, from the unnecessary_services list
- **2.2.18**: the systemd state of the rpcbind service, from the unnecessary_services list

**Section 2.3.x - Service Clients (6 controls):**
- **2.3.1**: whether the ypbind package is installed (rpm query), from the unnecessary_client_packages list
- **2.3.2**: whether the rsh package is installed (rpm query), from the unnecessary_client_packages list
- **2.3.3**: whether the talk package is installed (rpm query), from the unnecessary_client_packages list
- **2.3.4**: whether the telnet package is installed (rpm query), from the unnecessary_client_packages list
- **2.3.5**: not in the default unnecessary_client_packages list; add the LDAP client package name to that list and it is queried like the others (rpm query)
- **2.3.6**: whether the tftp package is installed (rpm query), from the unnecessary_client_packages list

**Total: 27 controls** (1 + 2 + 18 + 6)

## Security Rationale

### Why Disable Unnecessary Services?

**Attack Surface Reduction:**
- Each running service is a potential entry point for attackers
- Vulnerabilities in unused services can be exploited
- Reduces memory/CPU usage

**Example:** Avahi-daemon (zero-conf networking)
- Broadcasts system information on network
- Not needed on servers
- Historical vulnerabilities (CVE-2017-6519, CVE-2021-3468)

### Time Synchronization Importance

**Security Impact:**
- **Log Correlation:** Accurate timestamps critical for incident response
- **Certificate Validation:** SSL/TLS certificates expire; wrong time = validation failures
- **Kerberos Authentication:** Requires time sync within 5 minutes
- **Compliance:** Most frameworks require accurate time

**chronyd vs ntpd vs systemd-timesyncd:**
- **chronyd:** Recommended for RHEL 9, better for systems that disconnect/reconnect
- **ntpd:** Legacy, still used in some environments
- **systemd-timesyncd:** Minimal client, less accurate

**Only ONE should be active** - multiple time sync daemons conflict

### Dangerous Services

**High Risk Services (should never be on servers):**

**rsh/rlogin/rexec:**
- Send credentials in cleartext
- No encryption
- Use SSH instead

**Telnet:**
- Cleartext protocol
- No encryption
- Use SSH instead

**FTP (vsftpd):**
- Credentials in cleartext (unless FTPS/SFTP)
- Complex firewall rules (active/passive modes)
- Use SFTP/SCP instead

**TFTP (trivial FTP):**
- No authentication
- No encryption
- Used for network booting only

**NIS (ypbind/ypserv):**
- Insecure authentication
- Replaced by LDAP
- Legacy system

**SNMP v1/v2 (snmpd):**
- Community strings in cleartext
- Information disclosure
- Use SNMP v3 if needed

**Avahi (avahi-daemon):**
- Broadcasts services on network
- Not needed on servers
- Information leakage

### Medium Risk Services (may be needed)

**HTTP/HTTPS (httpd/nginx):**
- Legitimate if server hosts web applications
- Should be hardened and kept updated
- CIS flags presence, admin must justify

**Samba (smb):**
- Windows file sharing
- Legitimate for file servers
- Many historical vulnerabilities

**Mail Transfer Agent (postfix/sendmail):**
- **Local-only mode acceptable:** System sends alerts via email
- **Open relay DANGEROUS:** Can be abused for spam
- CIS requires local-only configuration

### Client Packages

**Why remove client packages?**
- Prevents users from using insecure protocols
- Reduces attack surface
- Examples:
  - `telnet` package allows users to telnet to systems
  - `rsh` package allows rlogin/rsh connections

## Remediation Examples

### Disable Unnecessary Services

```bash
# Stop and disable a service
systemctl stop avahi-daemon
systemctl disable avahi-daemon
systemctl mask avahi-daemon  # Prevents accidental re-enable

# Verify
systemctl status avahi-daemon
```

### Remove Unnecessary Packages

```bash
# Remove telnet client
dnf remove -y telnet

# Remove X11 (servers don't need GUI)
dnf remove -y xorg-x11-server-*

# Remove insecure service packages
dnf remove -y rsh telnet ypbind tftp
```

### Configure chronyd

```bash
# Install chronyd
dnf install -y chrony

# Configure time servers
cat >> /etc/chrony.conf <<EOF
# Use public NTP servers
server 0.rhel.pool.ntp.org iburst
server 1.rhel.pool.ntp.org iburst
server 2.rhel.pool.ntp.org iburst
server 3.rhel.pool.ntp.org iburst

# Or use organizational NTP servers
# server ntp1.example.com iburst
# server ntp2.example.com iburst
EOF

# Enable and start
systemctl enable chronyd
systemctl start chronyd

# Verify
chronyc sources
chronyc tracking
```

### Configure Postfix for Local-Only

```bash
# Edit /etc/postfix/main.cf
sed -i 's/^inet_interfaces = .*/inet_interfaces = localhost/' /etc/postfix/main.cf

# Restart postfix
systemctl restart postfix

# Verify (should only listen on 127.0.0.1)
ss -tlnp | grep :25
```

## Performance Considerations

This role makes several system calls:
- Multiple `systemctl` status checks (with the defaults: autofs, 3 time sync services, chronyd, 22 unnecessary services, 2 MTA services)
- Package queries via `rpm -q` (with the defaults: 3 time sync, chrony, 2 web server, 5 client, 3 X11, 3 MTA)
- `systemctl list-unit-files` for all enabled services
- `systemctl list-units` for all active services
- File reads (chrony.conf)

**Typical runtime:** 8-15 seconds per host

## Example Output

```
TASK [Display service configuration summary] *********************************
ok: [server1] => {
    "msg": [
        "==========================================",
        "Service Configuration Facts",
        "==========================================",
        "Time Synchronization:",
        "  Active Service: chronyd",
        "  Compliant: True",
        "",
        "chronyd:",
        "  Installed: True",
        "  Active: True",
        "  Enabled: True",
        "  Servers: 4",
        "  Pools: 0",
        "",
        "Unnecessary Services:",
        "  Total Checked: 22",
        "  Found Active: 2",
        "  Found Enabled: 2",
        "  Non-Compliant: 2",
        "",
        "Package Compliance:",
        "  Web Server Installed: False",
        "  Client Packages Installed: False",
        "  X11 Installed: False",
        "",
        "All Services:",
        "  Enabled: 42",
        "  Active: 38",
        "",
        "Compliance Summary:",
        "  autofs Disabled: True",
        "  Time Sync: True",
        "  No Unnecessary Services: False",
        "  No Web Server: True",
        "=========================================="
    ]
}
```

## Integration with Other Roles

This role complements:
- `gather_network_config` - Network service configuration
- `gather_firewalld_detailed` - Firewall rules for running services
- `gather_auditd_facts` - Auditing of service starts/stops

## Advanced Service Hardening

### Service Isolation with systemd

```bash
# Example: Isolate a web server service
cat > /etc/systemd/system/httpd.service.d/hardening.conf <<EOF
[Service]
# Filesystem isolation
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/www /var/log/httpd

# Network isolation
PrivateNetwork=no
RestrictAddressFamilies=AF_INET AF_INET6

# Privilege restrictions
NoNewPrivileges=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes

# Capability restrictions
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
EOF

systemctl daemon-reload
systemctl restart httpd
```

## License

Apache-2.0
## Author Information

Created by Tim Coulter & Claude for CIS RHEL 9 compliance automation.
