# Ansible Role: gather_firewalld_detailed

**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** the run times under "Performance Considerations" and the values in "Example Output" come from a live host and were not repeated (the layout of the output was matched to the summary task). Everything else was checked against the role on that date.

Gathers comprehensive firewalld configuration facts for CIS RHEL 9 compliance validation. Part of the `aac.host_facts` collection.

## Description

This role performs extensive firewalld configuration analysis including:
- Firewalld package installation and service status
- Conflicting firewall package detection (iptables-services, nftables)
- Default zone configuration
- Detailed zone configurations (targets, interfaces, services, ports)
- Interface-to-zone mapping validation
- Service exposure analysis (essential vs dangerous services)
- Rich rules and direct rules enumeration
- Panic mode and lockdown mode status
- Firewall backend configuration (nftables vs iptables)
- Masquerading configuration
- Unassigned interface detection

## Requirements

- RHEL 9 or compatible system
- ansible-core 2.15 or higher (`meta/main.yml`)
- Fact gathering enabled in the play (the role reads `ansible_date_time`)
- Root or sudo privileges
- Firewalld installed (role handles gracefully if not installed)

## Role Variables

Available variables with defaults (see `defaults/main.yml`):

```yaml
# Expected firewall backend (defined, not read by the tasks: the backend
# read from /etc/firewalld/firewalld.conf is compared with "nftables")
expected_backend: "nftables"

# Allowed essential services (CIS recommended)
allowed_essential_services:
  - ssh
  - dhcpv6-client

# Services that should generally be blocked
potentially_dangerous_services:
  - ftp
  - tftp
  - telnet
  - http
  - https
  - samba
  - nfs
  - rpc-bind
  - mountd
  - mysql
  - postgresql
  - vnc-server
  - x11

# Conflicting firewall packages
conflicting_packages:
  - iptables-services
  - nftables

# Defined, not read by the tasks
check_service_masking: true
require_default_zone: true
check_panic_mode: true
```

## Dependencies

None.

## Example Playbook

```yaml
---
- name: Gather firewalld configuration
  hosts: rhel9_servers
  become: yes
  roles:
    - aac.host_facts.gather_firewalld_detailed

- name: Display firewall issues
  hosts: rhel9_servers
  tasks:
    - name: Show unassigned interfaces
      debug:
        var: host_firewalld_facts.interfaces.unassigned
      when: host_firewalld_facts.interfaces.has_unassigned

    - name: Show dangerous services
      debug:
        var: host_firewalld_facts.services.exposure_analysis.potentially_dangerous
      when: host_firewalld_facts.services.has_dangerous_services

    - name: Show conflicting packages
      debug:
        var: host_firewalld_facts.conflicting_packages.installed
      when: host_firewalld_facts.conflicting_packages.has_conflicts
```

## Facts Generated

This role sets the following fact variable: `host_firewalld_facts`

### Structure:

```yaml
host_firewalld_facts:
  package_installed: true
  service_enabled: "enabled"
  service_running: "active"
  service_state: "running"           # the three service values are "N/A" when firewalld is not installed

  conflicting_packages:
    installed: ["iptables-services"]  # Should be empty
    has_conflicts: true               # Should be false

  configuration:
    default_zone: "public"
    default_zone_set: true
    backend: "nftables"               # FirewallBackend= in /etc/firewalld/firewalld.conf; "not_configured" when the file is absent
    backend_is_nftables: true
    panic_mode: false
    lockdown_mode: false

  zones:
    all_zones: ["public", "dmz", "trusted"]
    total_count: 3
    detailed_config:
      - name: "public"
        target: "default"
        interfaces: ["eth0"]
        sources: []
        services: ["ssh", "dhcpv6-client"]
        ports: ["8080/tcp"]
        protocols: []
        rich_rules: []
        masquerade: false
        icmp_blocks: []
    with_masquerade: ["dmz"]

  interfaces:
    all_interfaces: ["eth0", "eth1"]
    interface_mapping:
      - interface: "eth0"
        zone: "public"
        assigned: true
      - interface: "eth1"
        zone: "no_zone"
        assigned: false
    unassigned: ["eth1"]
    has_unassigned: true

  services:
    exposure_analysis:
      total_services: ["ssh", "dhcpv6-client", "http"]
      potentially_dangerous:
        - service: "http"
          zone: "public"
          interfaces: ["eth0"]
      essential_allowed: ["ssh", "dhcpv6-client"]
      non_essential: []
    total_exposed: 3
    potentially_dangerous: 1
    has_dangerous_services: true

  rules:
    rich_rules:
      - "rule family=ipv4 source address=192.168.1.0/24 accept"
    direct_rules: []
    has_rich_rules: true
    has_direct_rules: false

  compliance_checks:
    firewalld_installed: true
    service_enabled_and_running: true
    no_conflicting_packages: false
    default_zone_configured: true
    all_interfaces_assigned: false
    using_nftables_backend: true
    no_dangerous_services: false

  collection_timestamp: "2025-10-15T12:34:56Z"
```

## CIS Controls Covered

This role gathers facts for the following CIS RHEL 9 Benchmark controls. The numbers follow the earlier edition of the benchmark the role was written against (firewall as section 3.5.1). The Rego library pinned in this repository implements CIS RHEL 9 v3.0.0, where the host-based firewall is section 4 (`policies/benchmarks/cis/rhel_9/network_validation.rego`).

**Section 3.5.1.x - Firewall Configuration:**
- **3.5.1.1**: whether the firewalld package is installed (rpm query)
- **3.5.1.2**: whether iptables-services is installed, from the conflicting-package query
- **3.5.1.3**: whether nftables is installed, from the same conflicting-package query
- **3.5.1.4**: the enabled and active states of the firewalld service
- **3.5.1.5**: the default zone reported by firewall-cmd --get-default-zone
- **3.5.1.6**: the zone each network interface is assigned to, with interfaces that have no zone listed as unassigned
- **3.5.1.7**: the services enabled in every zone, with services on the role's potentially-dangerous list flagged

**Total: 7 controls**

## Usage with OPA

The facts collected by this role can be posted to OPA for policy evaluation. Set `opa_url` to your OPA service and `firewall_policy_path` to a policy written for this dictionary; do not hard-code the address:

```yaml
- name: Evaluate firewall facts with OPA
  ansible.builtin.uri:
    url: "{{ opa_url }}/v1/data/{{ firewall_policy_path }}"
    method: POST
    body_format: json
    body:
      input: "{{ host_firewalld_facts }}"
    return_content: true
  register: opa_firewall_result
```

The matching CIS RHEL 9 module in the pinned Rego library (package `cis_rhel9.network`, `policies/benchmarks/cis/rhel_9/network_validation.rego`) reads a different input document (`input.firewall`, `input.sysctl_parameters`, `input.packages`, `input.services`), so it does not evaluate this dictionary as posted above; map the facts into that document first, or evaluate them with a policy of your own.

## Security Checks Performed

### 1. Package and Service Validation
- Verifies firewalld package is installed
- Checks firewalld service is enabled and running
- Detects conflicting packages (iptables-services, nftables)

### 2. Zone Configuration
- Lists all configured zones
- Extracts detailed configuration for each zone:
  - Target policy (default, ACCEPT, REJECT, DROP)
  - Assigned interfaces
  - Source addresses
  - Allowed services
  - Open ports
  - Protocols
  - Rich rules
  - Masquerading status
  - ICMP blocks

### 3. Interface Assignment
- Maps all network interfaces to zones
- Identifies unassigned interfaces (security risk)
- Validates proper zone assignment

### 4. Service Exposure Analysis
- Categorizes exposed services:
  - Essential allowed (ssh, dhcpv6-client)
  - Potentially dangerous (http, ftp, telnet, etc.)
  - Non-essential
- Reports services by zone and interface

### 5. Advanced Rules
- Collects all rich rules across zones
- Checks for direct rules (low-level iptables/nftables)
- Both are indicators of complex firewall configurations

### 6. Special Modes
- Panic mode (blocks all traffic)
- Lockdown mode (prevents runtime changes)

### 7. Backend Configuration
- Reads the firewall backend from `/etc/firewalld/firewalld.conf`
- Reports whether it is `nftables`

## Common Issues Detected

**Critical Issues:**
- Firewalld not installed
- Firewalld service not enabled or not running
- Conflicting firewall packages installed
- No default zone configured
- Network interfaces not assigned to any zone

**Warnings:**
- Potentially dangerous services exposed (http, ftp, telnet, etc.)
- Using iptables backend instead of nftables
- Masquerading enabled (may indicate NAT/routing)
- Complex direct rules (harder to audit)

## Compliance Validation

The role provides a `compliance_checks` section with boolean flags:

```yaml
compliance_checks:
  firewalld_installed: true/false
  service_enabled_and_running: true/false
  no_conflicting_packages: true/false
  default_zone_configured: true/false
  all_interfaces_assigned: true/false
  using_nftables_backend: true/false
  no_dangerous_services: true/false
```

These can be used directly in assertions or OPA policies.

## Service Exposure Categories

### Essential Allowed (CIS Recommended)
- `ssh` - Secure remote access
- `dhcpv6-client` - IPv6 DHCP client

### Potentially Dangerous (Should be reviewed)
- `ftp`, `tftp` - Unencrypted file transfer
- `telnet` - Unencrypted remote access
- `http`, `https` - Web services (should be in DMZ)
- `samba` - File sharing
- `nfs`, `rpc-bind`, `mountd` - NFS file sharing
- `mysql`, `postgresql` - Database services
- `vnc-server`, `x11` - Remote desktop

## Performance Considerations

This role makes multiple `firewall-cmd` calls which can take 5-10 seconds total. Key operations:

- Service status check
- Zone enumeration
- Detailed zone configuration (1 call per zone)
- Interface mapping (1 call per interface)
- Rich rules and direct rules

For systems with many zones (10+) or interfaces (10+), expect 10-15 seconds runtime.

## Example Output

```
TASK [Display firewalld facts summary] ******************************************
ok: [server1] => {
    "msg": [
        "==========================================",
        "Firewalld Configuration Facts",
        "==========================================",
        "Firewalld installed: True",
        "Service enabled: enabled",
        "Service running: active",
        "",
        "Configuration:",
        "  Default zone: public",
        "  Backend: nftables",
        "  Panic mode: False",
        "",
        "Zones: 3",
        "Interfaces: 2",
        "Unassigned interfaces: 0",
        "",
        "Services exposed: 2",
        "Potentially dangerous: 0",
        "",
        "Compliance Issues:",
        "  Conflicting packages: False",
        "  Unassigned interfaces: False",
        "  Dangerous services: False",
        "=========================================="
    ]
}
```

## Integration with Other Roles

This role complements:
- `gather_ssh_config` - SSH service should be allowed in firewall
- `gather_network_config` - Interface configuration
- `gather_service_config` - Service exposure validation

## License

Apache-2.0
## Author Information

Created for CIS RHEL 9 compliance automation.
