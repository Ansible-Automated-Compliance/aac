# Ansible Integration with OPA CIS Compliance Library

**Last reviewed:** 2026-12-15

This document explains how Ansible fact gathering provides the key-value data that our OPA Rego policies evaluate for CIS compliance validation across all technology platforms.

## Overview

Fact gathering is how AAC scans a technology component. `gather_facts: yes` (the `setup` module) collects system information as a structured JSON data model; the facts and info modules of the Ansible collections (`package_facts`, `service_facts`, cloud, network, Windows and SaaS modules) and read-only commands add what `setup` does not report, such as audit rules, PAM and SSH settings and file permissions. For Linux hosts that collection is `ansible/tasks/collect_linux_compliance_facts.yml` and the roles of the `aac.host_facts` collection; the result is posted to OPA as the policy `input`.

The fact objects and playbooks below are **illustrative**: they show the mapping, not the exact input contract of a module (each policy directory's `README.md` or tests give that). Policy paths are in the `policies/` submodule, checked at the pinned commit on 2026-12-15. Where two paths are given, the first is the current module and the second the early module this document was first written against, which is still in the library.

## Key Integration Points

### 1. Operating Systems

**Ansible Facts Available:**
```yaml
ansible_facts:
  os_family: "RedHat"
  distribution: "CentOS" 
  distribution_version: "8.4"
  kernel: "Linux"
  architecture: "x86_64"
  selinux:
    status: "enforcing"
    mode: "enforcing"
  services:            # from the service_facts module
    sshd:
      state: "running"
      status: "enabled"
  mounts:
    - mount: "/tmp"
      device: "/dev/sda2"
      fstype: "ext4"
      options: "rw,nodev,nosuid,noexec"
  interfaces: ["eth0", "lo"]
  iptables: {...}
```

**Maps to Rego Policies:**
- `policies/benchmarks/cis/rhel_9/`, `rhel_8/`, `rocky_linux_8/` (early module: `policies/benchmarks/cis/os/linux/redhat/`) - Linux CIS controls
- `policies/benchmarks/cis/ubuntu_22_04/`, `ubuntu_20_04/` (early module: `policies/benchmarks/cis/os/linux/ubuntu/`) - Ubuntu CIS controls
- `policies/benchmarks/cis/windows_server_2022_modular/` (early module: `policies/benchmarks/cis/os/windows/server_2022/`) - Windows CIS controls

### 2. Cloud Providers

**Ansible Facts Available:**
```yaml
# AWS EC2 Instance (amazon.aws.ec2_metadata_facts; account-level settings come from the amazon.aws *_info modules)
ansible_facts:
  ec2_instance_id: "i-1234567890abcdef0"
  ec2_placement_region: "us-west-2"
  ec2_security_groups: ["sg-12345678"]
  ec2_instance_type: "t3.medium"

# Azure VM
ansible_facts:
  azure_subscription_id: "12345678-1234-1234-1234-123456789012"
  azure_resource_group: "my-rg"
  azure_location: "eastus"
```

**Maps to Rego Policies:**
- `policies/benchmarks/cis/aws/` (early module: `policies/benchmarks/cis/cloud/aws/01_identity_access_management/`) - AWS controls
- `policies/benchmarks/cis/azure/` (early module: `policies/benchmarks/cis/cloud/azure/01_identity_access_management/`) - Azure controls

### 3. Server Software

**Ansible Facts Available:**
```yaml
# Discovered through package facts or service detection
discovered_software:
  apache:
    installed: true
    version: "2.4.41"
    config_path: "/etc/httpd/conf/httpd.conf"
    running: true
  mysql:
    installed: true
    version: "8.0.25"
    config_path: "/etc/mysql/my.cnf"
    data_dir: "/var/lib/mysql"
  nginx:
    installed: false
```

**Maps to Rego Policies:**
- `policies/benchmarks/cis/apache/` - Apache HTTP Server CIS controls
- `policies/benchmarks/cis/mysql/` (early module: `policies/benchmarks/cis/web_servers/mysql/`) - MySQL Database CIS controls
- `policies/benchmarks/cis/nginx/` - NGINX CIS controls

### 4. Container Platforms

**Ansible Facts Available:**
```yaml
container_runtime:
  docker:
    installed: true
    version: "20.10.7"
    daemon_config: "/etc/docker/daemon.json"
    running: true
  kubernetes:
    installed: true
    version: "v1.21.3"
    config_path: "/etc/kubernetes"
```

**Maps to Rego Policies:**
- `policies/benchmarks/cis/docker/` (early module: `policies/benchmarks/cis/containers/01_host_configuration/`) - Docker CIS controls
- `policies/benchmarks/cis/kubernetes/` (early module: `policies/benchmarks/cis/containers/kubernetes/01_master_node_security/`) - Kubernetes CIS controls

### 5. Network Devices

**Ansible Facts Available (for network equipment):**
```yaml
ansible_facts:
  network_os: "ios"
  ansible_net_hostname: "router01"
  ansible_net_version: "15.1(4)M4"
  ansible_net_platform: "cisco_ios"
  ansible_net_interfaces:
    GigabitEthernet0/0:
      description: "WAN Interface"
      ipv4: "192.0.2.1/24"
```

**Maps to Rego Policies:**
- `policies/benchmarks/cis/network_devices/cisco/` - Cisco IOS CIS controls
- `policies/benchmarks/cis/network_devices/juniper/` - Juniper CIS controls

### 6. Mobile Device Management

**Ansible Facts Available (via MDM integration):**
```yaml
mobile_device_facts:
  platform: "iOS"
  version: "15.1"
  device_id: "12345678-1234-1234-1234-123456789012"
  passcode_enabled: true
  encryption_enabled: true
  managed: true
```

**Maps to Rego Policies:**
- `policies/benchmarks/cis/mobile_devices/ios/` - iOS CIS controls
- `policies/benchmarks/cis/mobile_devices/android/` - Android CIS controls

## Usage Examples

The examples in this section are illustrative. The OPA address is never a literal host and port in a playbook:
it comes from `ansible/vars/site_config.yml` (`opa_security_url` for the CIS benchmarks), or a playbook sets
`framework` and includes `ansible/tasks/resolve_opa_url.yml`, which sets `opa_server_url`. The playbooks that
ship run as AAP job templates; for a Linux host the complete pattern (shared collector, input mapper, report
endpoint, storing through role `aac_store_results`) is `ansible/playbooks/cis_rhel9_assessment.yml`.

### Basic CIS Compliance Check

```yaml
---
- name: Basic CIS Compliance Assessment
  hosts: all
  gather_facts: yes
  vars_files:
    - ../vars/site_config.yml   # supplies opa_security_url

  tasks:
    - name: Evaluate Linux CIS filesystem controls (early module, package cis.filesystem)
      uri:
        url: "{{ opa_security_url }}/v1/data/cis/filesystem/filesystem_compliant"
        method: POST
        body_format: json
        body:
          input:
            loaded_modules: "{{ loaded_kernel_modules }}"   # collected with a read-only lsmod task
            mounts: "{{ ansible_facts['mounts'] }}"
      delegate_to: localhost
      register: compliance_result
```

### Multi-Platform Assessment

```yaml
---
- name: Comprehensive Multi-Platform CIS Assessment
  hosts: all
  gather_facts: yes
  
  tasks:
    # Assess different platforms based on detected technology
    - name: Check Linux compliance
      include_tasks: assess_linux.yml
      when: ansible_facts['os_family'] in ['RedHat', 'Debian']
      
    - name: Check Windows compliance  
      include_tasks: assess_windows.yml
      when: ansible_facts['os_family'] == 'Windows'
      
    - name: Check cloud provider compliance
      include_tasks: assess_cloud.yml
      when: ansible_facts['virtualization_type'] in ['xen', 'kvm'] # Cloud instances
      
    - name: Check server software compliance
      include_tasks: assess_servers.yml
      when: discovered_web_servers | length > 0
```

### Continuous Compliance Monitoring

In AAC, continuous monitoring is scheduled job templates and workflows (for example the "AAC - Nightly Fact Collection" workflow that
`ansible/playbooks/seed_nightly_fact_collection.yml` builds) and the Event-Driven Ansible rulebooks in
`extensions/eda/rulebooks/`; results are stored in PostgreSQL through role `aac_store_results`, not in log
files. The playbook below is an illustrative sketch of the same loop; `cis/comprehensive_assessment` is a
placeholder for the report entrypoint of the framework being assessed (for example
`cis_rhel9/main/compliance_report`).

```yaml
---
- name: Continuous CIS Compliance Monitoring
  hosts: all
  gather_facts: yes
  
  tasks:
    - name: Collect comprehensive system state
      set_fact:
        system_state:
          timestamp: "{{ ansible_date_time.iso8601 }}"
          os_facts: "{{ ansible_facts }}"
          package_facts: "{{ ansible_facts['packages'] }}"    # after the package_facts module has run
          service_facts: "{{ ansible_facts['services'] }}"    # after the service_facts module has run
          
    - name: Evaluate all applicable CIS policies
      uri:
        url: "{{ opa_security_url }}/v1/data/cis/comprehensive_assessment"
        method: POST
        body_format: json
        body:
          input: "{{ system_state }}"
      register: comprehensive_compliance
      
    - name: Store compliance results
      copy:
        content: "{{ comprehensive_compliance.json | to_nice_json }}"
        dest: "/var/log/cis-compliance/{{ inventory_hostname }}-{{ ansible_date_time.epoch }}.json"
        
    - name: Send alerts for non-compliance
      mail:
        to: "security@company.com"
        subject: "CIS Compliance Alert - {{ inventory_hostname }}"
        body: "Non-compliance detected. See attached report."
        attach: "/var/log/cis-compliance/{{ inventory_hostname }}-{{ ansible_date_time.epoch }}.json"
      when: not comprehensive_compliance.json.result
```

## Data Flow Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Target Host   │    │   Ansible       │    │   OPA Server    │
│                 │    │                 │    │                 │
│ ┌─────────────┐ │    │ ┌─────────────┐ │    │ ┌─────────────┐ │
│ │   System    │◄├────┤ │gather_facts │ │    │ │    Rego     │ │
│ │   Facts     │ │    │ │             │ │    │ │  Policies   │ │
│ │             │ │    │ └─────────────┘ │    │ │             │ │
│ └─────────────┘ │    │        │        │    │ └─────────────┘ │
│                 │    │        ▼        │    │        ▲        │
│                 │    │ ┌─────────────┐ │    │        │        │
│                 │    │ │   JSON      │◄├────┼────────┘        │
│                 │    │ │ Structure   │ │    │                 │
│                 │    │ └─────────────┘ │    │ ┌─────────────┐ │
│                 │    │        │        │    │ │ Compliance  │ │
│                 │    │        ▼        │    │ │   Result    │ │
│                 │    │ ┌─────────────┐ │    │ │             │ │
│                 │    │ │ OPA Query   │─┼────┼►└─────────────┘ │
│                 │    │ │             │ │    │                 │
│                 │    │ └─────────────┘ │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

## Advanced Integration Patterns

Illustrative patterns: the policy paths, `cis/compliance_details` and the `remediate_<control>.yml` task
files are placeholders, not names in this repository.

### 1. Dynamic Policy Selection

```yaml
- name: Select appropriate CIS policies based on detected technology
  set_fact:
    applicable_policies: |
      {%- set policies = [] -%}
      {%- if ansible_facts['os_family'] == 'RedHat' -%}
        {%- set _ = policies.append('cis/linux/redhat') -%}
      {%- endif -%}
      {%- if 'docker' in ansible_facts['packages'] -%}
        {%- set _ = policies.append('cis/docker/host') -%}
      {%- endif -%}
      {%- if ansible_facts['virtualization_type'] == 'xen' -%}
        {%- set _ = policies.append('cis/aws/foundations') -%}
      {%- endif -%}
      {{ policies }}
```

### 2. Automated Remediation

```yaml
- name: Remediate CIS compliance issues
  block:
    - name: Check compliance status
      uri:
        url: "{{ opa_security_url }}/v1/data/cis/compliance_details"
        method: POST
        body: { "input": "{{ ansible_facts }}" }
      register: compliance_details
      
    - name: Apply remediation for failed controls
      include_tasks: "remediate_{{ item }}.yml"
      loop: "{{ compliance_details.json.result.failed_controls }}"
      when: compliance_details.json.result.failed_controls is defined
```

### 3. Custom Fact Collection

```yaml
- name: Collect additional CIS-specific facts
  setup:
    gather_subset:
      - "!all"
      - "!min"
      - network
      - hardware
      - virtual
      - mounts
      - services
    filter: "ansible_*"
    
- name: Augment with security-specific facts
  set_fact:
    security_facts:
      selinux_config: "{{ ansible_facts['selinux'] }}"
      firewall_rules: "{{ ansible_facts['iptables'] | default({}) }}"
      ssh_config: "{{ sshd_effective_config.stdout_lines }}"   # registered from a read-only `sshd -T` task on the host
      loaded_modules: "{{ loaded_kernel_modules }}"            # registered from a read-only lsmod task
      file_permissions:
        "/tmp": "{{ stat_results['/tmp'] }}"
        "/var": "{{ stat_results['/var'] }}"
```

## Benefits of This Integration

1. **Automated Discovery**: Ansible automatically detects installed software and configurations
2. **Standardized Data Format**: JSON structure maps directly to Rego policy inputs
3. **Scalable Assessment**: Single playbook can assess hundreds of hosts across multiple platforms
4. **Real-time Compliance**: Immediate feedback on compliance status
5. **Remediation Ready**: Failed controls can trigger automated remediation tasks
6. **Audit Trail**: Complete compliance history with timestamped results
7. **Multi-Platform**: Single framework supports all CIS benchmark technologies

## Getting Started

1. **Install AAC, which deploys the OPA services**: follow [`install/README.md`](../../install/README.md)
   (the Standard path is [`install/standard/README.md`](../../install/standard/README.md)). There is no
   `start_opa.sh` in this repository; the OPA services are deployed by the installer.

2. **Load the policies and run an assessment** as AAP job templates: "AAC - Load OPA Policies"
   (`ansible/playbooks/load_opa_policies.yml`), then an assessment playbook such as
   `ansible/playbooks/cis_rhel9_assessment.yml`, or "AAC - Collect Facts" followed by
   "AAC - Evaluate Stored Facts". `examples/ansible_comprehensive_facts.yml` is the early worked example of
   the mappings in this document; it addresses OPA at a fixed local port and the early policy packages, so
   read it as an illustration.

3. **Review Results**: see [Compliance Reporting](../operations/COMPLIANCE_REPORTING.md).

This integration provides a powerful, automated approach to CIS compliance validation across your entire technology stack using familiar Ansible workflows and comprehensive OPA policies.