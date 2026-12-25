# CIS Benchmark Complete Directory Structure

**Last reviewed:** 2026-12-15

This document outlines the directory structure for the CIS (Center for Internet Security) benchmark policies. They live in the shared Rego library, the `policies/` git submodule, under `policies/benchmarks/cis/`. The layout below is the one at the pinned submodule commit; list it yourself with `ls policies/benchmarks/cis` after `git submodule update --init policies`.

Benchmark versions and recommendation counts change with the library. They are not repeated here: the library's own list is `policies/docs/FRAMEWORKS.md`, and the validation status of each framework key is in `policies/COVERAGE.md`.

## Root Structure

```
policies/
├── benchmarks/
│   ├── cis/            # CIS benchmarks (this document)
│   ├── stig/           # DISA STIG benchmarks (see STIG_IMPLEMENTATION.md)
│   ├── nsa_cisa/       # NSA/CISA Kubernetes hardening
│   ├── pss/            # Kubernetes Pod Security Standards
│   ├── sap/            # SAP ABAP baseline
│   ├── scuba/          # CISA SCuBA for Microsoft 365
│   └── supply_chain/   # SLSA, SSDF, S2C2F, SP 800-161
├── frameworks/         # Regulatory and management frameworks (ISO 27001, NIST, PCI DSS, …)
├── crosswalk/          # Mappings between frameworks
├── examples/           # Sample inputs with expected results
└── docs/               # The library's own documentation
```

## Detailed Structure by Category

Everything below is relative to `policies/benchmarks/cis/`.

### 1. Operating Systems: Linux

```
rhel_8/  rhel_9/  rhel_10/
rocky_linux_8/  rocky_linux_9/
amazon_linux_2023/
debian_11/  debian_12/  debian_13/
ubuntu_20_04/  ubuntu_22_04/  ubuntu_24_04/  ubuntu_26_04/
suse_16/
```

A Linux benchmark directory holds one module per area, a roll-up module and a `main` bridge, with unit tests in `tests/`. For RHEL 9:

```
rhel_9/
├── cis_rhel9_main.rego              # package cis_rhel9.main (compliance_report entrypoint)
├── cis_rhel9_complete.rego          # roll-up of the section packages
├── filesystem_validation.rego       # 1.1
├── initial_setup_validation.rego    # 1.2, 1.7, 1.8
├── boot_security_validation.rego    # 1.3 - 1.5
├── selinux_validation.rego          # 1.6
├── service_validation.rego          # 2
├── network_validation.rego          # 3
├── auditd_validation.rego           # 4.1
├── logging_validation.rego          # 4.2
├── cron_validation.rego             # 5.1
├── ssh_validation.rego              # 5.2
├── sudo_validation.rego             # 5.3
├── pam_validation.rego              # 5.4, 5.5
├── file_permissions_validation.rego # 6.1
├── user_group_validation.rego       # 6.2
├── l2_validation.rego
├── authorized_keys_validation.rego      # extension, not a benchmark recommendation
├── certificate_validation.rego          # extension
├── storage_encryption_validation.rego   # extension
└── tests/
```

The section keys are the v2.0.0 ones; each now holds the v3.0.0 recommendations mapped to it (see the header of `cis_rhel9_complete.rego`).

### 2. Operating Systems: Windows

```
windows_server_2016_modular/
windows_server_2019_modular/
windows_server_2022_modular/
windows_server_2025_modular/
windows_10_modular/
windows_11_modular/
windows_server_2022/          # legacy single-file version
```

### 3. Cloud Providers

```
aws/      # CIS Amazon Web Services Foundations
azure/    # CIS Microsoft Azure Foundations
gcp/      # CIS Google Cloud Platform Foundations
oci/      # CIS Oracle Cloud Infrastructure Foundations
```

### 4. Containers and Kubernetes

```
docker/
kubernetes/
openshift/
aks/  aks_automatic/  eks/  gke/
```

### 5. Network Devices (`network_devices/`)

```
network_devices/
├── arista/
├── cisco/
├── cisco_ios_xe_17/
├── fortinet/
├── juniper/
├── opnsense/
├── palo_alto/
├── pfsense/
└── vyos/
```

### 6. Databases and Server Software

```
postgresql/  postgresql_16/  postgresql_18/
mysql/
oracle/
sql_server_2022/  sql_server_2025/
apache/
nginx/
```

### 7. SaaS, Virtualisation, Mobile and Other

```
saas/
├── m365/
└── m365_v7/
vmware/
├── esxi/
├── esxi_9/
└── vcenter/
mobile_devices/
├── android/
└── ios/
intune_defender_antivirus/
mcp_server/
```

### 8. Earlier-Generation Directories

These hold earlier, smaller policy sets kept beside the per-platform directories above. None of them has an OPA key in `ansible/vars/framework_catalog.yml`.

```
os/                 # linux/{redhat,rhel_9_legacy,rhel_9_simple,ubuntu}, windows/server_2022
cloud/              # aws, azure
containers/         # 01_host_configuration, kubernetes
databases/          # oracle_legacy
network/            # cisco
web_servers/        # mysql
_framework_key_tests/
```

## CIS Benchmark Section Standards

Each benchmark keeps the section numbering of the CIS document it implements. The sections of a given benchmark version are listed in the `README.md` of its directory where one exists (for example `aws/README.md`, `azure/README.md`, `docker/README.md`, `kubernetes/README.md`).

### Linux Operating Systems (RHEL 9, section keys in the library)

1. **Initial Setup**
   - 1.1 Filesystem
   - 1.2, 1.7, 1.8 Initial setup (software updates, banners, display manager)
   - 1.3 - 1.5 Boot security and process hardening
   - 1.6 SELinux

2. **Services**

3. **Network**

4. **Logging and Auditing**
   - 4.1 auditd
   - 4.2 Logging

5. **Access, Authentication and Authorization**
   - 5.1 Cron
   - 5.2 SSH
   - 5.3 sudo
   - 5.4, 5.5 PAM

6. **System Maintenance**
   - 6.1 File permissions
   - 6.2 Users and groups

### Cloud Providers

#### AWS Foundations (`aws/README.md`)
2. Identity and Access Management
3. Storage
4. Logging
5. Monitoring
6. Networking
7. Generative AI (Amazon Bedrock)

#### Azure Foundations (`azure/README.md`)
5. Identity Services
6. Logging and Monitoring
7. Networking Services
8. Security Services
9. Storage Services

### Container Technologies

#### Docker (`docker/README.md`)
1. Host Configuration
2. Docker Daemon Configuration
3. Docker Daemon Configuration Files
4. Container Images and Build Files
5. Container Runtime
6. Docker Security Operations
7. Docker Swarm

#### Kubernetes (`kubernetes/README.md`)
1. Control Plane Components
2. etcd
3. Control Plane Configuration
4. Worker Nodes
5. Policies

## Usage Patterns

### File Naming Convention
- Use descriptive names for the area a module covers
- Use snake_case for file names
- Examples: `filesystem_validation.rego` (RHEL 9), `ssh.rego` (Ubuntu 22.04), `cis_<platform>_main.rego` for the entrypoint bridge

### Package Naming Convention
- Current benchmarks use one top-level package per framework key: `cis_<platform>`, with section packages beneath it and the bridge in `cis_<platform>.main`
- Examples:
  - `cis_rhel9`, `cis_rhel9.main`
  - `cis_ubuntu_22_04.user_group`
  - `cis_aws.main`, `cis_docker.main`
- Some single-module benchmarks use the earlier dotted form `cis.<technology>` (for example `cis.postgresql_16`, `cis.sql_server_2022`, `cis.rhel_10`)
- Every loadable framework is evaluated at `data.<key>.main.compliance_report`

### Directory Organization
- One directory per benchmark and platform version
- Test files sit in a `tests/` directory inside the benchmark directory
- Sample inputs with expected results are in `policies/examples/` (for example `rhel9/`, `cis_windows_2022/`, `cis_aws/`, `cis_kubernetes/`, `cis_m365_v7/`)

## How AAC Loads These Policies

`ansible/vars/framework_catalog.yml` has one entry per loadable directory: `loader_key`, `policy_dir` (relative to `policies/`), the OPA service (`opa_container`: all CIS benchmarks go to `security`) and the `opa_keys` that can be queried. `ansible/playbooks/load_opa_policies.yml` loads the selected entries. Only `cis_rhel9` among the CIS entries is enabled by default; the others are enabled per customer or by discovery.

A directory with no `opa_keys` in the catalog (for example `apache/`, `nginx/`, `mysql/`, `oracle/`, `mobile_devices/`) holds policies but has no `data.<key>.main.compliance_report` entrypoint registered with AAC yet.

Assessment playbooks that ship for CIS benchmarks are in `ansible/playbooks/` (`cis_rhel8_assessment.yml`, `cis_rhel9_assessment.yml`, `cis_rocky_linux_8_assessment.yml`, `cis_amazon_linux_2023_assessment.yml`, `cis_debian_11_assessment.yml`, `cis_ubuntu_20_04_assessment.yml`, `cis_ubuntu_22_04_assessment.yml`, `cis_windows_server_2019_assessment.yml`, `cis_windows_server_2022_assessment.yml`, `cis_pfsense_assessment.yml`, `cis_vyos_assessment.yml`). For a benchmark with policies but no playbook yet, the facts come from the Ansible facts and info modules of the collection for that platform.

## Contributing

When adding new CIS benchmarks (in the Rego library repository, then bump the submodule pointer here):

1. Follow the established directory structure
2. Use consistent package naming
3. Include comprehensive test coverage
4. Document input data requirements
5. Provide example configurations
6. Add the framework key to `ansible/vars/framework_catalog.yml` and to `opa_framework_map`

## References

- [CIS Benchmarks Official Site](https://www.cisecurity.org/cis-benchmarks)
- [CIS Controls](https://www.cisecurity.org/controls)
- [Open Policy Agent](https://www.openpolicyagent.org/)
- [Rego Policy Language](https://www.openpolicyagent.org/docs/latest/policy-language/)
