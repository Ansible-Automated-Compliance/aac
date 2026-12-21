# Repository Contents Summary

**Authors:** Tim Coulter & Claude
**Date:** October 15, 2025
**Last reviewed:** 2026-12-15


## 📁 Complete Repository Structure (What's Actually in Git)

This document provides an overview of what is committed to the git repository at `Ansible-Automated-Compliance/aac`. Every count below was measured on 2026-12-15 (AAC 2.8.0) and will drift; the commands in *Repository Verification Commands* reproduce them.

## ✅ Confirmed Contents in Git Repository

### Policy Library (`policies/` — git submodule)

The Rego policies are not stored in this repository. `policies/` is a git submodule pointing at [ynotbhatc/rego_policy_libraries](https://github.com/ynotbhatc/rego_policy_libraries); this repository records which commit of the library it uses. At the pinned commit the library holds 1,236 policy files (3,073 `.rego` files including tests).

```
policies/
├── benchmarks/
│   ├── cis/                 # CIS Benchmarks (449 policy files): Linux, Windows, cloud,
│   │                        #   containers, databases, web servers, network devices, SaaS
│   ├── stig/                # DISA STIGs (285 policy files)
│   └── nsa_cisa/ pss/ sap/ scuba/ supply_chain/
├── frameworks/
│   ├── federal/             # NIST, FISMA, FedRAMP, CMMC, PQC, ...
│   ├── management/          # ISO 27001, SOC 2, corporate policies, ...
│   ├── financial/           # PCI DSS, SOX, DORA, ...
│   ├── privacy/             # GDPR, HIPAA, ...
│   ├── critical_infrastructure/   # NERC CIP, IEC 62443, AMI, NIST 800-82, ...
│   ├── compliance/ regional/ regulatory/
│   └── sovereignty/         # Digital sovereignty
├── enforcement/             # Gates for Ansible, Terraform, Dockerfile, Kubernetes, Git, ...
├── governance/              # AI governance, MCP tool-call enforcement, ...
└── threat_detection/        # Crypto miner detection
```

CIS benchmark policies sit directly under `policies/benchmarks/cis/<platform>/`, for example:

```
policies/benchmarks/cis/
├── rhel_8/  rhel_9/  rhel_10/                 # Red Hat Enterprise Linux
├── rocky_linux_8/  rocky_linux_9/
├── ubuntu_20_04/  ubuntu_22_04/  ubuntu_24_04/
├── debian_11/  debian_12/  amazon_linux_2023/
├── windows_server_2016_modular/ ... windows_server_2025_modular/
├── windows_10_modular/  windows_11_modular/
├── aws/  azure/  gcp/  oci/
├── docker/  kubernetes/  openshift/  eks/  aks/  gke/
├── mysql/  oracle/  postgresql/  sql_server_2022/
├── apache/  nginx/
└── network_devices/                           # Arista, Cisco, Fortinet, Juniper, Palo Alto,
                                               #   pfSense, OPNsense, VyOS
```

Which bundles an install can load, and which OPA service each goes to, is defined in `ansible/vars/framework_catalog.yml` (102 entries).

### Documentation Files
```
├── README.md                # Main project documentation
├── CHANGELOG.md             # What changed, by release
├── CONTRIBUTING.md          # How to contribute
├── RELEASING.md             # How a release is cut
├── SECURITY.md              # Reporting a vulnerability
├── CLAUDE.md                # Contributor contract (rules that keep the product consistent)
├── VERSION                  # The version
└── docs/                    # 129 Markdown documents, by audience
    ├── README.md            # Index of the documentation
    ├── architecture/        # Architecture, ADRs, database architecture
    ├── frameworks/          # Framework and benchmark coverage
    ├── install/             # Platform set-up guides
    ├── integration/         # AAP, EDA and third-party integration
    ├── operations/          # Reporting, waivers, validation, governance
    ├── reference/           # Reference pages (this file, database dictionary, coverage)
    ├── security/            # Audit-artifact verification and signing key
    ├── strategy/            # Certifiable audit artifact spec and status
    ├── runbooks/  m365/  marketing/  updates/
    └── CHANGE_GOVERNANCE.md # How a change reaches main
```

### Implementation Components
```
├── ansible/
│   ├── playbooks/               # 204 playbooks: job-template entry points (assess, store, report, seed, deploy)
│   ├── roles/                   # 12 roles (see ansible/roles/README.md)
│   ├── tasks/                   # 24 reusable task files, including resolve_opa_url.yml
│   ├── vars/                    # framework_catalog.yml, example site config and vault, profiles/
│   ├── execution-environments/  # 8 execution environment definitions
│   ├── files/  templates/  inventory/  opa-routing/  ao/  config_as_code/  eda/
├── collections/                 # aac.host_facts, aac.m365, aac.pqc
├── extensions/eda/rulebooks/    # 12 Event-Driven Ansible rulebook files
├── services/                    # aac_portal_bridge, mcp-server
├── install/                     # Install paths: standard, existing-aap, config-as-code, rhpds, openshift-local
├── integrations/                # Consumer integrations
├── grafana/dashboards/          # 8 Grafana dashboards
├── customer_profiles/           # Customer profile template and examples
├── decision-environments/       # EDA decision environment definitions
├── opa_bridges/                 # OPA bridge components
├── examples/                    # Sample inputs, reports and simulators
├── scripts/                     # CI gates and tooling (check_*.py, validate_*.py, report generators)
├── tests/                       # Test files and fixtures
└── Makefile                     # Test, validation and report targets (make help)
```

Demo environments and runbooks are not in this repository; they live in the separate aac-demos repository.

## 🎯 Total Policy Coverage

- **1,236 policy files** in the policy library at the pinned commit (3,073 `.rego` files including tests)
- **449 CIS benchmark policy files** and **285 DISA STIG policy files**
- **102 loadable policy bundles** in the framework catalogue
- Measured control coverage per framework: [FRAMEWORK_COVERAGE.md](FRAMEWORK_COVERAGE.md)

## 🔍 Repository Verification Commands

To verify contents yourself (after `make submodules`, which initialises `policies/`):

```bash
# Count policy files (excluding tests), then all .rego files
find policies -name '*.rego' ! -name 'test_*' ! -name '*_test.rego' ! -path '*/tests/*' | wc -l
find policies -name '*.rego' | wc -l

# Which commit of the policy library is pinned
git submodule status policies

# List the CIS benchmark directories
ls policies/benchmarks/cis

# Count playbooks, roles and catalogue entries
ls ansible/playbooks/*.yml | wc -l
ls -d ansible/roles/*/ | wc -l
grep -c 'loader_key:' ansible/vars/framework_catalog.yml

# Check recent commits
git log --oneline -10

# Verify remote repository
git remote -v
```

## 🌐 Repository Access

- **Repository**: https://github.com/Ansible-Automated-Compliance/aac
- **Policy library**: https://github.com/ynotbhatc/rego_policy_libraries
- **Branch**: main

---

**Last Updated**: October 7, 2025  
**Verified By**: Repository content audit (re-measured 2026-12-15)
