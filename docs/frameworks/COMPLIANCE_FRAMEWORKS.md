> [!NOTE]
> **2026-10-17:** `ansible/compliance-automation-playbook.yml` and the framework roles it imported
> (`compliance_base`, `iso27001_compliance`, `pci_dss_compliance`, `soc2_compliance`) were removed
> from the tree; nothing called them. Assessments run from `ansible/playbooks/` (for example
> `cis_rhel9_assessment.yml`) through AAP job templates.

# Compliance Framework Documentation

**Authors:** Tim Coulter & Claude
**Date:** October 15, 2025
**Last reviewed:** 2026-12-15


This document provides detailed information about a selection of the compliance frameworks implemented in Ansible Automated Compliance (AAC). The policies live in the `policies/` submodule (the shared Rego library). The full list of frameworks AAC can load is `ansible/vars/framework_catalog.yml`; the library's own description of each module, with versions and control counts, is `policies/docs/FRAMEWORKS.md`.

Every framework is evaluated at one entrypoint, `data.<key>.main.compliance_report` (`/v1/data/<key>/main/compliance_report` over HTTP). The framework key selects the OPA service (security, compliance or OT) through `opa_framework_map`; playbooks resolve it with `ansible/tasks/resolve_opa_url.yml`.

## 🏛️ FISMA (Federal Information Security Modernization Act)

### Overview
FISMA compliance implementation based on NIST Risk Management Framework (RMF) 2.0, providing comprehensive federal information system security validation.

### Framework Structure
- **Location**: `policies/frameworks/federal/fisma/`
- **Framework key / OPA service**: `fisma` / compliance
- **Main Policy**: `fisma_main.rego` (package `fisma.main`)
- **Supporting Policies**: 
  - `system_security_plan.rego` - SSP validation per NIST SP 800-18
  - `continuous_monitoring.rego` - ISCM per NIST SP 800-137
  - `authority_to_operate.rego` - ATO assessment framework

### RMF Implementation (7 Steps)
1. **Prepare** - Organizational preparation and planning
2. **Categorize** - System impact categorization (Low/Moderate/High)
3. **Select** - Security control selection based on baseline
4. **Implement** - Security control implementation
5. **Assess** - Security control assessment
6. **Authorize** - Risk determination and ATO decision
7. **Monitor** - Continuous monitoring and assessment

### Key Features
- **System Categorization**: FIPS 199 impact levels (Low, Moderate, High)
- **Security Controls**: NIST SP 800-53 control validation
- **SSP Validation**: 7-section System Security Plan validation
- **ISCM Implementation**: 6-tier maturity assessment (Level 1-5)
- **ATO Framework**: Decision support (AUTHORIZE, CONDITIONAL, INTERIM, DENY)

### Example Usage
```bash
# Test FISMA compliance
opa eval -d policies/frameworks/federal/fisma/ \
  -i examples/fisma/fisma_compliant_input.json \
  "data.fisma.main.compliance_report"
```

Run through AAP with the generic assessment playbook (`ansible/playbooks/generic_framework_assessment.yml`): survey variable `framework: fisma`, with the input document in `assessment_input`.

### Input Data Structure
```json
{
  "system_categorization": {
    "confidentiality_impact": "moderate",
    "integrity_impact": "high", 
    "availability_impact": "moderate",
    "overall_impact": "high"
  },
  "nist_controls": {
    "ac_2_account_management": true,
    "au_2_audit_events": true,
    "cm_2_baseline_configuration": true
  },
  "system_security_plan": {
    "sections_completed": 7,
    "system_description": true,
    "security_requirements": true
  }
}
```

---

## ⚡ NERC-CIP (Critical Infrastructure Protection)

### Overview
North American Electric Reliability Corporation Critical Infrastructure Protection standards for Bulk Electric System (BES) cybersecurity.

### Framework Structure
- **Location**: `policies/frameworks/critical_infrastructure/nerc_cip/`
- **Framework key / OPA service**: `nerc_cip` / OT
- **Main Policy**: `nerc_cip_main.rego` (orchestrator over one module per standard, `cip_002_*.rego` to `cip_015_*.rego`), exposed under the framework key by `nerc_cip_key_main.rego` (package `nerc_cip.main`)
- **Simplified Policy**: `nerc_cip_simplified.rego` (package `nerc.cip.simplified`)
- **Data sources**: `DATA_SOURCES.md` in the same directory lists the source system and Ansible collection method for every input field

### CIP Standards Coverage
- **CIP-002**: BES Cyber System Categorization
- **CIP-003**: Cyber Security Organization  
- **CIP-004**: Personnel & Training
- **CIP-005**: Electronic Security Perimeter
- **CIP-006**: Physical Security of BES Cyber Systems
- **CIP-007**: System Security Management
- **CIP-008**: Incident Reporting and Response Planning
- **CIP-009**: Recovery Plans for BES Cyber Systems
- **CIP-010**: Configuration Change Management and Vulnerability Assessments
- **CIP-011**: Information Protection
- **CIP-012**: Communications between Control Centers
- **CIP-013**: Supply Chain Risk Management
- **CIP-014**: Physical Security (Transmission)
- **CIP-015**: Internal Network Security Monitoring

### Key Features
- **BES Categorization**: High, Medium, Low impact classification
- **Cyber Asset Protection**: Cyber assets and protected cyber assets
- **ESP Management**: Electronic Security Perimeter controls
- **Physical Security**: Multi-layer physical protection
- **Personnel Security**: Background verification and training

### Example Usage
```bash
# Test NERC-CIP compliance
opa eval -d policies/frameworks/critical_infrastructure/nerc_cip/ \
  -i examples/nerc_cip_input.json \
  "data.nerc_cip.main.compliance_report"
```

Run through AAP with `ansible/playbooks/generic_framework_assessment.yml` (`framework: nerc_cip`); reporting playbooks are `nerc_cip_compliance_report.yml` and `nerc_cip_pdf_report.yml`.

### Input Data Structure
```json
{
  "bes_cyber_systems": [
    {
      "system_id": "BCS-001",
      "impact_categorization": "high",
      "functional_obligations": ["real_time_operations"]
    }
  ],
  "electronic_security_perimeter": {
    "defined": true,
    "documented": true,
    "access_points_controlled": true
  },
  "physical_security": {
    "physical_security_plan": true,
    "access_controls": true,
    "monitoring_systems": true
  }
}
```

---

## 🔒 SOC 2 (Service Organization Control 2)

### Overview
AICPA Trust Services Criteria for service organizations, focusing on security, availability, processing integrity, confidentiality, and privacy.

### Framework Structure
- **Location**: `policies/frameworks/management/soc2/`
- **Framework key / OPA service**: `soc2` / compliance (package `soc2.main`)
- **Trust Services Criteria**: 5 main categories with detailed controls
- **Assessment Types**: Type I (design) and Type II (operating effectiveness)

### Trust Services Categories
1. **Security**: Protection against unauthorized access
2. **Availability**: System operation and usability as committed
3. **Processing Integrity**: Complete, valid, accurate, timely processing
4. **Confidentiality**: Information designated as confidential is protected
5. **Privacy**: Personal information collection, use, retention, disclosure

### Key Features
- **Control Environment**: Organization-wide policies and procedures
- **Risk Assessment**: Identification and analysis of risks
- **Control Activities**: Policies and procedures to address risks
- **Information & Communication**: Quality information and communication
- **Monitoring**: Ongoing and periodic evaluations

---

## 💳 PCI-DSS (Payment Card Industry Data Security Standard)

### Overview
Security standards for organizations that handle credit card information, ensuring cardholder data protection.

### Framework Structure
- **Location**: `policies/frameworks/financial/pci_dss/`
- **Framework key / OPA service**: `pci_dss` / compliance (package `pci_dss.main`)
- **Version**: PCI DSS v4.0.1
- **Requirements**: 12 core requirements, one roll-up per requirement
- **Sample input**: `policies/examples/pci_dss/`
- **Merchant Levels**: Level 1-4 based on transaction volume

### PCI-DSS Requirements
The policy modules follow the v4.0.1 requirements (module directory in parentheses):

1. **Network security controls** (`network_security/`)
2. **Secure configurations** (`system_hardening/`)
3. **Protect stored account data** (`data_protection/`)
4. **Protect cardholder data in transit** (`data_protection/`)
5. **Protect against malicious software** (`malware_protection/`)
6. **Develop and maintain secure systems and software** (`secure_development/`)
7. **Restrict access by business need to know** (`access_control/`)
8. **Identify users and authenticate access** (`access_control/`)
9. **Restrict physical access to cardholder data** (`physical_security/`)
10. **Log and monitor all access** (`logging_monitoring/`)
11. **Test security of systems and networks regularly** (`security_testing/`)
12. **Support information security with organizational policies and programs** (`governance/`)

### Key Features
- **Cardholder Data Environment**: Scope definition and protection
- **Vulnerability Management**: Regular scanning and patching
- **Access Control**: Strong access control measures
- **Network Security**: Secure network architecture
- **Regular Testing**: Penetration testing and vulnerability assessments

---

## 🌐 ISO 27001 (Information Security Management System)

### Overview
International standard for Information Security Management Systems (ISMS), providing systematic approach to managing sensitive company information.

### Framework Structure
- **Location**: `policies/frameworks/management/iso27001/`
- **Framework key / OPA service**: `iso27001` / compliance (package `iso27001.main`)
- **Clauses**: 7 requirement clauses (4-10)
- **Annex A**: 93 security controls across 4 categories (ISO 27001:2022 numbering). The policy decides part of them from sub-module checks and takes the rest by attestation; the split is recorded in `policies/docs/FRAMEWORKS.md`

### ISMS Clauses
- **Clause 4**: Context of the Organization
- **Clause 5**: Leadership
- **Clause 6**: Planning
- **Clause 7**: Support
- **Clause 8**: Operation
- **Clause 9**: Performance Evaluation
- **Clause 10**: Improvement

### Annex A Control Categories
- **A.5**: Organizational controls (37 controls)
- **A.6**: People controls (8 controls) 
- **A.7**: Physical and environmental security (14 controls)
- **A.8**: Technological controls (34 controls)

### Key Features
- **Risk Management**: Systematic risk assessment and treatment
- **ISMS Scope**: Clear boundaries and applicability
- **Policy Framework**: Information security policy structure
- **Internal Audits**: Regular ISMS effectiveness review
- **Management Review**: Top management ISMS review
- **Continual Improvement**: PDCA cycle implementation

---

## 🛡️ CIS Benchmarks

### Overview
Technology-specific security configuration guidelines covering cloud providers, operating systems, applications, and network devices.

### Framework Structure
- **Location**: `policies/benchmarks/cis/` (layout: [CIS_DIRECTORY_STRUCTURE.md](CIS_DIRECTORY_STRUCTURE.md))
- **OPA service**: security (for example key `cis_rhel9`)
- **Controls**: per benchmark and version; see `policies/docs/FRAMEWORKS.md` for the count at the pinned commit

### Technology Categories
1. **Cloud Providers**: AWS, Azure, Google Cloud Platform, Oracle Cloud Infrastructure
2. **Operating Systems**: RHEL, Rocky Linux, Amazon Linux, Debian, Ubuntu, SUSE; Windows Server and Windows 10/11
3. **Containers and Kubernetes**: Docker, Kubernetes, OpenShift, AKS, EKS, GKE
4. **Mobile Devices**: iOS, Android
5. **Server Software**: Apache, NGINX, MySQL, PostgreSQL, Oracle Database, SQL Server
6. **Network Devices**: Cisco, Juniper, Palo Alto Networks, Fortinet, Arista, pfSense, OPNsense, VyOS
7. **SaaS and Virtualisation**: Microsoft 365, VMware ESXi and vCenter

DISA STIGs are a separate benchmark family in `policies/benchmarks/stig/` (see [STIG_IMPLEMENTATION.md](STIG_IMPLEMENTATION.md)).

### Key Features
- **Baseline Security**: Consensus-based security configurations
- **Implementation Levels**: Level 1 (basic) and Level 2 (defense-in-depth)
- **Automated Assessment**: Machine-readable benchmarks
- **Vendor Neutral**: Technology-agnostic security guidance
- **Community Driven**: Industry expert consensus

---

## Multi-Framework Integration

### Consolidated Assessment
Each framework is assessed by its own AAP job template; several run together in an AAP workflow. For a framework with no dedicated playbook, `ansible/playbooks/generic_framework_assessment.yml` takes the framework key and the input document as survey variables:

| Variable | Meaning |
|---|---|
| `framework` | A key in `opa_framework_map` (for example `fisma`, `nerc_cip`, `soc2`, `pci_dss`, `iso27001`) |
| `assessment_input` | JSON input document in the shape the framework's policy reads |
| `store_results` | Write the result to PostgreSQL (default `true`) |
| `target_hostname` | Logical subject of the assessment record |

Results from every framework are stored through the `aac_store_results` role in the same `compliance_results` table, which is what the consolidated reports read.

### Consolidated Reporting
Reports are produced from the stored results; see [COMPLIANCE_REPORTING.md](../operations/COMPLIANCE_REPORTING.md).
- **Dashboards and reports**: all framework results from one database (Grafana dashboards, report playbooks and scripts)
- **Compliance Scoring**: the percentage each policy reports, per framework
- **Detailed Findings**: Framework-specific violations and recommendations
- **Trend Analysis**: Historical compliance tracking from the append-only evidence table

### Framework Mapping
- **Common Controls**: Identification of overlapping requirements (`policies/crosswalk/`)
- **Control Correlation**: Mapping between framework requirements (`policies/crosswalk/correlation.rego`, `policies/crosswalk/framework_maps/`)
- **Unified Assessment**: Single assessment satisfying multiple frameworks
- **Gap Analysis**: Identification of framework-specific gaps

## Testing and Validation

Unit tests sit beside each policy in a `tests/` directory inside the library. Sample inputs:

### Test Structure
```
examples/                          # this repository
├── fisma/
│   ├── fisma_compliant_input.json
│   └── fisma_non_compliant_input.json
├── nerc_cip_input.json
└── nerc_cip_non_compliant_input.json

policies/examples/                 # the library: input + expected result + check.sh
├── rhel9/
├── pci_dss/
├── nist_800_53/
└── ...
```

### Running Tests
```bash
# Policy validation and tests (Makefile targets)
make check-syntax
make test-unit

# Test specific framework
opa test policies/frameworks/federal/fisma/ -v

# Test with example data
opa eval -d policies/frameworks/federal/fisma/ \
  -i examples/fisma/fisma_compliant_input.json \
  "data.fisma.main.fisma_assessment"
```

## Customization Guidelines

### Adding New Controls
1. **Identify Requirements**: Map regulatory requirements to technical controls
2. **Define Input Schema**: Structure expected configuration data
3. **Implement Logic**: Write Rego rules for compliance validation
4. **Create Tests**: Develop positive and negative test cases
5. **Update Documentation**: Document new controls and usage

### Framework Extension
1. **Create Directory Structure**: Follow established patterns
2. **Implement Base Rules**: Core compliance logic
3. **Add Assessment Logic**: Violation detection and scoring
4. **Register the key**: add the framework to `ansible/vars/framework_catalog.yml` and `opa_framework_map`; expose `data.<key>.main.compliance_report`
5. **Develop Examples**: Sample input and test data

### Integration Points
- **OPA Policies**: Core compliance logic in Rego
- **Ansible playbooks and roles**: Automation and orchestration (`ansible/playbooks/`, `ansible/roles/`)
- **Fact Collection**: Ansible fact gathering (`gather_facts`, the facts and info modules of each collection, `aac.host_facts`)
- **Evidence**: PostgreSQL, written through `aac_store_results` / `aac_store_certification`
- **Reporting**: Grafana dashboards and report playbooks
- **API Integration**: OPA's REST API; exports to OSCAL and SARIF (`export_oscal_assessment.yml`, `export_sarif_assessment.yml`)