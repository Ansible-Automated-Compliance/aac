# NIST Standards Complete Directory Structure

**Last reviewed:** 2026-12-15

This document outlines the directory structure for the NIST (National Institute of Standards and Technology) cybersecurity frameworks and standards in the shared Rego library, the `policies/` git submodule. The layout below is the one at the pinned submodule commit. Counts quoted here were measured from the Rego at that commit or are taken from the library's own list, `policies/docs/FRAMEWORKS.md`, which is the place to look after a pointer bump.

## Root Structure

```
policies/frameworks/federal/nist/
├── cybersecurity_framework_2.0/        # NIST CSF 2.0 functions
├── sp_800_53/                          # Security and Privacy Controls (Rev 5)
├── sp_800_171/                         # Controlled Unclassified Information (CUI), Rev 3
├── sp_800_171_r2/                      # SP 800-171 Rev 2 (still assessed by DFARS 7012 and CMMC Level 2)
├── sp_800_171a/                        # SP 800-171A Rev 3 assessment determination statements
├── sp_800_171a_r2/                     # SP 800-171A (June 2018) assessment objectives
├── sp_800_172/                         # Enhanced security requirements for CUI
├── sp_800_160v2/                       # Cyber-resiliency engineering
├── sp_800_39/                          # Managing information security risk
├── risk_management_framework/          # RMF (SP 800-37 Rev 2) lifecycle steps
└── ai_rmf/                             # AI Risk Management Framework and the AI 600-1 Generative AI profile
```

NIST publications kept elsewhere in the library:

```
policies/frameworks/privacy/nist_privacy_framework/        # NIST Privacy Framework 1.0
policies/frameworks/federal/nist_ssdf/                     # SP 800-218 SSDF
policies/frameworks/critical_infrastructure/nist_800_82/   # SP 800-82 Rev 3 OT overlay
policies/frameworks/critical_infrastructure/ami/           # NIST IR 7628 (AMI / Smart Grid)
policies/benchmarks/supply_chain/scrm_800_161/             # SP 800-161 Rev 1 C-SCRM tailoring
```

## Detailed Structure by Framework

### 1. NIST Cybersecurity Framework 2.0 (`cybersecurity_framework_2.0/`)

The NIST CSF 2.0 is organized around **six core functions**:

```
cybersecurity_framework_2.0/
├── nist_csf_main.rego                  # package nist.csf.main: all subcategories, per-subcategory results
├── nist_csf_key_main.rego              # package nist_csf.main: the framework-key entrypoint
├── govern/                             # GV - Governance and risk management (governance.rego)
├── identify/                           # ID - Asset and risk identification (identify.rego)
├── protect/                            # PR - Protective safeguards (access_control.rego)
├── detect/                             # DE - Detection activities (detect.rego)
├── respond/                            # RS - Response planning and activities (respond.rego)
├── recover/                            # RC - Recovery planning and activities (recover.rego)
└── tests/
```

#### Core Functions Detail (CSF 2.0 categories):

**GOVERN (GV)**
- GV.OC: Organizational Context
- GV.RM: Risk Management Strategy
- GV.RR: Roles, Responsibilities, and Authorities
- GV.PO: Policy
- GV.OV: Oversight
- GV.SC: Cybersecurity Supply Chain Risk Management

**IDENTIFY (ID)**
- ID.AM: Asset Management
- ID.RA: Risk Assessment
- ID.IM: Improvement

**PROTECT (PR)**
- PR.AA: Identity Management, Authentication, and Access Control
- PR.AT: Awareness and Training
- PR.DS: Data Security
- PR.PS: Platform Security
- PR.IR: Technology Infrastructure Resilience

**DETECT (DE)**
- DE.CM: Continuous Monitoring
- DE.AE: Adverse Event Analysis

**RESPOND (RS)**
- RS.MA: Incident Management
- RS.AN: Incident Analysis
- RS.CO: Incident Response Reporting and Communication
- RS.MI: Incident Mitigation

**RECOVER (RC)**
- RC.RP: Incident Recovery Plan Execution
- RC.CO: Incident Recovery Communication

The module also lists the CSF 1.1 subcategories that were withdrawn (for example under PR.AC, PR.IP, DE.DP), each with its CSF 2.0 destination.

### 2. NIST SP 800-53 (`sp_800_53/`)

Security and Privacy Controls for Information Systems and Organizations (Rev 5):

```
sp_800_53/
├── nist_800_53_main.rego              # package nist.sp800_53.main
├── nist_800_53_key_main.rego          # package nist_800_53.main: the framework-key entrypoint
├── nist_800_53_index.rego             # generated index: evaluated ids, basis, baseline membership
├── access_control/                     # AC - Access Control
├── awareness_training/                 # AT - Awareness and Training
├── audit_accountability/               # AU - Audit and Accountability
├── assessment_authorization/           # CA - Assessment, Authorization, and Monitoring
├── configuration_management/           # CM - Configuration Management
├── contingency_planning/               # CP - Contingency Planning
├── identification_authentication/      # IA - Identification and Authentication
├── incident_response/                  # IR - Incident Response
├── maintenance/                        # MA - Maintenance
├── media_protection/                   # MP - Media Protection
├── physical_environmental/             # PE - Physical and Environmental Protection
├── planning/                           # PL - Planning
├── program_management/                 # PM - Program Management
├── personnel_security/                 # PS - Personnel Security
├── pii_processing_transparency/        # PT - PII Processing and Transparency
├── risk_assessment/                    # RA - Risk Assessment
├── system_services_acquisition/        # SA - System and Services Acquisition
├── system_communications/              # SC - System and Communications Protection
├── system_information_integrity/       # SI - System and Information Integrity
├── supply_chain_risk/                  # SR - Supply Chain Risk Management
└── tests/
```

Each family directory holds one module, `<family>_controls.rego` (for example `access_control/ac_controls.rego`).

#### Control Families (20 families total):

Base controls evaluated per family, counted from `nist_800_53_index.rego` (withdrawn controls are not assessed, so the count can be lower than the highest identifier):

1. **AC - Access Control**: 23 controls (identifiers up to AC-25)
2. **AT - Awareness and Training**: 5 controls (up to AT-6)
3. **AU - Audit and Accountability**: 15 controls (up to AU-16)
4. **CA - Assessment, Authorization, and Monitoring**: 8 controls (up to CA-9)
5. **CM - Configuration Management**: 14 controls (CM-1 through CM-14)
6. **CP - Contingency Planning**: 12 controls (up to CP-13)
7. **IA - Identification and Authentication**: 13 controls (IA-1 through IA-13)
8. **IR - Incident Response**: 9 controls (IR-1 through IR-9)
9. **MA - Maintenance**: 7 controls (MA-1 through MA-7)
10. **MP - Media Protection**: 8 controls (MP-1 through MP-8)
11. **PE - Physical and Environmental Protection**: 22 controls (up to PE-23)
12. **PL - Planning**: 8 controls (up to PL-11)
13. **PM - Program Management**: 32 controls (PM-1 through PM-32)
14. **PS - Personnel Security**: 9 controls (PS-1 through PS-9)
15. **PT - PII Processing and Transparency**: 8 controls (PT-1 through PT-8)
16. **RA - Risk Assessment**: 9 controls (up to RA-10)
17. **SA - System and Services Acquisition**: 17 controls (up to SA-24)
18. **SC - System and Communications Protection**: 47 controls (up to SC-51)
19. **SI - System and Information Integrity**: 22 controls (up to SI-23)
20. **SR - Supply Chain Risk Management**: 12 controls (SR-1 through SR-12)

That is 300 base controls; the module also evaluates control enhancements (see `policies/docs/FRAMEWORKS.md` for the total).

### 3. NIST SP 800-171 (`sp_800_171/`)

Protecting Controlled Unclassified Information (CUI) in Nonfederal Systems. The module reports against **Rev 3** (17 families, 97 requirements). Its fact checks sit in 14 family directories written against the Rev 2 statements and keyed to the Rev 3 requirements by `nist_800_171_main.rego`; the three families Rev 3 added (03.15 Planning, 03.16 System and Services Acquisition, 03.17 Supply Chain Risk Management) have no directory of their own.

```
sp_800_171/
├── nist_800_171_main.rego              # package nist_800_171.main (entrypoint)
├── access_control/                     # 03.01 - Access Control
├── awareness_training/                 # 03.02 - Awareness and Training
├── audit_accountability/               # 03.03 - Audit and Accountability
├── configuration_management/           # 03.04 - Configuration Management
├── identification_authentication/      # 03.05 - Identification and Authentication
├── incident_response/                  # 03.06 - Incident Response
├── maintenance/                        # 03.07 - Maintenance
├── media_protection/                   # 03.08 - Media Protection
├── personnel_security/                 # 03.09 - Personnel Security
├── physical_protection/                # 03.10 - Physical Protection
├── risk_assessment/                    # 03.11 - Risk Assessment
├── security_assessment/                # 03.12 - Security Assessment and Monitoring
├── system_communications/              # 03.13 - System and Communications Protection
├── system_information/                 # 03.14 - System and Information Integrity
└── tests/
```

#### Related modules

- `sp_800_171_r2/`: the **110 security requirements** of Rev 2 across 14 families, which DFARS 7012 and CMMC Level 2 still assess.
- `sp_800_171a/` and `sp_800_171a_r2/`: the assessment determination statements and objectives for Rev 3 and Rev 2.
- `sp_800_172/`: enhanced security requirements.

### 4. Risk Management Framework (`risk_management_framework/`)

The 7-step RMF process (SP 800-37 Rev 2) for managing cybersecurity and privacy risk:

```
risk_management_framework/
├── nist_rmf_main.rego                  # package nist.rmf.main: the tasks of all seven steps
├── categorize/                         # system_categorization.rego (package nist.rmf.categorize)
└── tests/
```

The tasks of every step are in `nist_rmf_main.rego`; only the Categorize step has a module of its own.

#### RMF Steps Detail:

1. **PREPARE**: Essential activities at the organization and system levels
2. **CATEGORIZE**: Information system categorization based on FIPS 199
3. **SELECT**: Control selection based on security categorization
4. **IMPLEMENT**: Control implementation with configuration management
5. **ASSESS**: Control assessment for effectiveness
6. **AUTHORIZE**: Risk-based authorization decision
7. **MONITOR**: Continuous monitoring of controls and risks

`sp_800_39/` holds the SP 800-39 risk-management tasks that the RMF builds on.

### 5. Privacy Framework (`policies/frameworks/privacy/nist_privacy_framework/`)

NIST Privacy Framework 1.0 functions for privacy risk management. The module is a single file, `nist_privacy_framework_main.rego`, covering the five functions:

- Identify-P: Privacy risk identification
- Govern-P: Privacy governance
- Control-P: Privacy controls
- Communicate-P: Privacy communications
- Protect-P: Privacy protection

## NIST Framework Integration and Mappings

### CSF 2.0 to SP 800-53 Mapping
The Cybersecurity Framework provides informative references to SP 800-53 controls, enabling organizations to use both frameworks together. The library's mappings between frameworks are in `policies/crosswalk/`.

### SP 800-171 to SP 800-53 Derivation
SP 800-171 requirements are derived from SP 800-53 controls, specifically tailored for protecting CUI in nonfederal systems.

### RMF Integration
The Risk Management Framework provides the process for implementing SP 800-53 controls and can incorporate CSF guidance.

## Impact Levels and Control Baselines

### FIPS 199 Security Categories
- **Low Impact**: Limited adverse effect
- **Moderate Impact**: Serious adverse effect  
- **High Impact**: Severe or catastrophic adverse effect

### SP 800-53 Control Baselines
Sizes of the SP 800-53B baselines (controls and enhancements) as recorded in `policies/docs/FRAMEWORKS.md`; the module reports a result per baseline:
- **Low Baseline**: 149
- **Moderate Baseline**: 287
- **High Baseline**: 370
- **Privacy Baseline**: 96

### SP 800-171 Requirements
- **Rev 3**: 97 requirements; **Rev 2**: 110 requirements. Both apply to all CUI systems regardless of impact level

## Usage Patterns

### File Naming Convention
- Use descriptive names matching NIST control/requirement identifiers
- Include framework abbreviations where applicable
- Use snake_case for file names
- Examples: `ac_controls.rego`, `nist_800_171_au.rego`, `nist_csf_main.rego`

### Package Naming Convention
- Family and function modules follow a hierarchical structure: `nist.{framework}.{category}`
- Examples:
  - `nist.csf.govern`
  - `nist.sp800_53.access_control`
  - `nist.sp800_171.access_control`
  - `nist.rmf.categorize`
- The entrypoint AAC queries is `data.<framework key>.main.compliance_report`: `nist_800_53.main`, `nist_csf.main`, `nist_800_171.main`, `nist_ai_rmf.main`

## How AAC Loads These Policies

`ansible/vars/framework_catalog.yml` registers the NIST modules that AAC loads into OPA:

| Loader key | Directory (under `policies/`) | OPA service | OPA key |
|---|---|---|---|
| `nist_800_53` | `frameworks/federal/nist/sp_800_53` | security | `nist_800_53` |
| `nist_csf` | `frameworks/federal/nist/cybersecurity_framework_2.0` | security | `nist_csf` |
| `nist_rmf` | `frameworks/federal/nist/risk_management_framework` | security | none registered |
| `nist_ssdf` | `frameworks/federal/nist_ssdf` | security | `nist_ssdf` |
| `nist_800_171` | `frameworks/federal/nist/sp_800_171` | compliance | `nist_800_171` |
| `nist_800_82` | `frameworks/critical_infrastructure/nist_800_82` | OT | `nist_800_82` |
| `ami_nist_ir7628` | `frameworks/critical_infrastructure/ami/nist_ir_7628` | OT | `ami_nist_ir7628` |
| `nist_ai_rmf` | `frameworks/federal/nist/ai_rmf` | OT | `nist_ai_rmf` |

None of them is enabled by default; they are enabled per customer or by discovery. The other directories listed above are in the library but have no catalog entry in this repository yet.

## Implementation Status

Status is kept by the library, not here: what each module holds is in `policies/docs/FRAMEWORKS.md`, and whether a framework key has been run against real evidence (validated, partial or experimental) is in `policies/COVERAGE.md`.

## Integration with Existing CIS Library

The NIST library complements the CIS benchmark library:

```
policies/
├── benchmarks/
│   └── cis/                           # CIS Benchmarks (technology-specific); see CIS_DIRECTORY_STRUCTURE.md
└── frameworks/
    └── federal/
        └── nist/                      # NIST Standards (process and control-oriented)
            ├── cybersecurity_framework_2.0/
            ├── sp_800_53/
            └── ...
```

### Complementary Coverage:
- **CIS**: Technology-specific hardening benchmarks
- **NIST**: Process frameworks and security controls
- **Combined**: Comprehensive cybersecurity compliance program

## Contributing

When adding new NIST controls or requirements (in the Rego library repository, then bump the submodule pointer here):

1. Follow the established directory structure
2. Use consistent package naming conventions
3. Include comprehensive test coverage
4. Document input data requirements
5. Provide example configurations
6. Map to related frameworks where applicable

## References

- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [NIST SP 800-171 Rev 3](https://csrc.nist.gov/pubs/sp/800/171/r3/final)
- [NIST Risk Management Framework](https://csrc.nist.gov/projects/risk-management)
- [NIST Privacy Framework](https://www.nist.gov/privacy-framework)
- [FIPS 199](https://csrc.nist.gov/pubs/fips/199/final)
