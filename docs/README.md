# AAC Documentation

This directory holds all AAC docs organized by purpose. Pick the section that matches what you're trying to do.

| Section | When to use it |
|---|---|
| **[install/](install/)** | Per-platform CIS assessment setup (Debian, Rocky, Ubuntu, Windows Server) and AAP entitlement. The install methods themselves are in [`../install/`](../install/README.md) |
| **[integration/](integration/)** | Wiring AAP, OPA, EDA, and Private Automation Hub together; calling OPA from AAP playbooks |
| **[architecture/](architecture/)** | Understanding the system design; ADRs; how the pieces fit |
| **[frameworks/](frameworks/)** | Framework-specific coverage and guides (CIS, STIG, NIST, NERC-CIP, Digital Sovereignty, PQC) |
| **[operations/](operations/)** | Day-2 ops: compliance reporting, waivers, estate continuity, OPA scaling, the approval workflow |
| **[reference/](reference/)** | Quick references, FAQ, requirements, database dictionary, measured framework coverage |
| **[runbooks/](runbooks/)** | Step-by-step procedures: AAP upgrades, host remediation, secret-scan triage |
| **[security/](security/)** | Verifying a Certifiable Audit Artifact; auditor evidence status |
| **[strategy/](strategy/)** | Certifiable Audit Artifact specification and status |
| **[m365/](m365/)** | CIS Microsoft 365 notes |
| **[updates/](updates/)** | Weekly updates |
| **[archive/](archive/)** | Documents that are no longer current, kept as historical record. Each opens with a note saying what it was, when it stopped being current and what replaces it. Do not follow an archived document as a procedure |

The long-form catalog (`DOCUMENTATION_INDEX.md`) was retired 2026-09-01 — 67 of its links were dead (handover audit). This README is the docs landing page; CI now verifies every internal link (`scripts/check_doc_links.py`).

**Review state (2026-12-15).** The 60 documents the handover audit of 2026-08-31 flagged as unverified have each been checked against the tree: 34 were corrected and stay in their section (they carry a `**Last reviewed:** 2026-12-15` line; 17 of them also carry a "Not re-verified" note naming exactly what could not be checked from this repository, such as behaviour only a running AAP controller shows), and 26 were moved to [archive/](archive/). No document under `docs/` carries the audit banner any more. The 14 flagged documents outside `docs/` (the ten `aac.host_facts` role READMEs, the `aac_enforceauth_bridge` role, the Windows event-log decision environment, `integrations/external_policy_libraries` and `scripts/INSTALL.md`) were checked against the code beside them the same way and stay where they are; no file in the repository carries the banner.

---

## Most-asked-for docs

| If you want to… | Read |
|---|---|
| Install AAC on a fresh RHEL host | [../install/standard/README.md](../install/standard/README.md) (all methods: [../install/README.md](../install/README.md)) |
| Install the RHPDS demo environment | [../install/rhpds/README.md](../install/rhpds/README.md) (the provisioning stack is in the aac-demos repository) |
| Run AAC locally on macOS via OpenShift Local | [aac-demos `demos/lab-crc/mac-aap/README.md`](https://github.com/ynotbhatc/aac-demos/tree/main/demos/lab-crc/mac-aap) (unsupported lab example) |
| Understand the OPA + AAP integration | [integration/AAP_OPA_INTEGRATION_GUIDE.md](integration/AAP_OPA_INTEGRATION_GUIDE.md) + [architecture/AAP_OPA_INTEGRATION_ARCHITECTURE.md](architecture/AAP_OPA_INTEGRATION_ARCHITECTURE.md) |
| Look up a CRA control | [../policies/frameworks/compliance/cra/COVERAGE.md](../policies/frameworks/compliance/cra/COVERAGE.md) (in the rego_policy_libraries submodule) |
| Get a quick reference | [reference/AAP_OPA_QUICK_REFERENCE.md](reference/AAP_OPA_QUICK_REFERENCE.md) |
| Read the FAQ | [reference/FAQ.md](reference/FAQ.md) |
| Understand AAC's architecture | [AAC_SOLUTION_ARCHITECTURE.md](AAC_SOLUTION_ARCHITECTURE.md) + [architecture/AAC_COMPONENTS_AND_TRAFFIC_FLOW.md](architecture/AAC_COMPONENTS_AND_TRAFFIC_FLOW.md) |
| See the auditor-facing certifiable-audit-artifact spec | [strategy/AAC_CERTIFIABLE_AUDIT_ARTIFACT_SPEC.md](strategy/AAC_CERTIFIABLE_AUDIT_ARTIFACT_SPEC.md) |
| Understand how compliance evidence is collected + stored | [EVIDENCE_IMMUTABILITY.md](EVIDENCE_IMMUTABILITY.md) + [architecture/DATABASE_ARCHITECTURE.md](architecture/DATABASE_ARCHITECTURE.md) |
| Get reports out of AAC | [operations/COMPLIANCE_REPORTING.md](operations/COMPLIANCE_REPORTING.md) |
| Find which framework satisfies which regulatory mapping | [frameworks/REGULATORY_MAPPING.md](frameworks/REGULATORY_MAPPING.md) |

## Cross-cutting

- **README.md** at the repo root is the entry point for the whole project (architecture overview, deployment paths).
- **CLAUDE.md** at the repo root is the contributor contract for AI assistants and people — the repository map, the non-negotiable conventions (OPA routing through `ansible/tasks/resolve_opa_url.yml`, storing through the roles, fail closed) and the CI gates. It contains no environment detail.
- **CHANGELOG.md** tracks releases; see `[2.7.0]` for the CRA / contract-expansion / topology-refactor wave that introduced this directory structure.

## How docs are organized

Each subdirectory holds a single category. There's no hierarchy below the first level — every doc has exactly one home. If a doc could plausibly live in two categories, it goes where the *primary audience* would look for it: e.g. `EDA_OPA_INTEGRATION.md` is integration (integration team) not architecture (design team), even though it explains how EDA fits.

A document whose subject no longer exists in this repository (a superseded design, a dated status report or plan, demo content that moved to the aac-demos repository) moves to [`archive/`](archive/) with `git mv`. Its first lines become an `Archived <date>` note saying what it was, when it stopped being current and what replaces it, and it is listed in the archive table below. A document is deleted only when a current document fully duplicates it.

---

## Every document

Titles are the documents' own. This list is complete: a document under `docs/` that is not listed here is a defect in this index.

### Top level

| Document | Title |
|---|---|
| [AAC_DCC_Control_2402_Evidence.md](AAC_DCC_Control_2402_Evidence.md) | AAC Evidence for UK MoD DCC Control 2402 (Vulnerability Management) |
| [AAC_EVIDENCE_QUALITY_ASSESSMENT.md](AAC_EVIDENCE_QUALITY_ASSESSMENT.md) | AAC Evidence Quality Assessment |
| [AAC_EXECUTIVE_ARCHITECTURE.adoc](AAC_EXECUTIVE_ARCHITECTURE.adoc) | Ansible Automated Compliance (AAC) — Executive Architecture Guide |
| [AAC_HONEST_STATUS_AND_POSITIONING.md](AAC_HONEST_STATUS_AND_POSITIONING.md) | AAC — What It Is, What It Isn't, and What to Say |
| [AAC_SOLUTION_ARCHITECTURE.md](AAC_SOLUTION_ARCHITECTURE.md) | Ansible Automated Compliance (AAC) — Solution Architecture & Capabilities |
| [AAC_SUPPORT_OVERVIEW.md](AAC_SUPPORT_OVERVIEW.md) | AAC / Policy-as-Code — Solution Overview for Support |
| [AAP_ANALYTICS_API_EXTRACTION.md](AAP_ANALYTICS_API_EXTRACTION.md) | Extracting AAP Analytics Data via the API |
| [AAP_SEPARATION_OF_DUTIES_RBAC_GAP.md](AAP_SEPARATION_OF_DUTIES_RBAC_GAP.md) | Separation of Duties in AAP RBAC — Test Findings and Product Gap |
| [ai_mcp_opa_governance.md](ai_mcp_opa_governance.md) | Governing What AI Can Do — MCP Tool Calls Under OPA Policy |
| [AUTONOMOUS_AGENT_GOVERNANCE_PLANE.md](AUTONOMOUS_AGENT_GOVERNANCE_PLANE.md) | The Autonomous-Agent Governance Plane |
| [blog_aac_what_we_built.md](blog_aac_what_we_built.md) | What We Built: Turning the Automation You Already Own Into a Compliance Evidence Engine |
| [blog_governing_agentic_ai_mcp_opa.md](blog_governing_agentic_ai_mcp_opa.md) | What Is Your AI Agent Allowed to Do? Answer That in Policy, Not in a Prompt |
| [blog_inside_the_rego_library.md](blog_inside_the_rego_library.md) | Inside the Rego Library: How 13,758 Compliance Checks Are Built, Counted and Kept Honest |
| [CHANGE_GOVERNANCE.md](CHANGE_GOVERNANCE.md) | AAC Change Governance |
| [EVIDENCE_IMMUTABILITY.md](EVIDENCE_IMMUTABILITY.md) | Evidence Immutability |
| [EVIDENCE_OF_COMPLIANCE_NAMING.md](EVIDENCE_OF_COMPLIANCE_NAMING.md) | Evidence of Compliance — What Automated Tooling Actually Produces |
| [FUTURES.md](FUTURES.md) | AAC Futures / Backlog |
| [patch_remediation_lifecycle.md](patch_remediation_lifecycle.md) | AAC Patch Remediation Lifecycle — CVE to Verified Closure |
| [PHASE7_GOVERNANCE_DECISIONS.md](PHASE7_GOVERNANCE_DECISIONS.md) | Phase 7 — Branch Governance & Handover: Decision Document |

### architecture/

| Document | Title |
|---|---|
| [AAC_COMPONENTS_AND_TRAFFIC_FLOW.md](architecture/AAC_COMPONENTS_AND_TRAFFIC_FLOW.md) | AAC — Components & Traffic Flow |
| [AAC_MULTI_REPO_EXTRACTION_IMPLEMENTATION_PLAN.md](architecture/AAC_MULTI_REPO_EXTRACTION_IMPLEMENTATION_PLAN.md) | AAC Multi-Repository Extraction — Implementation Plan |
| [AAC_REPOSITORY_MAP_AFTER_REORG.md](architecture/AAC_REPOSITORY_MAP_AFTER_REORG.md) | AAC — Repository Map After the Reorganisation |
| [AAC_TERRAFORM_REPLACEMENT_PLAN.md](architecture/AAC_TERRAFORM_REPLACEMENT_PLAN.md) | AAC Terraform Replacement — provider-native infrastructure under AAP |
| [AAP_EXECUTION_NODES_AND_MESH.md](architecture/AAP_EXECUTION_NODES_AND_MESH.md) | AAP Execution Nodes and Automation Mesh — and how AAC uses them |
| [AAP_OPA_INTEGRATION_ARCHITECTURE.md](architecture/AAP_OPA_INTEGRATION_ARCHITECTURE.md) | AAP + OPA + PostgreSQL Integration Architecture |
| [ADR_001_CORE_FACTS_AND_SIDECAR_ARCHITECTURE.md](architecture/ADR_001_CORE_FACTS_AND_SIDECAR_ARCHITECTURE.md) | ADR-001: Core Facts Store + Sidecar Dataset Architecture |
| [ADR_002_POLICY_ENGINE_OPA.md](architecture/ADR_002_POLICY_ENGINE_OPA.md) | ADR-002: Policy Engine — AAC Standardizes on Open Policy Agent (OPA) |
| [ADR_003_POLICY_VERSION_LIFECYCLE.md](architecture/ADR_003_POLICY_VERSION_LIFECYCLE.md) | ADR-003: Policy / Benchmark Version Lifecycle — Manifest-Driven Versioning |
| [cis_rhel9_data_flow.md](architecture/cis_rhel9_data_flow.md) | CIS RHEL 9 Benchmark — Data Flow Overview |
| [DATABASE_ARCHITECTURE.md](architecture/DATABASE_ARCHITECTURE.md) | AAC database architecture |

### frameworks/

| Document | Title |
|---|---|
| [AAC_NERC_CIP_CAPABILITIES.md](frameworks/AAC_NERC_CIP_CAPABILITIES.md) | AAC and NERC-CIP — Capabilities, Architecture, and Gaps |
| [CIS_ASSESSMENT_QUICKSTART.md](frameworks/CIS_ASSESSMENT_QUICKSTART.md) | CIS RHEL 9 Compliance Assessment - Quick Start Guide |
| [CIS_DIRECTORY_STRUCTURE.md](frameworks/CIS_DIRECTORY_STRUCTURE.md) | CIS Benchmark Complete Directory Structure |
| [CIS_RHEL9_Coverage_Analysis.md](frameworks/CIS_RHEL9_Coverage_Analysis.md) | CIS RHEL 9 Benchmark Coverage Analysis |
| [COMPLIANCE_FRAMEWORKS.md](frameworks/COMPLIANCE_FRAMEWORKS.md) | Compliance Framework Documentation |
| [DIGITAL_SOVEREIGNTY.md](frameworks/DIGITAL_SOVEREIGNTY.md) | Digital Sovereignty Compliance Framework |
| [DIGITAL_SOVEREIGNTY_CONTROLS_REFERENCE.md](frameworks/DIGITAL_SOVEREIGNTY_CONTROLS_REFERENCE.md) | Digital Sovereignty Controls Reference |
| [NERC_CIP_COVERAGE.md](frameworks/NERC_CIP_COVERAGE.md) | NERC CIP Compliance Coverage |
| [NIST_DIRECTORY_STRUCTURE.md](frameworks/NIST_DIRECTORY_STRUCTURE.md) | NIST Standards Complete Directory Structure |
| [ORACLE_STIG_ASSESSMENT.md](frameworks/ORACLE_STIG_ASSESSMENT.md) | DISA STIG assessment for Oracle Linux and Oracle Database 19c |
| [PQC_CERTIFICATE_ISSUANCE.md](frameworks/PQC_CERTIFICATE_ISSUANCE.md) | PQC certificate issuance — a replacement certificate from the site's own CA |
| [PQC_READINESS.md](frameworks/PQC_READINESS.md) | PQC Readiness — what is collected, what is attested, what the policy decides |
| [REGO_POLICY_LIBRARY.md](frameworks/REGO_POLICY_LIBRARY.md) | Rego Policy Library (submodule) |
| [REGULATORY_MAPPING.md](frameworks/REGULATORY_MAPPING.md) | Regulatory Framework Mapping and Cross-Compliance Analysis |
| [STIG_IMPLEMENTATION.md](frameworks/STIG_IMPLEMENTATION.md) | DISA STIG Implementation Guide |

### install/

| Document | Title |
|---|---|
| [AAP_27_REMAINING_DEMO_GAPS.md](install/AAP_27_REMAINING_DEMO_GAPS.md) | AAP 2.7 CRC — Remaining Demo Gaps |
| [AAP_SUBSCRIPTION_MANIFEST.md](install/AAP_SUBSCRIPTION_MANIFEST.md) | Activating Ansible Automation Platform — Subscription Manifest |
| [DEBIAN_11_SETUP.md](install/DEBIAN_11_SETUP.md) | Debian 11 CIS Compliance Setup Guide |
| [ROCKY_LINUX_8_SETUP.md](install/ROCKY_LINUX_8_SETUP.md) | Rocky Linux 8 CIS Compliance Setup Guide |
| [UBUNTU_20_04_SETUP.md](install/UBUNTU_20_04_SETUP.md) | Ubuntu 20.04 LTS CIS Compliance Setup Guide |
| [UBUNTU_22_04_SETUP.md](install/UBUNTU_22_04_SETUP.md) | Ubuntu 22.04 LTS CIS Compliance Setup Guide |
| [WINDOWS_SERVER_2019_SETUP.md](install/WINDOWS_SERVER_2019_SETUP.md) | Windows Server 2019 CIS Compliance Setup Guide |
| [WINDOWS_SERVER_2022_SETUP.md](install/WINDOWS_SERVER_2022_SETUP.md) | Windows Server 2022 CIS Compliance Setup Guide |

### integration/

| Document | Title |
|---|---|
| [AAC_PAC_SUPPORT_BRIEFING.md](integration/AAC_PAC_SUPPORT_BRIEFING.md) | PaC and AAC — Slide Source |
| [AAC_PATCH_INTELLIGENCE_FLOW.md](integration/AAC_PATCH_INTELLIGENCE_FLOW.md) | AAC Patch Intelligence — From Compliance Audit to Per-Customer Patch Plan |
| [AAC_SUPPORT_SCOPE.md](integration/AAC_SUPPORT_SCOPE.md) | AAC / Policy-as-Code — Support Scope |
| [AAC_vs_Compliance_Operator_NERC_CIP.md](integration/AAC_vs_Compliance_Operator_NERC_CIP.md) | NERC-CIP Automated Compliance — AAC Check Coverage & Fact-Gathering |
| [AAP_API_OPA_INTEGRATION.md](integration/AAP_API_OPA_INTEGRATION.md) | Accessing OPA Through the AAP API |
| [AAP_INTEGRATION_GUIDE.md](integration/AAP_INTEGRATION_GUIDE.md) | AAP Integration Guide - Compliance System |
| [AAP_NATIVE_OCP_NERC_CIP_FEASIBILITY.md](integration/AAP_NATIVE_OCP_NERC_CIP_FEASIBILITY.md) | AAP-Native NERC-CIP Cluster Assessment — Replicating the `ocp4-nerc-cip` Compliance Operator Profile with the Certified Kubernetes Collection |
| [AAP_OPA_INTEGRATION_GUIDE.md](integration/AAP_OPA_INTEGRATION_GUIDE.md) | Ansible Automation Platform (AAP) + OPA Integration Guide |
| [AAP_TERRAFORM_PROVIDERS_RESEARCH.md](integration/AAP_TERRAFORM_PROVIDERS_RESEARCH.md) | Can AAP talk to Terraform providers directly? |
| [ANSIBLE_INTEGRATION.md](integration/ANSIBLE_INTEGRATION.md) | Ansible Integration with OPA CIS Compliance Library |
| [ANSIBLE_POLICY_AS_CODE_vs_AAC.md](integration/ANSIBLE_POLICY_AS_CODE_vs_AAC.md) | Ansible Policy as Code (PAC) and Ansible Automated Compliance (AAC) |
| [EDA_OPA_INTEGRATION.md](integration/EDA_OPA_INTEGRATION.md) | Event Driven Ansible + OPA Integration Guide |
| [NIST_INTEGRATION.md](integration/NIST_INTEGRATION.md) | NIST Standards Integration with OPA and Ansible |
| [OCP4_NERC_CIP_COMPLIANCE_OPERATOR_VALIDATION.md](integration/OCP4_NERC_CIP_COMPLIANCE_OPERATOR_VALIDATION.md) | Validation: OpenShift `ocp4-nerc-cip` Compliance Operator Profile → AAC |
| [OPENSCAP_INTEGRATION_DESIGN.md](integration/OPENSCAP_INTEGRATION_DESIGN.md) | OpenSCAP Integration — Design & Implementation Plan |
| [PRIVATE_AUTOMATION_HUB_INTEGRATION.md](integration/PRIVATE_AUTOMATION_HUB_INTEGRATION.md) | Private Automation Hub Integration for OPA Compliance Libraries |
| [PROBES_AND_SCANNERS_CATALOG.md](integration/PROBES_AND_SCANNERS_CATALOG.md) | Probes and scanners — what AAC integrates today, and what it can |
| [RHACS_AAC_NERC_CIP_INTEGRATION.md](integration/RHACS_AAC_NERC_CIP_INTEGRATION.md) | Integrating Red Hat Advanced Cluster Security (ACS) with Ansible Automated Compliance (AAC) for NERC-CIP |

### m365/

| Document | Title |
|---|---|
| [CIS_M365_V7_AUTOMATION_LIMITS.md](m365/CIS_M365_V7_AUTOMATION_LIMITS.md) | CIS Microsoft 365 v7.0.0 — What Cannot Be Automated, and Why |

### operations/

| Document | Title |
|---|---|
| [AAC_Results_Reading_and_Comparison_Guide.md](operations/AAC_Results_Reading_and_Comparison_Guide.md) | AAC CIS Benchmark Results — Reading and Comparison Guide |
| [AAC_SOLUTION_VIDEO_SCRIPT.md](operations/AAC_SOLUTION_VIDEO_SCRIPT.md) | AAC / Policy-as-Code — Solution Video Script (for Support enablement) |
| [COMPLIANCE_REPORTING.md](operations/COMPLIANCE_REPORTING.md) | Compliance Reporting Guide |
| [ENTERPRISE_COMPLIANCE_GOVERNANCE.md](operations/ENTERPRISE_COMPLIANCE_GOVERNANCE.md) | Enterprise Compliance Governance Framework |
| [ESTATE_CONTINUITY.md](operations/ESTATE_CONTINUITY.md) | Estate continuity: retired, disappeared or not responding |
| [FINDINGS_WORKBOOK_CONTRACT.md](operations/FINDINGS_WORKBOOK_CONTRACT.md) | Findings Workbook — Column Contract |
| [GIT_APPROVAL_WORKFLOW.md](operations/GIT_APPROVAL_WORKFLOW.md) | Git Approval Workflow for Code Changes |
| [OPA_SCALING_GUIDE.md](operations/OPA_SCALING_GUIDE.md) | OPA Scaling Guide for Enterprise Compliance |
| [PLAYBOOK_CONFIG_STANDARDIZATION_PLAN.md](operations/PLAYBOOK_CONFIG_STANDARDIZATION_PLAN.md) | Playbook Configuration Standardization Plan |
| [PRE_ENGAGEMENT_VERIFICATION.md](operations/PRE_ENGAGEMENT_VERIFICATION.md) | Pre-engagement verification gate |
| [WAIVERS.md](operations/WAIVERS.md) | Waivers: Warranting a Gap |

### reference/

| Document | Title |
|---|---|
| [AAC_REQUIREMENTS.md](reference/AAC_REQUIREMENTS.md) | Ansible Automated Compliance (AAC) — Requirements |
| [AAP_MCP_CAPABILITIES.md](reference/AAP_MCP_CAPABILITIES.md) | AAP MCP Server Capabilities |
| [AAP_OPA_QUICK_REFERENCE.md](reference/AAP_OPA_QUICK_REFERENCE.md) | AAP + OPA Integration Quick Reference |
| [CHECK_MODE.md](reference/CHECK_MODE.md) | Check mode (`--check`) |
| [complytime_evaluation.md](reference/complytime_evaluation.md) | ComplyTime Business Evaluation |
| [DATABASE_DICTIONARY.md](reference/DATABASE_DICTIONARY.md) | Database dictionary |
| [FAQ.md](reference/FAQ.md) | Frequently Asked Questions - CIS Compliance Validation System |
| [FRAMEWORK_COVERAGE.md](reference/FRAMEWORK_COVERAGE.md) | Framework coverage, measured |
| [REPOSITORY_CONTENTS.md](reference/REPOSITORY_CONTENTS.md) | Repository Contents Summary |

### runbooks/

| Document | Title |
|---|---|
| [aap_25_rpm_to_26_upgrade_runbook.md](runbooks/aap_25_rpm_to_26_upgrade_runbook.md) | AAP 2.5 RPM (RHEL 8) → 2.6 (RHEL 9): RPM & Containerized Upgrade Runbook |
| [aap_26_to_27_containerized_upgrade_runbook.md](runbooks/aap_26_to_27_containerized_upgrade_runbook.md) | AAP 2.6 → 2.7 Containerized Upgrade Runbook |
| [devnull_permission_collision_remediation_runbook.md](runbooks/devnull_permission_collision_remediation_runbook.md) | AAP Container-Host `/dev/null` Permission Collision — Remediation Runbook |
| [enable_onprem_automation_analytics.md](runbooks/enable_onprem_automation_analytics.md) | Enabling Local (On-Prem) Automation Analytics — AAP 2.7 |
| [gitguardian_triage.md](runbooks/gitguardian_triage.md) | GitGuardian Incident Triage — Runbook |

### security/

| Document | Title |
|---|---|
| [AAC_Auditor_Evidence_Status.md](security/AAC_Auditor_Evidence_Status.md) | AAC Auditor Evidence — Current State & Roadmap |
| [CAA_VERIFICATION.md](security/CAA_VERIFICATION.md) | Verifying a Certifiable Audit Artifact (CAA) |

### strategy/

| Document | Title |
|---|---|
| [AAC_CERTIFIABLE_AUDIT_ARTIFACT_SPEC.md](strategy/AAC_CERTIFIABLE_AUDIT_ARTIFACT_SPEC.md) | AAC Certifiable Audit Artifact (CAA) — Specification |
| [AAC_CERTIFIABLE_AUDIT_RESULTS_STATUS.md](strategy/AAC_CERTIFIABLE_AUDIT_RESULTS_STATUS.md) | AAC Certifiable Audit Results — Initiative Status & Roadmap |

### updates/

| Document | Title |
|---|---|
| [2026-11-24.md](updates/2026-11-24.md) | AAC weekly update: 2026-11-24 |
| [README.md](updates/README.md) | AAC weekly updates |

### archive/ — not current

Historical record only. Read the note at the top of each before relying on anything in it.

| Document | Title | Was at |
|---|---|---|
| [AAC_ARCHITECTURE_ASSESSMENT.md](archive/AAC_ARCHITECTURE_ASSESSMENT.md) | Ansible Automated Compliance (AAC) — Architecture Assessment | `docs/architecture/AAC_ARCHITECTURE_ASSESSMENT.md` |
| [AAC_TECHNICAL_DEBT_HEATMAP.md](archive/AAC_TECHNICAL_DEBT_HEATMAP.md) | AAC Technical Debt Heatmap | `docs/operations/AAC_TECHNICAL_DEBT_HEATMAP.md` |
| [AAP_62_CHEAT_SHEET.md](archive/AAP_62_CHEAT_SHEET.md) | AAP + OPA Cheat Sheet | `docs/reference/AAP_62_CHEAT_SHEET.md` |
| [AAP_62_DEPLOYMENT_GUIDE.md](archive/AAP_62_DEPLOYMENT_GUIDE.md) | AAP 2.6 + OPA Integration Deployment | `docs/install/AAP_62_DEPLOYMENT_GUIDE.md` |
| [AAP_62_USAGE_GUIDE.md](archive/AAP_62_USAGE_GUIDE.md) | Using OPA with AAP 2.6 at AAP_HOST | `docs/integration/AAP_62_USAGE_GUIDE.md` |
| [AAP_OPA_UNIVERSAL_INTEGRATION.md](archive/AAP_OPA_UNIVERSAL_INTEGRATION.md) | Ansible Automation Platform + OPA Universal Integration | `docs/integration/AAP_OPA_UNIVERSAL_INTEGRATION.md` |
| [AAP_WORKFLOW_SETUP.md](archive/AAP_WORKFLOW_SETUP.md) | AAP Workflow Setup Guide | `docs/integration/AAP_WORKFLOW_SETUP.md` |
| [AAP_WORKFLOW_TEMPLATE_SETUP.md](archive/AAP_WORKFLOW_TEMPLATE_SETUP.md) | AAP Workflow Template Setup Guide | `docs/integration/AAP_WORKFLOW_TEMPLATE_SETUP.md` |
| [ami_2_0_assessment_scope.md](archive/ami_2_0_assessment_scope.md) | AMI 2.0 Compliance Assessment — Audit Scope | `docs/frameworks/ami_2_0_assessment_scope.md` |
| [AUDIT_EVIDENCE_COLLECTION.md](archive/AUDIT_EVIDENCE_COLLECTION.md) | Audit Evidence Collection System | `docs/operations/AUDIT_EVIDENCE_COLLECTION.md` |
| [CIS_BENCHMARK_IMPLEMENTATION_TIMELINE.md](archive/CIS_BENCHMARK_IMPLEMENTATION_TIMELINE.md) | CIS Benchmark Evaluation Implementation Timeline for AAP 2.6 | `docs/frameworks/CIS_BENCHMARK_IMPLEMENTATION_TIMELINE.md` |
| [CIS_GAPS_ANALYSIS.md](archive/CIS_GAPS_ANALYSIS.md) | CIS Benchmark Gaps Analysis | `docs/frameworks/CIS_GAPS_ANALYSIS.md` |
| [CIS_TECHNICAL_COMPONENTS.md](archive/CIS_TECHNICAL_COMPONENTS.md) | CIS Benchmark Validation - Technical Components Required | `docs/frameworks/CIS_TECHNICAL_COMPONENTS.md` |
| [COMPLETE_INSTALLATION_GUIDE.md](archive/COMPLETE_INSTALLATION_GUIDE.md) | Ansible Automated Compliance (AAC) — Complete Installation Guide | `docs/install/COMPLETE_INSTALLATION_GUIDE.md` |
| [compliance-validation-architecture.md](archive/compliance-validation-architecture.md) | Compliance Validation Architecture | `docs/architecture/compliance-validation-architecture.md` |
| [COMPLIANCE_SYSTEM_README.md](archive/COMPLIANCE_SYSTEM_README.md) | Compliance Automation System - Setup Documentation | `docs/operations/COMPLIANCE_SYSTEM_README.md` |
| [COMPLIANCE_UPDATE_SCHEDULE.md](archive/COMPLIANCE_UPDATE_SCHEDULE.md) | Compliance Library Update Schedule | `docs/operations/COMPLIANCE_UPDATE_SCHEDULE.md` |
| [COVERAGE_COMPARISON.md](archive/COVERAGE_COMPARISON.md) | CIS RHEL 9 Coverage Comparison: Our Implementation vs Ansible Lockdown | `docs/frameworks/COVERAGE_COMPARISON.md` |
| [DEMO_DIALOG.md](archive/DEMO_DIALOG.md) | AAC Demo Dialog — Presenter Script | `docs/operations/DEMO_DIALOG.md` |
| [ENTERPRISE_ARCHITECTURE.md](archive/ENTERPRISE_ARCHITECTURE.md) | Enterprise-Scale Compliance Architecture | `docs/architecture/ENTERPRISE_ARCHITECTURE.md` |
| [Final_CIS_RHEL9_Status_Report.md](archive/Final_CIS_RHEL9_Status_Report.md) | CIS RHEL 9 Compliance - Final Status Report | `docs/frameworks/Final_CIS_RHEL9_Status_Report.md` |
| [FRESH_INSTALL_STATUS.md](archive/FRESH_INSTALL_STATUS.md) | AAC Fresh Install Pipeline — Status & Lessons Learned | `docs/install/FRESH_INSTALL_STATUS.md` |
| [install_lab_host_runbook_2026-05-31.md](archive/install_lab_host_runbook_2026-05-31.md) | AAC Install Runbook — LAB_UTIL_HOST (LAB_UTIL_HOST) | `docs/install/install_aac_lab_02_runbook.md` |
| [RHPDS_MANUAL_INSTALL_GUIDE.md](archive/RHPDS_MANUAL_INSTALL_GUIDE.md) | RHPDS Demo Environment — Manual Installation Guide | `docs/install/RHPDS_MANUAL_INSTALL_GUIDE.md` |
| [TESTING_AND_VALIDATION.md](archive/TESTING_AND_VALIDATION.md) | Testing and Validation Documentation | `docs/operations/TESTING_AND_VALIDATION.md` |
| [VALIDATION_STRATEGY.md](archive/VALIDATION_STRATEGY.md) | CIS RHEL 9 Validation Strategy | `docs/operations/VALIDATION_STRATEGY.md` |
