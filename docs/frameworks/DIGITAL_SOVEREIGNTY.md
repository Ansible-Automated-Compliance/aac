# Digital Sovereignty Compliance Framework

**Standard:** Digital Sovereignty Assessment
**Policy Location:** `policies/frameworks/sovereignty/digital_sovereignty/`
**Framework key:** `digital_sovereignty`
**OPA Service:** `opa-compliance` (resolved from the framework key through `opa_framework_map`)
**Total Controls:** 142 control ids across 11 domains (counted from the Rego at the pinned `policies/` commit)
**Last reviewed:** 2026-12-15

---

## Overview

Digital sovereignty ensures an organization retains legal and operational control over its data, infrastructure, software, and personnel — free from undue foreign government access or vendor lock-in.

**Applicable Frameworks** (the `applicable_frameworks` list the policy reports):
- ENISA European Digital Sovereignty
- GAIA-X Trust Framework
- DORA — EU Regulation 2022/2554
- EU Cyber Resilience Act (CRA) 2024/2847
- NIST SP 800-160 Vol. 2 (Cyber Resiliency Engineering)
- NIST CSF 2.0
- ISO 22301 (Business Continuity Management)
- FedRAMP High / GovCloud (US)
- BSI C5 (Germany)
- NCSC Cloud Security Principles (UK)
- IRAP Protected (Australia)
- GDPR Chapter V (Data Transfers)
- GDPR Art. 33 (Breach Notification)
- NIS2 Art. 20 (Incident Reporting)
- EU AI Act §4.2 (Bias and Fairness)
- CLOUD Act / FISA 702 Response

---

## Sovereignty Levels

The score is the share of domains that pass: `domains_passing * 100 / 11`. The first matching row applies.

| Level | Score | Conditions |
|-------|-------|-----------|
| `SOVEREIGN` | 100% | All 11 domains pass, zero critical/high violations |
| `NON_SOVEREIGN` | any | Any critical violation |
| `HIGH_ASSURANCE` | ≥85% | No critical violations, ≤2 high violations |
| `MODERATE_ASSURANCE` | ≥70% | No critical violations |
| `LIMITED_ASSURANCE` | ≥50% | Any violation mix without a critical one |
| `NON_SOVEREIGN` | <50% | Immediate remediation required |

---

## Policy Files

| File | Package | Controls |
|------|---------|----------|
| `digital_sovereignty_main.rego` | `digital_sovereignty.main` | Aggregator and `compliance_report` entrypoint |
| `data_residency.rego` | `digital_sovereignty.data_residency` | DR-001 – DR-012 |
| `cryptographic_sovereignty.rego` | `digital_sovereignty.cryptographic_sovereignty` | CS-001 – CS-011 |
| `infrastructure_sovereignty.rego` | `digital_sovereignty.infrastructure_sovereignty` | IS-001 – IS-019 |
| `software_sovereignty.rego` | `digital_sovereignty.software_sovereignty` | SS-001 – SS-018 |
| `operational_sovereignty.rego` | `digital_sovereignty.operational_sovereignty` | OS-001 – OS-016 |
| `network_sovereignty.rego` | `digital_sovereignty.network_sovereignty` | NS-001 – NS-011 |
| `ai_sovereignty.rego` | `digital_sovereignty.ai_sovereignty` | AI-001 – AI-016 |
| `breach_notification_sovereignty.rego` | `digital_sovereignty.breach_notification_sovereignty` | BN-001 – BN-010 |
| `geopolitical_sovereignty.rego` | `digital_sovereignty.geopolitical_sovereignty` | GT-001 – GT-005 |
| `dora_sovereignty.rego` | `digital_sovereignty.dora_sovereignty` | DORA-001 – DORA-013 |
| `cyber_resilience_sovereignty.rego` | `digital_sovereignty.cyber_resilience_sovereignty` | CR-001 – CR-011 |

Unit tests are in `tests/` in the same directory.

---

## Domain Details

The tables below are taken from the violation rules in each policy file: the finding a control reports when it fails, and its severity. Where a location or value is not recorded in the input, the control fails (evidence missing), it does not pass.

### 1. Data Residency (DR-001 – DR-012)

Ensures regulated data stays within approved jurisdictions.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| DR-001 | Regulated data stored in unapproved region (or region not recorded, or whether the resource stores regulated data is not known) | critical |
| DR-002 | Sovereign/restricted data stored in public cloud | critical |
| DR-003 | One or more backups of regulated data reside outside approved jurisdictions | critical |
| DR-004 | One or more DR replicas of regulated data reside outside approved jurisdictions | critical |
| DR-005 | Metadata stored outside approved jurisdiction (or location not recorded) | high |
| DR-006 | Telemetry/logs stored outside approved jurisdiction (or location not recorded) | high |
| DR-007 | Cloud/software vendor has access to logs that may contain regulated data | high |
| DR-008 | Cross-border data transfer without documented legal mechanism | high |
| DR-009 | Regulated data flowing to unapproved country | critical |
| DR-010 | Data flow inventory not maintained or not reviewed within 12 months | medium |
| DR-011 | Regulated data stored in unapproved jurisdiction (or country not recorded) | critical |
| DR-012 | One or more offsite backups of regulated data reside outside approved jurisdictions | critical |

**Key input fields:** `approved_jurisdictions`, `approved_cloud_regions`, `cloud_resources`, `backup_configurations`, `dr_configurations`, `data_flows`, `data_flow_inventory`, `metadata_storage`, `telemetry_and_logs`

---

### 2. Cryptographic Sovereignty (CS-001 – CS-011)

Ensures cryptographic keys remain under organizational control.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| CS-001 | Sensitive data encrypted with provider-managed key (or key management not recorded) | critical |
| CS-002 | Sovereign/restricted data does not use HYOK | critical |
| CS-003 | Non-public data stored unencrypted | critical |
| CS-004 | Encryption keys stored outside approved jurisdiction (or location not recorded) | critical |
| CS-005 | No Hardware Security Module (HSM) deployed for key protection | high |
| CS-006 | HSM vendor has potential access to key material (backdoor risk) | critical |
| CS-007 | Key rotation policy not documented or rotation interval exceeds 365 days | high |
| CS-008 | Encryption keys held in escrow by a foreign entity — compelled disclosure risk | critical |
| CS-009 | Prohibited algorithm in use (or the prohibited-algorithm list is not configured) | critical |
| CS-010 | TLS version below minimum on regulated data connection | high |
| CS-011 | Dual control and split knowledge not enforced for key management operations | high |

**Key input fields:** `cloud_resources`, `hsm_configuration`, `key_management_policies`, `encryption_standards`, `encrypted_resources_in_transit`, `code_signing`

---

### 3. Infrastructure Sovereignty (IS-001 – IS-019)

Ensures physical and logical infrastructure remains under sovereign control.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| IS-001 | Component subject to (or not recorded as free of) foreign surveillance law, without mitigation | critical |
| IS-002 | Sovereign data on infrastructure with medium/high (or unrecorded) foreign access risk | critical |
| IS-003 | Single foreign provider concentration exceeds the limit (or the share, or the limit, is not recorded as a number) | high |
| IS-004 | Total foreign provider data processing concentration exceeds acceptable limit | high |
| IS-005 | Critical hardware from unapproved (or unrecorded) country without supply chain audit | high |
| IS-006 | Hardware with known backdoor vulnerability in use | critical |
| IS-007 | Sovereign/restricted data on non-sovereign (or unrecorded) infrastructure | critical |
| IS-008 | DNS resolver is under foreign jurisdiction — traffic metadata exposed | high |
| IS-009 | No documented and tested exit strategy from cloud providers | medium |
| IS-010 | Data not exportable in open formats — vendor lock-in risk | medium |
| IS-011 | No documented CLOUD Act response procedure with legal counsel and specific handling steps (FedRAMP, NIST SP 800-171C) | high |
| IS-012 | No documented FISA Section 702 response procedure with challenge mechanism and data owner notification (NIST SP 800-171C) | high |
| IS-013 | Vendor lock-in exit cost not assessed or not within acceptable threshold (EU Data Act Art. 5(6)) | medium |
| IS-014 | Firmware originates outside approved jurisdictions without a supply-chain audit | high |
| IS-015 | DNS provider is not located in an approved jurisdiction (or its location is not recorded) | high |
| IS-016 | CDN content is cached outside approved regions | high |
| IS-017 | One or more infrastructure components have no data classification recorded | medium |
| IS-018 | Proprietary API dependency with no documented migration mitigation | medium |
| IS-019 | Estimated migration/exit time not declared or exceeds the acceptable 90 days | medium |

**Key input fields:** `infrastructure_components`, `cloud_providers`, `hardware_components`, `network_infrastructure`, `concentration_limits`, `exit_strategy`, `surveillance_law_response`, `vendor_lock_in_assessment`

---

### 4. Software Sovereignty (SS-001 – SS-018)

Ensures software provenance, update control, and supply chain integrity.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| SS-001 | Software Bill of Materials (SBOM) not maintained or not in recognised format (SPDX/CycloneDX) | high |
| SS-002 | SBOM not updated within the last 30 days | medium |
| SS-003 | SBOM coverage insufficient (or not recorded) | medium |
| SS-004 | Critical software component from unapproved jurisdiction without audit | high |
| SS-005 | Vendor can push updates without approval | critical |
| SS-006 | Software sends telemetry to foreign vendor and cannot be disabled | high |
| SS-007 | Not all deployed artifacts are signed or signing keys not in approved jurisdiction | high |
| SS-008 | No private package registry in use — dependencies pulled from public internet | high |
| SS-009 | Dependency vulnerability scanning not enabled or last scan older than 7 days | high |
| SS-010 | Source code repository hosted outside approved jurisdiction | high |
| SS-011 | SBOM does not include transitive dependencies | medium |
| SS-012 | One or more update sources are outside approved jurisdictions (and not air-gapped) | high |
| SS-013 | One or more components have a forced update mechanism with no documented mitigation | high |
| SS-014 | Artifact integrity and hash validation are not verified on deployment | high |
| SS-015 | Dependency version pinning is not enforced | medium |
| SS-016 | One or more source code repositories lack adequate access controls | high |
| SS-017 | One or more critical OS/middleware components are neither source-available nor independently audited | high |
| SS-018 | One or more open source components have not had their license reviewed | medium |

**Key input fields:** `software_components`, `sbom`, `update_mechanisms`, `code_repositories`, `software_provenance`, `dependency_management`

---

### 5. Operational Sovereignty (OS-001 – OS-016)

Ensures personnel and operational procedures prevent unauthorized foreign access.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| OS-001 | Privileged personnel not currently vetted | critical |
| OS-002 | Privileged personnel located outside approved jurisdiction | high |
| OS-003 | Privileged access held by person with foreign government connection | critical |
| OS-004 | Vendor access to sensitive data is not monitored | critical |
| OS-005 | Vendor can access sensitive data without explicit approval | high |
| OS-006 | Support contract does not include right to refuse foreign government access | high |
| OS-007 | Privileged Access Management (PAM) solution not deployed or lacking credential vaulting/recording | high |
| OS-008 | No documented policy for handling foreign government data access requests | high |
| OS-009 | Remote operations not routed through in-jurisdiction VPN/jump host or accessible from unapproved countries | high |
| OS-010 | Privileged access not reviewed within 90 days | medium |
| OS-011 | Vendor access sessions are not logged | high |
| OS-012 | Vendor access to sensitive data is not just-in-time | medium |
| OS-013 | Foreign-headquartered vendor can access sovereign/restricted data without approval | critical |
| OS-014 | Support personnel outside approved jurisdictions with no data handling agreement | high |
| OS-015 | Support contract has no foreign government disclosure clause | high |
| OS-016 | Just-in-time privileged provisioning not enabled (standing privileges remain) | medium |

**Key input fields:** `personnel`, `vendor_access`, `support_contracts`, `privileged_access_management`, `foreign_access_requests`, `remote_operations`

---

### 6. Network Sovereignty (NS-001 – NS-011)

Ensures network routing, DNS, and traffic remain under sovereign control.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| NS-001 | DNS resolver not under organisational control — metadata exposed to third party | high |
| NS-002 | DNS resolver located outside approved jurisdiction (or location not recorded) | high |
| NS-003 | DNSSEC not enabled — DNS responses can be spoofed | medium |
| NS-004 | Public DNS resolvers (8.8.8.8, 1.1.1.1, etc.) not blocked — traffic metadata leaks | medium |
| NS-005 | RPKI/route origin validation not deployed — BGP hijacking risk | medium |
| NS-006 | Sensitive traffic transits foreign country without encryption | critical |
| NS-007 | Internet egress not routed through single controlled, inspected point | high |
| NS-008 | Internet egress point located outside approved jurisdiction (or location not recorded) | high |
| NS-009 | Network flow data not collected or retention less than 90 days | medium |
| NS-010 | No alerting configured for connections to foreign/unapproved network destinations | medium |
| NS-011 | Network segment handling regulated data located outside approved jurisdiction (or location not recorded) | critical |

**Key input fields:** `bgp_configuration`, `dns_configuration`, `internet_egress`, `traffic_routing`, `network_monitoring`, `network_segments`, `private_connectivity`

---

### 7. AI/ML Sovereignty (AI-001 – AI-016)

Ensures AI services and ML pipelines do not expose data to foreign control.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| AI-001 | Regulated data sent to foreign-controlled AI service | critical |
| AI-002 | Regulated data being used to train external AI model | critical |
| AI-003 | AI inference on regulated data occurring outside approved jurisdiction | high |
| AI-004 | ML training data leaves approved jurisdiction for training | critical |
| AI-005 | Model of foreign government origin deployed | critical |
| AI-006 | Foreign-origin (or unknown-origin) model deployed without backdoor/bias audit | high |
| AI-007 | No AI governance policy or approved services list documented | high |
| AI-008 | No controls in place to prevent use of unapproved AI tools (shadow AI risk) | high |
| AI-009 | AI bias and fairness audit not conducted, not current, or findings not documented (EU AI Act §4.2, GDPR Art. 22) | high |
| AI-010 | AI fairness controls not fully implemented — metrics, thresholds, disparate impact testing, or ongoing monitoring missing (EU AI Act §6) | high |
| AI-011 | AI provider retains regulated data beyond the session (or the retention period is not recorded as a number) | high |
| AI-012 | ML training infrastructure is not in an approved jurisdiction (or its location is not recorded) | high |
| AI-013 | Model weights not stored in an approved jurisdiction (or location not recorded) | high |
| AI-014 | No human oversight for automated decisions involving regulated data | high |
| AI-015 | AI outputs are not logged | medium |
| AI-016 | AI output logs are not stored in an approved jurisdiction | medium |

**Key input fields:** `ai_services`, `ml_training`, `ml_models`, `ai_governance`, `ai_output_controls`, `ai_bias_fairness`, `ai_fairness_controls`

---

### 8. Breach Notification Sovereignty (BN-001 – BN-010)

Ensures breach notification timelines, channels and evidence stay under sovereign control.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| BN-001 | Breach notification timeline exceeds 72 hours | critical |
| BN-002 | NIS2 early warning timeline exceeds 24 hours | high |
| BN-003 | Breach notification procedure not documented or not tested within required frequency | high |
| BN-004 | Supervisory authority contact is outside approved jurisdiction — breach notifications may route to foreign regulator | high |
| BN-005 | Breach notification channel routes through foreign-HQ tooling | high |
| BN-006 | No data processor-to-controller notification procedure (GDPR Art. 33(2)) — processors may not notify in time | medium |
| BN-007 | No breach register maintained (GDPR Art. 33(5) requires record of all breaches, including those not reported) | medium |
| BN-008 | Forensic evidence and incident artefacts stored outside approved jurisdiction | high |
| BN-009 | Breach notification communications are not encrypted — sensitive incident details exposed in transit | medium |
| BN-010 | No documented right to refuse or delay foreign law enforcement disclosure requests related to breach | high |

**Key input fields:** `breach_notification`, `approved_jurisdictions`

---

### 9. Geopolitical Event Triggers (GT-001 – GT-005)

Ensures geopolitical risk is tracked and that exit and response procedures exist.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| GT-001 | Geopolitical risk register not maintained, not reviewed within required frequency, or no designated sovereign risk owner | high |
| GT-002 | Geopolitical event trigger has no documented response procedure or no activation criteria | high |
| GT-003 | No data egress procedure or infrastructure withdrawal plan documented for country exit | high |
| GT-004 | Supply chain geopolitical risk not assessed — critical suppliers not mapped or no alternative suppliers identified | medium |
| GT-005 | No active process to monitor regulatory changes across approved jurisdictions | medium |

**Key input fields:** `geopolitical_risk`

---

### 10. DORA — Digital Operational Resilience (DORA-001 – DORA-013)

Checks the DORA (EU 2022/2554) obligations that bear on sovereignty: ICT risk management, incident reporting, resilience testing and third-party providers.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| DORA-001 | ICT risk management framework not documented or not reviewed within required frequency (DORA Art. 5.2) | critical |
| DORA-002 | ICT asset register not maintained or not reviewed within required frequency (DORA Art. 8) | high |
| DORA-003 | Recovery Time Objective (RTO) or Recovery Point Objective (RPO) not defined (DORA Art. 12) | critical |
| DORA-004 | Business continuity plan not documented or not tested within required frequency (DORA Art. 11) | critical |
| DORA-005 | Major incident classification criteria not defined (DORA Art. 18) | high |
| DORA-006 | Initial major incident notification timeline exceeds 4 hours or is unknown | critical |
| DORA-007 | Intermediate incident report timeline exceeds 72 hours or is unknown | high |
| DORA-008 | Annual digital operational resilience testing not conducted or overdue (DORA Art. 25) | high |
| DORA-009 | Threat-Led Penetration Test (TLPT) required but not conducted within required frequency (DORA Art. 26) | critical |
| DORA-010 | Critical ICT third-party provider register not maintained (DORA Art. 28) | high |
| DORA-011 | No documented exit strategy for critical ICT provider | high |
| DORA-012 | ICT provider contract does not meet DORA Art. 30 requirements | high |
| DORA-013 | Critical ICT provider handles a share of critical functions that exceeds (or cannot be verified against) the concentration threshold | high |

**Key input fields:** `dora`

---

### 11. Cyber Resilience (CR-001 – CR-011)

Ensures the organization can withstand and recover from an attack without leaving the approved jurisdiction.

| Control | Finding reported when the control fails | Severity |
|---------|-------------|----------|
| CR-001 | Critical systems lack active redundancy or failover has not been tested within required frequency (NIST SP 800-160 Vol.2, ISO 22301) | critical |
| CR-002 | Backup recovery not tested within required frequency, or tested recovery failed to meet RTO/RPO objectives (ISO 22301 §8.5) | critical |
| CR-003 | Backups are not immutable or are stored outside approved jurisdiction — ransomware and sovereignty risk (NIST CSF RC.RP, EU CRA Art. 13) | high |
| CR-004 | Red team / adversarial testing not conducted or overdue (NIST SP 800-160 Vol.2 §3.3, NCSC Cyber Resilience) | high |
| CR-005 | Incident response plan not documented, roles not assigned, or plan not tested within required frequency (NIST CSF RS.RP, ISO 22301 §8.4) | critical |
| CR-006 | Incident response plan does not include nation-state or advanced persistent threat (APT) scenarios (NIST SP 800-160 Vol.2) | high |
| CR-007 | Threat intelligence feeds not active or not integrated into SOC operations (NIST CSF DE.AE, ENISA Cyber Resilience) | high |
| CR-008 | Supply chain resilience assessment not current or critical suppliers lack identified alternatives (EU CRA Art. 13, NIST SP 800-160 Vol.2 §3.4) | high |
| CR-009 | Mean Time to Recover (MTTR) exceeds threshold or is not measured | high |
| CR-010 | Board or executive cyber resilience review overdue (NIST CSF GV.OC, EU CRA Art. 13, ISO 22301 §5.1) | medium |
| CR-011 | Cyber resilience training for staff not conducted within required frequency (NIST CSF GV.RR, ISO 22301 §7.2) | medium |

**Key input fields:** `cyber_resilience`, `approved_jurisdictions`

---

## OPA API Usage

`<opa-compliance-url>` below is the address of the compliance OPA service for your site (`opa_compliance_url`; port 8182 on a single-host container deployment, 8181 behind the `opa-compliance` service on OpenShift).

**Load policies into OPA:**

Use the loader, which reads the directory from `ansible/vars/framework_catalog.yml` (loader key `digital_sovereignty`):

```bash
ansible-playbook ansible/playbooks/load_opa_policies.yml \
  -e source=extra_vars -e frameworks_to_load=digital_sovereignty
```

The example files already wrap the data in `{"input": ...}`, so they are posted as they are.

**Run full assessment (the framework entrypoint):**
```bash
curl -X POST <opa-compliance-url>/v1/data/digital_sovereignty/main/compliance_report \
  -H 'Content-Type: application/json' \
  -d @examples/digital_sovereignty/compliant.json | jq .
```

**Check overall compliance only:**
```bash
curl -X POST <opa-compliance-url>/v1/data/digital_sovereignty/main/overall_compliant \
  -H 'Content-Type: application/json' \
  -d @examples/digital_sovereignty/compliant.json
```

**Check sovereignty level:**
```bash
curl -X POST <opa-compliance-url>/v1/data/digital_sovereignty/main/sovereignty_level \
  -H 'Content-Type: application/json' \
  -d @examples/digital_sovereignty/compliant.json
```

**Query a single domain:**
```bash
# Data residency only (the package root returns compliant, violations and report)
curl -X POST <opa-compliance-url>/v1/data/digital_sovereignty/data_residency \
  -H 'Content-Type: application/json' \
  -d @examples/digital_sovereignty/compliant.json
```

---

## Report Structure

`/v1/data/digital_sovereignty/main/report` returns the object below. `/v1/data/digital_sovereignty/main/compliance_report` returns the same object plus `framework_key`, `compliant`, `violations`, `violation_count`, `failed_controls` and `total_controls`; with no report it returns a fail-closed result (`compliant: false`), never an empty object.

```json
{
  "standard": "Digital Sovereignty Assessment",
  "overall_compliant": true,
  "sovereignty_level": "SOVEREIGN",
  "sovereignty_score": 100,
  "domains_passing": 11,
  "domains_total": 11,
  "domains": {
    "data_residency":                  { "compliant": true,  "details": { ... } },
    "cryptographic_sovereignty":       { "compliant": true,  "details": { ... } },
    "infrastructure_sovereignty":      { "compliant": true,  "details": { ... } },
    "software_sovereignty":            { "compliant": true,  "details": { ... } },
    "operational_sovereignty":         { "compliant": true,  "details": { ... } },
    "network_sovereignty":             { "compliant": true,  "details": { ... } },
    "ai_sovereignty":                  { "compliant": true,  "details": { ... } },
    "breach_notification_sovereignty": { "compliant": true,  "details": { ... } },
    "geopolitical_sovereignty":        { "compliant": true,  "details": { ... } },
    "dora_sovereignty":                { "compliant": true,  "details": { ... } },
    "cyber_resilience_sovereignty":    { "compliant": true,  "details": { ... } }
  },
  "violation_summary": {
    "total": 0,
    "critical": 0,
    "high": 0,
    "medium": 0
  },
  "applicable_frameworks": [ "ENISA European Digital Sovereignty", "..." ]
}
```

Each violation is an object with `domain`, `control`, `severity`, `description` and `remediation`.

---

## Ansible Integration

The shipped playbook is `ansible/playbooks/digital_sovereignty_assessment.yml`. It runs on the controller (`hosts: localhost`), takes the OPA address from `opa_compliance_url` in `ansible/vars/site_config.yml` (no literal URL), posts the input file to each selected domain package (`/v1/data/digital_sovereignty/<domain>`), prints the result, writes a JSON report and stores the result with a certification record through the `aac_store_results` role.

| Variable | Meaning | Default |
|---|---|---|
| `organization_name` | Name for the report header | `My Organization` |
| `domains_to_assess` | Domains to assess (list, or newline-separated survey text) | all 11 domains |
| `assessment_input_file` | JSON input file, relative to the project root | `examples/digital_sovereignty/compliant.json` |
| `fail_on_non_sovereign` | Fail the job when the level is `NON_SOVEREIGN` | `true` |

The input document is the collected evidence for the organization. Ansible gathers it with the facts and info modules of the collections for each source (cloud provider collections for resource regions, key management and network settings; the source-control, registry and identity collections for repositories, artifacts and personnel records), and it is assembled into the JSON shape described in [DIGITAL_SOVEREIGNTY_CONTROLS_REFERENCE.md](DIGITAL_SOVEREIGNTY_CONTROLS_REFERENCE.md).

---

## Example Data

Pre-built examples are in `examples/digital_sovereignty/`:

| File | Description |
|------|-------------|
| `compliant.json` | Australian government scenario, written to pass every domain |
| `partial_compliant.json` | A mix of passing and failing domains |
| `non_compliant.json` | Common failure scenarios — demonstrates violation detection |

Use these as templates for building organization-specific assessment inputs.

The examples carry fixed review and test dates, and several controls compare those dates with today, so results change as time passes. Evaluated with `opa eval` against the pinned policies on 2026-12-15:

| File | Level | Domains passing | Violations |
|------|-------|-----------------|------------|
| `compliant.json` | `NON_SOVEREIGN` | 5 of 11 | 11 (expired dates in the software, AI, geopolitical, DORA and cyber-resilience sections, and one evidence-missing finding, CS-001) |
| `partial_compliant.json` | `NON_SOVEREIGN` | 4 of 11 | 28 |
| `non_compliant.json` | `NON_SOVEREIGN` | 0 of 11 | 136 |

Refresh the dates (and add the missing section) before using `compliant.json` to show a passing result.

---

## Adding to AAP

`ansible/playbooks/seed_digital_sovereignty_workflow.yml` creates the AAP objects; it resolves the project, inventory, execution environment and credentials by name, not by id:
- **Job template:** `AAC - Digital Sovereignty Assessment` (playbook `ansible/playbooks/digital_sovereignty_assessment.yml`, survey enabled)
- **Workflow:** `AAC - Digital Sovereignty Workflow` (reload policies, run the assessment, store results)
- **OPA service:** `opa-compliance`
- **Policy endpoint:** `/v1/data/digital_sovereignty/main/compliance_report`
- **Credentials:** the vault credential for secrets and, for signed certification records, the CAA signing key credential the seeder creates
- **Execution environment definition:** `ansible/execution-environments/aac-sovereignty-ee/`
