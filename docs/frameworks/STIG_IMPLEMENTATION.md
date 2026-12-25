# DISA STIG Implementation Guide

**Author:** Tim Coulter & Claude
**Date:** November 24, 2025
**Last reviewed:** 2026-12-15
**Repository:** ansible-automated-compliance/aac

---

## Overview

**DISA STIG (Security Technical Implementation Guide)** compliance policies for Department of Defense (DoD) and federal systems. Each module evaluates a subset of its STIG (see the measured table below). This guide covers the **operating system** STIG modules, with automated assessment via OPA and Ansible; the library also holds STIG modules for databases, network devices, web servers, Kubernetes and other products (`ls policies/benchmarks/stig`, and `policies/docs/FRAMEWORKS.md` for what each holds).

### What is STIG?

**STIG** = Security Technical Implementation Guide
- **Publisher:** Defense Information Systems Agency (DISA)
- **Mandatory For:** All DoD information systems
- **Use Cases:** Military systems, federal agencies, defense contractors, classified systems

---

## Supported Operating Systems

| OS | Rules the module evaluates | Framework key | Status |
|----|----------------------------|---------------|--------|
| **Windows Server 2025** | 94 | `stig_windows_server_2025` | Policy module; evaluated from supplied facts |
| **Windows Server 2022** | 103 | `stig_windows_server_2022` | Policy module; evaluated from supplied facts |
| **Windows Server 2019** | 104 | not a catalog key | Policy module in the library |
| **Windows Server 2016** | 103 | not a catalog key | Policy module in the library |
| **Windows 11** | 117 | `stig_windows_11` | Policy module; evaluated from supplied facts |
| **Windows 10** | none | none | SUNSET — retired by DISA; module removed from the library 2026-11-10 |
| **RHEL 9** | 445 | `stig_rhel9` | Assessed by `stig_linux_assessment.yml` (all rules of V2R10; library coverage label "partial", see below) |
| **RHEL 8** | 56 | `stig_rhel8` | Assessed by `stig_linux_assessment.yml` |
| **Oracle Linux 9** | 114 | `stig_oracle_linux_9` | Assessed by `stig_linux_assessment.yml` |
| **Oracle Linux 8** | 95 | `stig_oracle_linux_8` | Assessed by `stig_linux_assessment.yml` |
| **Amazon Linux 2023** | 23 | `stig_amazon_linux_2023` | Policy module; evaluated from supplied facts |
| **SLES 15** | 27 | `stig_sles_15` | Policy module; evaluated from supplied facts |
| **Ubuntu 22.04 LTS** | 22 | `stig_ubuntu_2204` | Policy module; evaluated from supplied facts |
| **Ubuntu 20.04 LTS** | none reported | none | SUNSET — module frozen for historical assessments (`SUNSET.md` in its directory); do not use for new ones |

Each number is the module's own `total_controls` on empty input. The figures for catalog keys are
re-measured in CI at the pinned library commit and published, with that commit, in
[FRAMEWORK_COVERAGE.md](../reference/FRAMEWORK_COVERAGE.md) (pin `847596d7` on 2026-12-15); Windows Server 2019 and 2016
are not catalog keys and were measured with `opa eval` at the same commit. Except for RHEL 9, a module is a subset of its STIG; a full DISA STIG for these
platforms has several hundred rules. Earlier versions of this table gave figures of
"~280+" to "~320+" per platform and a STIG release for each; neither was measured.

**RHEL 9:** the module holds all 445 rules of the V2R10 STIG. The library labels it "partial": 104 rules have run against facts from a real RHEL 9.6 host; the 341 added on 2026-11-22 are unit-tested, and most of their fact paths are not gathered by the shipped collector yet, so on a real host those rules report evidence missing (they never pass by default). The fact paths are listed in `policies/benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md`.

---

## STIG Severity Categories

DISA defines the three categories and their severities (high, medium, low). It does not set remediation deadlines; those come from the organisation and its authorizing official. The day counts below are example targets, not DISA requirements.

### CAT I - High Severity
- **Risk:** Immediate threat to system security
- **Examples:** Missing antivirus, disabled firewalls, unpatched critical vulnerabilities
- **Remediation:** Example target: 15 days

### CAT II - Medium Severity
- **Risk:** Significant security vulnerability
- **Examples:** Weak password policies, improper audit settings, insecure configurations
- **Remediation:** Example target: 30 days

### CAT III - Low Severity
- **Risk:** Lower-impact security issues
- **Examples:** Missing legal banners, suboptimal log sizes, minor config issues
- **Remediation:** Example target: 90 days

---

## Directory Structure

```
policies/benchmarks/stig/
├── windows_server_2022/
│   ├── registry_cc.rego                         # registry-based rules, by STIG id group
│   ├── registry_so.rego
│   ├── registry_other.rego
│   ├── stig_windows_server_2022_complete.rego   # Master orchestrator
│   ├── stig_windows_server_2022_main.rego       # package stig.windows_server_2022.main
│   └── stig_windows_server_2022_key_main.rego   # package stig_windows_server_2022.main (framework key)
│
├── windows_server_2025/  windows_server_2019/  windows_server_2016/  windows_11/
│   └── [same structure]
│
├── rhel_9/
│   ├── account_auth.rego  audit_logging.rego  configuration_management.rego
│   ├── file_permissions.rego  network.rego  pki_crypto.rego  services.rego
│   ├── software_integrity.rego  ssh_config.rego
│   ├── stig_rhel9_complete.rego     # roll-up
│   ├── stig_rhel_9_main.rego        # package stig.rhel_9.main
│   └── stig_rhel9_main.rego         # package stig_rhel9.main (framework key)
│
├── rhel_8/  oracle_linux_8/  oracle_linux_9/
│   └── [section modules, roll-up and main, as rhel_9]
│
├── ubuntu_20_04/
│   ├── stig_ubuntu_20_04_complete.rego
│   └── SUNSET.md
│
└── [other platforms: databases, network devices, web servers, Kubernetes, …]
```

Each platform directory has its unit tests in `tests/`.

---

## Quick Start

### 1. Load STIG Policies into OPA

The STIG modules are one catalog entry, loader key `stigs` (`ansible/vars/framework_catalog.yml`), loaded into the security OPA service. Run the job template **AAC - Load OPA Policies** with that key, or from the project checkout:

```bash
ansible-playbook ansible/playbooks/load_opa_policies.yml \
  -e source=extra_vars -e frameworks_to_load=stigs
```

The framework keys must be present in `opa_framework_map` and `opa_framework_path` in `ansible/vars/site_config.yml` (see `ansible/vars/site_config.yml.example`): the Linux STIG packages sit under `data.stig.<platform>`.

### 2. Test STIG Assessment

```bash
# Evaluate the library's RHEL 9 sample facts (run inside policies/, needs the opa binary)
opa eval -d benchmarks/stig/rhel_9 -i examples/stig_rhel9/facts.json -f pretty \
  'data.stig_rhel9.main.compliance_report'

# Query a running OPA (<opa-security-url> is opa_security_url for your site)
curl -s -X POST <opa-security-url>/v1/data/stig/rhel_9/main/compliance_report \
  -H 'Content-Type: application/json' \
  -d "{\"input\": $(cat examples/stig_rhel9/facts.json)}" | jq

# Windows Server 2022
curl -s -X POST <opa-security-url>/v1/data/stig/windows_server_2022/main/compliance_report \
  -H 'Content-Type: application/json' \
  -d '{"input": { ... }}' | jq
```

With empty input every module fails closed: every rule is reported Open, never passed.

---

## Example Output

### STIG Assessment Report

Shape of `compliance_report` from the RHEL 9 module (values from the library's sample facts, `policies/examples/stig_rhel9/facts.json`, lists shortened):

```json
{
  "framework_key": "stig_rhel9",
  "compliant": false,
  "compliance_percentage": 99,
  "facts_supplied": true,
  "total_controls": 445,
  "passed_controls": 439,
  "failed_controls": 6,
  "violation_count": 6,
  "rule_results": [
    { "rule": "RHEL-09-211050", "status": "Not_a_Finding" },
    { "rule": "RHEL-09-431010", "status": "Open" }
  ],
  "open_findings": [
    {
      "vuln_id": "V-258078",
      "stig_id": "RHEL-09-431010",
      "severity": "CAT I",
      "rule_title": "RHEL 9 must use a Linux Security Module configured to enforce limits on system services.",
      "status": "Open",
      "check_type": "machine",
      "detail": "RHEL-09-431010: check failed — getenforce must return Enforcing and /etc/selinux/config must set SELINUX=enforcing",
      "fix_text": "Set SELINUX=enforcing in /etc/selinux/config and run setenforce 1"
    }
  ],
  "violations": [ "..." ]
}
```

---

## Integration with AAP Workflow

### STIG Assessment Job Templates

**Linux (RHEL 8/9, Oracle Linux 8/9):** `ansible/playbooks/stig_linux_assessment.yml`, job template **AAC - STIG Linux Assessment (RHEL / Oracle Linux)**.
- Collects with the shared Linux collector (`ansible/tasks/collect_linux_compliance_facts.yml`) plus the STIG supplement (`ansible/tasks/collect_linux_stig_facts.yml`), maps with `ansible/tasks/stig_linux_build_opa_input.yml`, evaluates at `/v1/data/stig/<platform>/main/compliance_report` on the security OPA service, and stores the result with a certification record through `aac_store_results`.
- The platform is read from the host's distribution, or forced with `stig_framework` (`stig_rhel9`, `stig_rhel8`, `stig_oracle_linux_9`, `stig_oracle_linux_8`).
- Other survey variables: `stig_documented_suid_files`, `stig_ipv6_required`.
- Credentials: machine credential for the hosts, and the vault credential.

**Oracle Database 19c:** `ansible/playbooks/stig_oracle_database_19c_assessment.yml` (workflow seeded by `seed_oracle_stig_workflow.yml`).

**Windows and the other STIG keys:** no dedicated assessment playbook ships for these yet. The Windows modules read registry values, security policy and audit policy, which Ansible gathers with the `ansible.windows` collection (`win_reg_stat`, `win_powershell`, `win_shell`; the shipped CIS Windows playbooks use `ansible.windows.win_shell`). Supply the gathered facts as the input document to `ansible/playbooks/generic_framework_assessment.yml` with `framework` set to the key (for example `stig_windows_server_2022`).

---

## STIG Checklist (.CKL) Format

DoD assessors commonly ask for STIG results as a **Checklist (.CKL)** file for STIG Viewer.

AAC does not ship a `.CKL` writer at this commit. STIG results leave AAC in these formats:

| Format | How |
|---|---|
| MITRE HDF (Heimdall Data Format) | `ansible/playbooks/export_hdf.yml`, job template **AAC - Export to MITRE HDF** (`scripts/aac_hdf_export.py`) |
| OSCAL assessment results | `ansible/playbooks/export_oscal_assessment.yml` |
| SARIF | `ansible/playbooks/export_sarif_assessment.yml` |

Each open finding carries the `vuln_id`, `stig_id`, severity, status and detail a checklist entry needs (see the example output above). The export from stored results is faithful about failed rules; a complete pass/fail list needs the per-rule results (`rule_results`) of the assessment, as the header of `export_hdf.yml` explains.

### .CKL File Structure (for reference):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<CHECKLIST>
  <ASSET>
    <HOST_NAME>win-server-01</HOST_NAME>
    <HOST_IP>192.0.2.100</HOST_IP>
  </ASSET>
  <STIGS>
    <iSTIG>
      <STIG_INFO>
        <SI_DATA>
          <SID_NAME>title</SID_NAME>
          <SID_DATA>Windows Server 2022 STIG</SID_DATA>
        </SI_DATA>
      </STIG_INFO>
      <VULN>
        <STIG_DATA>
          <VULN_ATTRIBUTE>Vuln_Num</VULN_ATTRIBUTE>
          <ATTRIBUTE_DATA>V-254442</ATTRIBUTE_DATA>
        </STIG_DATA>
        <STATUS>Open</STATUS>
        <FINDING_DETAILS>DoD Root CA certificates not installed</FINDING_DETAILS>
      </VULN>
    </iSTIG>
  </STIGS>
</CHECKLIST>
```

---

## STIG vs CIS Comparison

| Aspect | STIG | CIS |
|--------|------|-----|
| **Authority** | DISA (DoD mandate) | Industry best practice |
| **Requirement** | Mandatory for DoD | Recommended |
| **Enforcement** | DoD IG audits | Voluntary |
| **Detail Level** | Very prescriptive | General guidance |
| **Severity** | CAT I/II/III | Level 1 / Level 2 profiles; Automated or Manual recommendations |
| **Checklists** | .CKL format expected by assessors | JSON/HTML reports |

**Both implemented in this repository!**

---

## Compliance Requirements by Use Case

### DoD Systems
- ✅ **STIG Mandatory**
- ✅ NIST 800-53 (via RMF)
- Optional: CIS Benchmarks

### Defense Contractors (DFARS)
- ✅ **STIG Recommended**
- ✅ NIST 800-171
- ✅ CMMC Level 2 (the 110 NIST SP 800-171 Rev 2 requirements)

### Federal Civilian Agencies
- Optional: STIG
- ✅ FISMA
- ✅ NIST 800-53

### Commercial/Enterprise
- Optional: STIG
- ✅ **CIS Benchmarks**
- ✅ SOC 2, PCI-DSS, ISO 27001

---

## Remediation Workflow

### 1. Run STIG Assessment

Launch the job template **AAC - STIG Linux Assessment (RHEL / Oracle Linux)** against the hosts (playbook `ansible/playbooks/stig_linux_assessment.yml`).

### 2. Review Open Findings
- CAT I findings first
- CAT II and CAT III findings by the deadlines your organisation and authorizing official set (the day counts above are example targets)

### 3. Create POAM (Plan of Action and Milestones)
The policy does not generate POA&M entries. Each open finding carries what an entry needs (`vuln_id`, `stig_id`, severity, `detail`, `fix_text`); the scheduled completion date and milestones are set by the organisation. An entry has this shape:

```json
{
  "vuln_id": "V-258078",
  "scheduled_completion_date": "YYYY-MM-DD",
  "milestones": [
    "Review finding and assess impact",
    "Develop remediation plan",
    "Test in non-production",
    "Implement remediation",
    "Validate compliance"
  ]
}
```

### 4. Implement Remediation

Example: Install DoD Root CA certificates

```powershell
# On Windows Server
Import-Certificate -FilePath "C:\Certs\DoD_Root_CA_2.cer" `
  -CertStoreLocation Cert:\LocalMachine\Root
```

### 5. Re-run Assessment

Launch the assessment job template again; the new result is stored beside the earlier one, which is the evidence of closure.

### 6. Generate Audit Evidence

Every run writes a row to `compliance_results` and a certification record to `compliance_certifications` through `aac_store_results`. Export with `export_hdf.yml`, `export_oscal_assessment.yml` or `export_sarif_assessment.yml` (see the checklist section above).

---

## Multi-Framework Assessment

Run STIG and CIS together for comprehensive coverage: put the STIG and CIS assessment job templates for the platform in one AAP workflow (for RHEL 9, `stig_linux_assessment.yml` and `cis_rhel9_assessment.yml`). Both use the same shared Linux collector, and both store to the same evidence table. The library also maps STIG rules to NIST SP 800-53 controls (`policies/crosswalk/stig_800_53/`), so a STIG result can be reported against 800-53.

**Benefits:**
- STIG satisfies DoD requirements
- CIS provides additional industry best practices
- Reports and dashboards read both results from the same database

---

## Additional Resources

### Official STIG Resources
- **DISA STIG Library:** https://public.cyber.mil/stigs/
- **STIG Viewer Tool:** https://public.cyber.mil/stigs/srg-stig-tools/
- **SCAP Compliance Checker:** https://public.cyber.mil/stigs/scap/

### Automation Tools
- **OPA (This Implementation):** Policy-as-Code STIG validation
- **SCAP Compliance Checker (SCC):** Official DISA tool
- **OpenSCAP:** Open-source SCAP scanner; AAC runs it and ingests its results through the `aac_oscap_scan` and `aac_oscap_ingest` roles

### Related Standards
- **NIST 800-53:** Security controls (maps to STIG)
- **NIST 800-171:** CUI protection (contractor requirement)
- **RMF:** Risk Management Framework (includes STIG)

---

## Troubleshooting

### Issue: OPA policy not loading

**Error:** `rego_parse_error`

**Solution:**
```bash
# Validate policy syntax
opa check policies/benchmarks/stig/windows_server_2022/

# Fix any syntax errors
```

### Issue: Missing input data

**Symptom:** rules reported Open with "evidence missing" in the detail

**Solution:** Ensure fact collection includes all required fields (for Linux, the paths in `policies/benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md`). For example, on Windows:
```yaml
# In playbook
- name: Collect password policy
  win_shell: |
    Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
  register: password_policy
```

---

## Next Steps

1. **Load STIG policies into OPA** (loader key `stigs`)
2. **Run test assessment**
3. **Review findings**
4. **Create AAP workflow**
5. **Schedule recurring assessments**
6. **Export audit evidence** (HDF, OSCAL, SARIF)

---

**Status:** see the measured table under "Supported Operating Systems" and the library's coverage labels in `policies/COVERAGE.md`.

**Last Updated:** November 24, 2025
