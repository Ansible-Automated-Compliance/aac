# CIS RHEL 9 Compliance Assessment - Quick Start Guide

**Last reviewed:** 2026-12-15

> [!NOTE]
> **Not re-verified (2026-12-15):** the live behaviour of Steps 2 to 5 (OPA health response, job output, report contents on a real host) — it needs a running OPA service, a database and a RHEL 9 target, none of which exist in this repository. Everything else was checked against the tree on that date.

This guide walks through running a CIS RHEL 9 compliance assessment using OPA and generating a compliance report.

## Prerequisites

- AAC installed by one of the supported paths (see [install/README.md](../../install/README.md)): AAP, the three OPA services and the PostgreSQL `compliance` database
- `ansible/vars/site_config.yml` and `ansible/vars/vault_secrets.yml` created from their `.example` files (the playbook reads `opa_security_url`, `pg_host` and `compliance_db_password` from them)
- The CIS RHEL 9 policies loaded into the `opa-security` service (`ansible/playbooks/load_opa_policies.yml`; `cis_rhel9` is in the catalog baseline, `ansible/vars/framework_catalog.yml`)
- Target RHEL 9 system reachable over SSH with privilege escalation (`become`)

## Architecture

```
AAP controller / execution environment
┌──────────────────────────────────────────────┐
│ AAP 2.6+ (2.7 is the reference)              │
│ opa-security    CIS, STIG, NIST 800-53       │
│ opa-compliance  ISO 27001, SOC 2, PCI DSS …  │
│ opa-ot          NERC CIP, IEC 62443, AMI …   │
│ PostgreSQL (compliance DB)                   │
└─────────────┬────────────────────────────────┘
              │ SSH
              v
        RHEL 9 Target System
```

The three OPA services are told apart by name. On OpenShift each listens on 8181 behind its own service; on a single-host container deployment they bind host ports 8181 (security), 8182 (compliance) and 8183 (OT). The playbook takes the address from `opa_security_url` in `ansible/vars/site_config.yml`, never from a literal URL.

## Files Used

1. **Inventory**: `ansible/inventory/rhel9_test.yml`
   - Placeholder test inventory: set `ansible_host` and `ansible_user` for your target

2. **Playbook**: `ansible/playbooks/cis_rhel9_assessment.yml`
   - Validates the profile and attestations (`ansible/tasks/cis_rhel9_profile_attest.yml`)
   - Gathers facts from the target system with the shared Linux collector (`ansible/tasks/collect_linux_compliance_facts.yml`)
   - Maps them to the policy input (`ansible/tasks/cis_linux_build_opa_input.yml`)
   - Sends the input to OPA at `/v1/data/cis_rhel9/main/compliance_report`
   - Writes the compliance report and stores the result through the `aac_store_results` role

3. **Policies**: `policies/benchmarks/cis/rhel_9/` (the `policies/` submodule)
   - CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0, 352 recommendations
   - Package `cis_rhel9`, entrypoint `data.cis_rhel9.main.compliance_report`

There is no runner script: the assessment runs as the AAP job template **CIS RHEL 9 Compliance Assessment** (referenced by `ansible/playbooks/seed_cis_compliance_workflow.yml`) or from the command line as shown below.

## Step-by-Step Instructions

### Step 1: Open a Shell in the Project Checkout

```bash
cd <path-to-aac-checkout>
git submodule update --init policies
```

### Step 2: Verify OPA is Running

```bash
# Single-host container deployment: check the OPA containers
podman ps | grep opa

# Check OPA health (use the value of opa_security_url for your site)
curl http://<opa-host>:8181/health

# Expected output: {}
```

### Step 3: Verify SSH Access to Target

```bash
# Test SSH connection to target RHEL 9 system
ssh <ssh-user>@<TARGET_RHEL9_IP> "hostname && cat /etc/redhat-release"

# Expected output:
# hostname of <TARGET_RHEL9_IP>
# Red Hat Enterprise Linux release 9.x
```

### Step 4: Run the Assessment

#### Option A: Using the AAP Job Template (Recommended)

Launch the job template **CIS RHEL 9 Compliance Assessment** against the inventory or group that holds the RHEL 9 hosts.

Survey / extra variables (validated before any fact is collected; an unknown value fails the job):

| Variable | Values |
|---|---|
| `cis_rhel9_profile` | `level1_server` (default), `level2_server`, `level1_workstation`, `level2_workstation` |
| `cis_rhel9_attestations` | `{<attestation name>: true}` or `{<name>: {attested: true, attested_by, attested_on, evidence_ref}}`; the names are the `input.attest.<name>` fields the policy reads. Without an attestation, a Manual recommendation fails as not attested |

#### Option B: Manual Execution

For a test host only. Assessments of real hosts run as AAP job templates (Option A).

```bash
# 1. Load the CIS RHEL 9 policies into the security OPA service
#    (reads ansible/vars/site_config.yml)
ansible-playbook ansible/playbooks/load_opa_policies.yml \
  -e source=extra_vars -e frameworks_to_load=cis_rhel9

# 2. Run the assessment (from the repository root, so ansible.cfg finds the roles)
ansible-playbook \
  -i ansible/inventory/rhel9_test.yml \
  ansible/playbooks/cis_rhel9_assessment.yml \
  -e cis_rhel9_profile=level1_server \
  -v
```

To try the policy without a target host, evaluate the library's sample facts (run inside `policies/`, needs the `opa` binary):

```bash
opa eval -d benchmarks/cis/rhel_9 -i examples/rhel9/facts.json -f pretty 'data.cis_rhel9.main.compliance_report'
```

### Step 5: Review the Results

Reports are saved in the `reports/` directory at the repository root (git-ignored, mode 0600):

```bash
# List generated reports
ls -lh reports/

# View the latest compliance report
LATEST_REPORT=$(ls -t reports/*_compliance_report_*.json | head -1)
cat $LATEST_REPORT | jq .

# View compliance summary
cat $LATEST_REPORT | jq '.compliance_summary'
```

The OPA input built for the host is saved beside it as `reports/<host>_facts_<timestamp>.json`.

## Understanding the Report

The compliance report contains:

### 1. Assessment Metadata
```json
{
  "assessment_metadata": {
    "hostname": "rhel9-test",
    "ip_address": "<TARGET_RHEL9_IP>",
    "assessment_time": "2026-12-15T13:30:00Z",
    "benchmark": "CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0",
    "policy_package": "cis_rhel9",
    "opa_server": "http://<opa-host>:8181",
    "controls_basis": "...",
    "profile": "level1_server",
    "attestations": []
  }
}
```

### 2. System Information
```json
{
  "system_info": {
    "distribution": "RedHat",
    "distribution_version": "9.3",
    "kernel": "5.14.0-362.8.1.el9_3.x86_64",
    "architecture": "x86_64"
  }
}
```

### 3. Compliance Summary

Every number comes from OPA's report, nothing is computed in the playbook. The counts below are what the library's sample facts (`policies/examples/rhel9/facts.json`) give at the pinned commit.

```json
{
  "compliance_summary": {
    "is_compliant": false,
    "total_controls": 352,
    "passed_controls": 327,
    "failed_controls": 25,
    "compliance_percentage": 92.898,
    "assessment_coverage_percentage": 100,
    "sections_not_assessed": []
  }
}
```

### 4. Violations List

Each violation starts with the recommendation id:

```json
{
  "violations": [
    "1.1.2.2.4: not met — /dev/shm must be mounted with the noexec option",
    ...
  ]
}
```

## Compliance Scoring

- **Total Controls**: the recommendations applicable to the selected profile, counted by the policy from its controls table (the benchmark has 352 in all)
- **Compliance Percentage**: `passed_controls / total_controls`, as reported by OPA
- **Fail closed**: a field the collector did not gather is reported as evidence missing and the control fails; a section that received none of its input is listed in `sections_not_assessed`; no answer from OPA stops the play (no result is stored)
- **Status**:
  - ✓ **COMPLIANT**: the policy's `compliant` is true (every recommendation in scope passed)
  - ✗ **NON-COMPLIANT**: anything else

## Viewing Results in Different Formats

### JSON (default)
```bash
cat reports/*_compliance_report_*.json | jq .
```

### Summary Only
```bash
cat reports/*_compliance_report_*.json | jq '.compliance_summary'
```

### Violations Only
```bash
cat reports/*_compliance_report_*.json | jq '.violations[]' | head -10
```

### Pretty Print
```bash
cat reports/*_compliance_report_*.json | jq -C . | less -R
```

## Storing Results in Database

The playbook stores every result itself, through the `aac_store_results` role: one row in `compliance_results` (framework `cis_rhel9`) and one Certifiable Audit Artifact row in `compliance_certifications`. There is no manual `INSERT`; the evidence table is append-only and hash-chained. The role refuses to store a row without the fingerprint of the policy set that decided it.

Table definitions: [DATABASE_ARCHITECTURE.md](../architecture/DATABASE_ARCHITECTURE.md). Reports and dashboards drawn from these rows: [COMPLIANCE_REPORTING.md](../operations/COMPLIANCE_REPORTING.md).

## Troubleshooting

### OPA Not Running
```bash
# Single-host container deployment: (re)deploy the three OPA containers
ansible-playbook ansible/playbooks/deploy_opa_containers.yml

# Verify
curl http://<opa-host>:8181/health
```

### SSH Connection Failed
```bash
# Test connection
ssh -v <ssh-user>@<TARGET_RHEL9_IP>

# Check SSH keys
ls -la ~/.ssh/

# Copy SSH key if needed
ssh-copy-id <ssh-user>@<TARGET_RHEL9_IP>
```

### Ansible Playbook Fails
```bash
# Run with increased verbosity
ansible-playbook \
  -i ansible/inventory/rhel9_test.yml \
  ansible/playbooks/cis_rhel9_assessment.yml \
  -vvv

# Test inventory
ansible -i ansible/inventory/rhel9_test.yml all -m ping
```

- "Refusing to continue: no answer from the policy engine means NO ASSESSMENT": OPA was unreachable at `opa_security_url`, or the `cis_rhel9` policies are not loaded.
- A failure in "Validate the CIS RHEL 9 profile and attestations": the profile or an attestation name is not one the policy defines.

### Policy Not Loading
```bash
# Check policy syntax
opa check policies/benchmarks/cis/rhel_9/

# Check OPA logs (single-host container deployment)
podman logs opa-security

# Reload the policies
ansible-playbook ansible/playbooks/load_opa_policies.yml \
  -e source=extra_vars -e frameworks_to_load=cis_rhel9
```

## Next Steps

1. **Remediation**: Address violations found in the report
2. **Re-assessment**: Run assessment again after remediation
3. **Continuous Monitoring**: Schedule regular assessments
4. **Reporting**: Share reports with stakeholders
5. **Trend Analysis**: Compare reports over time

## Additional Resources

- **CIS Benchmarks**: See `policies/benchmarks/cis/rhel_9/` and the sample in `policies/examples/rhel9/`
- **Data flow**: See [cis_rhel9_data_flow.md](../architecture/cis_rhel9_data_flow.md)
- **Documentation**: See `docs/` directory
- **Examples**: See `examples/` directory
- **Main README**: See `README.md`

## Support

AAC is a community open-source project. For issues or questions:
- Check documentation in `docs/`
- Review examples in `examples/`
- Check OPA logs (single-host container deployment): `podman logs opa-security` | `podman logs opa-compliance` | `podman logs opa-ot`
- Check Ansible output for error messages
