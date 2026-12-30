> [!NOTE]
> **Not re-verified (2026-12-15):** the AAP user-interface steps in "Detailed Setup" (menu names, where a schedule or survey is added) and the behaviour of a running controller or OPA service — they cannot be checked from this repository. Everything else was checked against the tree on that date.

# Ansible Automation Platform (AAP) + OPA Integration Guide
## CIS RHEL 9 Compliance Validation

**Last reviewed:** 2026-12-15

This guide explains how Ansible Automation Platform and Open Policy Agent (OPA) work together in AAC, using the CIS RHEL 9 assessment as the worked example. The same pattern applies to every other framework.

Earlier editions of this guide described an Ansible callback plugin (`opa_compliance.py`) that posted facts to an OPA installed on the controller. That plugin was never part of this repository. The integration that ships is the one below: a playbook, run as an AAP job template, calls the OPA REST API itself.

---

## 📋 Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Prerequisites](#prerequisites)
3. [Quick Start](#quick-start)
4. [Detailed Setup](#detailed-setup)
5. [Usage Examples](#usage-examples)
6. [Integration Patterns](#integration-patterns)
7. [Troubleshooting](#troubleshooting)

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────────┐
│                    ANSIBLE AUTOMATION PLATFORM (AAP)                      │
│  ┌─────────────────────────────────────────────────────────────────────┐ │
│  │  Job Templates  │  Playbooks  │  Inventories  │  Credentials        │ │
│  └─────────────────────────────────────────────────────────────────────┘ │
│                                   │                                        │
│                                   ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐ │
│  │        ASSESSMENT PLAYBOOK (ansible/playbooks/cis_rhel9_assessment.yml)│
│  │  • Scans the managed node with Ansible fact gathering                │ │
│  │    (tasks/collect_linux_compliance_facts.yml)                        │ │
│  │  • Maps the facts to the policy's input shape                        │ │
│  │    (tasks/cis_linux_build_opa_input.yml)                             │ │
│  │  • POSTs the input to OPA and refuses to continue without an answer  │ │
│  └─────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────┬───────────────────────────────────┘
                                       │
              POST /v1/data/cis_rhel9/main/compliance_report  {"input": …}
                                       │
                                       ▼
┌──────────────────────────────────────────────────────────────────────────┐
│          OPEN POLICY AGENT — the "security" service (opa-security)        │
│  ┌─────────────────────────────────────────────────────────────────────┐ │
│  │   CIS RHEL 9 Rego policies (policies/benchmarks/cis/rhel_9/)        │ │
│  │   packages cis_rhel9.initial_setup, .services, .network, .logging,  │ │
│  │   .auditd, .ssh, .pam, .file_permissions, … and cis_rhel9.main      │ │
│  └─────────────────────────────────────────────────────────────────────┘ │
│                                   │                                        │
│                                   ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐ │
│  │   compliance_report: compliant, total/passed/failed controls,       │ │
│  │   compliance_percentage, violations, sections_not_assessed          │ │
│  └─────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────┬───────────────────────────────────┘
                                       │
                         Compliance report JSON (the decision)
                                       │
                                       ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                       EVIDENCE, REPORTING & ACTIONS                       │
│  • Role aac_store_results writes one row to compliance_results           │
│  • Role aac_store_certification writes the signed audit artifact row     │
│    to compliance_certifications                                          │
│  • Grafana dashboards and the report playbooks read from PostgreSQL      │
│  • Remediation and ticketing are separate job templates                  │
└──────────────────────────────────────────────────────────────────────────┘
```

The division of labour is fixed: Ansible collects facts and stores results, OPA makes every compliance decision, PostgreSQL holds the evidence. The playbook never computes a score. See [CIS RHEL 9 data flow](../architecture/cis_rhel9_data_flow.md) for the stage-by-stage description.

### The three OPA services

AAC runs three OPA services, told apart by name:

| Service | Frameworks |
|---|---|
| `opa-security` | CIS benchmarks, NIST, STIGs |
| `opa-compliance` | ISO 27001, SOC 2, PCI-DSS, SOX, FISMA, GDPR and other regulatory frameworks |
| `opa-ot` | NERC-CIP, IEC 62443, AMI, AI governance |

On OpenShift each is a Service listening on 8181 (`ansible/vars/profiles/lab.yml`, `rhpds.yml`). On a single-host container deployment they bind host ports 8181, 8182 and 8183 (`ansible/vars/profiles/customer.yml`, role `aac_opa_containers`). Playbooks therefore never carry a literal OPA address: the URLs come from the environment profile (`opa_security_url`, `opa_compliance_url`, `opa_ot_url`), and `ansible/tasks/resolve_opa_url.yml` maps a framework key to the right one.

---

## Prerequisites

### Software Requirements

- **Ansible Automation Platform 2.6 or later** (2.7 is the reference; see [`install/SUPPORT_MATRIX.md`](../../install/SUPPORT_MATRIX.md))
- **Open Policy Agent 1.x** — the policies use `import rego.v1`
- **PostgreSQL** for the evidence tables (`compliance_results`, `compliance_certifications`)
- **RHEL 9** for the AAC host and the execution environment
- The **AAC Compliance EE** execution environment (`ansible/execution-environments/aac-compliance-ee/`)

### Access Requirements

- SSH access with privilege escalation to the managed RHEL 9 nodes (the assessment is read-only on the node)
- An AAP account that may create projects, credentials and job templates
- Network connectivity from the execution environment to the three OPA services and to PostgreSQL

---

## Quick Start

The supported install paths set all of this up for you; start at [`install/README.md`](../../install/README.md). The steps below are the OPA part of [`install/existing-aap/README.md`](../../install/existing-aap/README.md), shown here so that the moving parts are visible.

### 1. Deploy the OPA services

The role `aac_opa_containers` deploys `opa-security`, `opa-compliance` and `opa-ot` with podman. It is driven by `ansible/playbooks/deploy_opa_containers.yml` (job template **AAC - Deploy OPA Containers**).

### 2. Load the policies

`ansible/playbooks/load_opa_policies.yml` (job template **AAC - Load OPA Policies**) loads each framework from the `policies/` submodule into the service that owns it. By default it loads the tenant's enabled set; `source=all` loads every framework and is meant for lab and demo builds.

The same run pushes two data documents beside the policies:

| OPA data path | Source |
|---|---|
| `data.waivers` | `ansible/vars/waivers.yml` ([Waivers](../operations/WAIVERS.md)) |
| `data.golden.parameters.<platform>` | `policies/golden/parameters/<platform>/data.json`, one per platform, when the pinned library has them |

The golden parameters are the library's defaults. To use another value, send it in the assessment input as `input.parameters.<name>`; do not edit the library file or the OPA document. The policy applies the value and lists it in `parameter_exceptions` when it is looser than the default.

An OPA that has just been deployed holds no policies. Loading is a separate step.

### 3. Test the OPA services

```bash
# Health of the security service (use the URL from your profile)
curl -s "<opa-security-url>/health"

# Number of policy modules loaded
curl -s "<opa-security-url>/v1/policies" | jq '.result | length'

# Evaluate CIS RHEL 9 with no facts. The policy fails closed: every control is
# reported as failed and the report says why. An empty {} or an undefined result
# means the policies are not loaded.
curl -s -X POST "<opa-security-url>/v1/data/cis_rhel9/main/compliance_report" \
  -H "Content-Type: application/json" \
  -d '{"input": {}}' | jq '.result | {compliant, total_controls, failed_controls}'
```

`<opa-security-url>` is `opa_security_url` from your profile, for example `http://<opa-host>:8181` on a single-host deployment.

---

## Detailed Setup

### Step 1: Project, inventory and credentials

The seed playbooks look these objects up by name. The defaults are in `ansible/vars/site_config.yml.example`:

| Object | Default name | Variable |
|---|---|---|
| Project (this repository, with the `policies/` submodule) | `Compliance Automation` | `aap_project_name` |
| Inventory | `Compliance Infrastructure` | `aap_inventory_name` |
| Execution environment | `AAC Compliance EE` | `aap_ee_name` |
| Machine credential | `Compliance SSH Credential` | `aap_ssh_credential_name` |
| Vault credential | `Ansible Vault` | `aap_vault_credential_name` |

Secrets (for example `compliance_db_password`) come from the vault credential or from an AAP credential that injects them as extra variables (`secret_source` in the profile). They are never typed into a job template.

### Step 2: How the playbook reaches OPA

`cis_rhel9_assessment.yml` reads `opa_security_url` from the profile and posts to the gated report endpoint:

```yaml
- name: Query OPA — CIS RHEL 9 compliance report
  uri:
    url: "{{ opa_server_url }}/v1/data/{{ policy_package }}/main/compliance_report"
    method: POST
    body_format: json
    body:
      input: "{{ opa_input }}"
    return_content: yes
    status_code: 200
  register: opa_response
  delegate_to: localhost
```

A playbook that serves more than one framework sets `framework` and includes the resolver instead of naming a service:

```yaml
- name: Resolve OPA endpoint
  include_tasks: ../tasks/resolve_opa_url.yml   # reads `framework`, sets `opa_server_url`
```

`resolve_opa_url.yml` looks the key up in `opa_framework_map` and returns the matching entry of `opa_endpoints`. `ansible/playbooks/generic_framework_assessment.yml` is the reference user.

### Step 3: Fail closed

After the call the playbook asserts that OPA answered with status 200 and that the report states `total_controls`, `passed_controls` and `failed_controls` as numbers and `compliant` as a boolean. If not, the job fails. No answer from the policy engine means no assessment, never a clean one.

### Step 4: Create the AAP job template

- Playbook: `ansible/playbooks/cis_rhel9_assessment.yml`
- Inventory: your RHEL 9 hosts
- Execution environment: `AAC Compliance EE`
- Credentials: the machine credential and the vault credential
- Privilege escalation: enabled
- Survey or extra variables (validated by `ansible/tasks/cis_rhel9_profile_attest.yml`; an unknown value fails the job):

  ```yaml
  cis_rhel9_profile: level1_server        # level2_server, level1_workstation, level2_workstation
  cis_rhel9_attestations:                 # manual-review controls the operator attests to
    gpg_keys_reviewed: true
  ```

The template name matters, because other parts of the product find the template by name:

| Consumer | Name it looks for |
|---|---|
| EDA rulebooks in `extensions/eda/rulebooks/` | `CIS RHEL 9 Assessment` |
| `ansible/playbooks/seed_cis_compliance_workflow.yml`, `seed_inventory_groups.yml` | `CIS RHEL 9 Compliance Assessment` |
| `install/existing-aap/extended/` (config as code) creates | `AAC_CIS_RHEL9_Assessment` |

Use the name that the consumers you install expect. A rulebook that dispatches a name that does not exist does nothing and reports no error.

---

## Usage Examples

### Example 1: Scheduled Compliance Checks

`ansible/playbooks/seed_cis_compliance_workflow.yml` rebuilds a workflow named `Friday CIS Compliance - Full Assessment`:

```
┌─────────────────────────┐
│ Start the lab instances │──(failure)──► stop the instances
└───────────┬─────────────┘
            │ success (parallel)
            ▼
┌──────────────────────────────────────────────────────────┐
│ RHEL 9 │ Ubuntu 22.04 │ Windows 2022 │ Amazon Linux 2023 │
│ VyOS │ pfSense  — one assessment job template each        │
└───────────┬──────────────────────────────────────────────┘
            │ always, after all six finish
            ▼
┌─────────────────────────┐
│ Stop the lab instances  │
└─────────────────────────┘
```

Each assessment stores its own evidence row through `aac_store_results`. There is no separate "store results" node. Attach an AAP schedule to the workflow, or to a single assessment template, for recurring checks.

### Example 2: Collect once, evaluate many times

Two job templates created by `ansible/playbooks/seed_phase2_templates.yml` separate collection from evaluation:

- **AAC - Collect Facts** (`collect_all_facts.yml`) connects to the hosts and stores a fact snapshot in `compliance_facts`. It does not call OPA.
- **AAC - Evaluate Stored Facts** (`evaluate_stored_facts.yml`) reads the snapshots, evaluates them in OPA and stores results. It needs no connection to the hosts, so a policy update can be re-assessed at once.

### Example 3: Any other framework

`ansible/playbooks/generic_framework_assessment.yml` takes a `framework` key from `opa_framework_map` and an `assessment_input` JSON document, resolves the OPA service, and posts to `/v1/data/<path>/main/compliance_report`. `<path>` is the framework key unless `opa_framework_path` overrides it.

### Example 4: Query OPA Directly

```bash
# The gated report: this is what the playbook stores
curl -s -X POST "<opa-security-url>/v1/data/cis_rhel9/main/compliance_report" \
  -H "Content-Type: application/json" \
  -d @opa_input.json | jq '.result'

# Violations of one section (packages cis_rhel9.<section>)
curl -s -X POST "<opa-security-url>/v1/data/cis_rhel9/services/violations" \
  -H "Content-Type: application/json" \
  -d @opa_input.json | jq '.result[]'
```

`opa_input.json` must be wrapped as `{"input": { … }}`. The assessment job saves the input it sent as `reports/<host>_facts_<timestamp>.json` in the project directory; wrap that file to reproduce a result. Use the section endpoints for diagnosis only. Evidence is always the `main/compliance_report` result.

---

## Integration Patterns

### Pattern 1: Remediation

Assessment is read-only. Remediation is a separate, approved step with its own playbooks: `generate_remediation_playbook.yml` produces restore-to-baseline tasks and stores them, `apply_remediation.yml` applies a stored action to a host, and `remediation_report.yml` (**AAC - Remediation Report**) shows open items. Re-run the assessment afterwards to record closure.

### Pattern 2: ServiceNow Integration

`ansible/playbooks/notify_servicenow_violations.yml` creates ServiceNow incidents or change requests from stored violations. Run it after an assessment, as a workflow node or from an EDA rule. ServiceNow credentials belong in an AAP credential.

### Pattern 3: Evidence storage

Results are written only through the roles. No playbook carries inline SQL:

```yaml
- name: Store CIS RHEL 9 results to PostgreSQL
  include_role:
    name: aac_store_results
  vars:
    aac_result_framework:       "cis_rhel9"
    aac_result_policy_name:     "CIS RHEL 9"
    aac_result_total_controls:  "{{ total_controls | int }}"
    aac_result_passed_controls: "{{ passed_controls | int }}"
    aac_result_failed_controls: "{{ failed_controls | int }}"
    aac_result_compliance_pct:  "{{ compliance_score | float }}"
    aac_result_compliant:       "{{ is_compliant | bool }}"
    aac_result_violations:      "{{ violations }}"
    aac_result_opa_server:      "{{ opa_server_url }}"
```

Every value is taken from OPA's report. See [Database architecture](../architecture/DATABASE_ARCHITECTURE.md) for the tables and [`ansible/roles/README.md`](../../ansible/roles/README.md) for the roles.

### Pattern 4: Event-driven re-assessment

Event-Driven Ansible rulebooks launch the same job templates when a change is reported. See [EDA + OPA integration](EDA_OPA_INTEGRATION.md).

---

## Troubleshooting

### Issue: The job fails with "OPA did not return an evaluation"

**Cause**: the assertion in Step 3 fired. OPA was unreachable, or the report was incomplete.

**Solution**:
```bash
# From a host that can reach the service
curl -s "<opa-security-url>/health"
curl -s "<opa-security-url>/v1/policies" | jq '.result | length'
```

Check that the profile's `opa_security_url` is right for this environment and that the execution environment can reach it.

### Issue: OPA answers `{}` or an undefined result

**Cause**: the path resolves to nothing. Either the policies are not loaded, or the data path is not the framework key.

**Solution**: run **AAC - Load OPA Policies**, then query again. For a framework whose package path differs from its key, add the path to `opa_framework_path`.

### Issue: "Framework … is not in opa_framework_map"

**Cause**: the `framework` value is not a registered key.

**Solution**: use a key from `opa_framework_map` (`ansible/vars/site_config.yml.example` lists them). `resolve_opa_url.yml` fails when `framework` is empty.

### Issue: Sections reported as not assessed

**Cause**: the report lists `sections_not_assessed` when a section received none of its input facts. Its controls count as failed, not passed.

**Solution**: check that the job ran with privilege escalation and that fact collection completed on the host. Compare the saved `reports/<host>_facts_<timestamp>.json` with the section named.

### Issue: `compliance_db_password` is undefined

**Cause**: the job template has no credential that supplies the database password.

**Solution**: attach the vault credential (or the AAP credential that injects it) to the job template. Credentials are attached per template, not per project.

---

## Next Steps

1. Install with one of the paths in [`install/README.md`](../../install/README.md)
2. Run the CIS RHEL 9 assessment and confirm a row in `compliance_results`
3. Schedule the assessment or the workflow
4. Add event-driven re-assessment: [EDA + OPA integration](EDA_OPA_INTEGRATION.md)
5. Launch jobs from other systems: [AAP API + OPA integration](AAP_API_OPA_INTEGRATION.md)
6. Reports and dashboards: [Compliance reporting](../operations/COMPLIANCE_REPORTING.md)

---

## Additional Resources

- [CIS RHEL 9 Benchmark Documentation](https://www.cisecurity.org/benchmark/red_hat_linux)
- [Open Policy Agent Documentation](https://www.openpolicyagent.org/docs/latest/)
- [Ansible Automation Platform 2.6 Documentation](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.6)
- [How AAC relates to Ansible policy as code](ANSIBLE_POLICY_AS_CODE_vs_AAC.md)
