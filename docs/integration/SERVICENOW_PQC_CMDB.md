# ServiceNow and the PQC path: CMDB join and change gate

**Version:** v1.0
**Date:** 2026-12-07
**Authors:** Tim Coulter · Claude (Anthropic)

## The rule

**The CMDB supplies ownership and lifecycle. The cryptographic inventory always comes from AAC's
scan.**

A CMDB records who owns a server, which group supports it, which environment it is in and where it
is in its life. It does not record which SSH version a host runs, which key-exchange groups its TLS
listeners negotiate, or which algorithms sign its certificates. AAC scans the host with Ansible and
reads those directly (`ansible/playbooks/pqc_readiness_assessment.yml`,
[PQC Readiness](../frameworks/PQC_READINESS.md)). So the CMDB is never the source of the
cryptographic inventory, and the report keeps the two apart: every host has a `cmdb` block and a
`scan` block, and no field crosses from one to the other.

## What this adds

| Piece | File | Does |
|---|---|---|
| CMDB join report | `ansible/playbooks/pqc_cmdb_join_report.yml` | Reads one CMDB class, reads the latest stored PQC result per host, writes the joined report (JSON and CSV). Read-only on both sides |
| The join | `scripts/pqc_cmdb_join.py` | Pure Python, no network. Tested in `tests/test_pqc_cmdb_join.py` |
| Change gate | `ansible/tasks/pqc_change_gate.yml` | First task of a PQC remediation play: stops unless an approved change record was passed in |
| Change record | `ansible/playbooks/patch_change_record.yml` (existing) | Now takes `kind: pqc_change` and a `summary`, so the PQC path opens and closes its record with the template the patch path already uses |

No compliance decision is made here. Whether a host needs a waiver, a change or a hardware refresh
is policy, and policy lives in OPA and the Rego library.

## The report

For each scanned host:

| Block | Source | Fields |
|---|---|---|
| `scan` | `compliance_results`, `framework = 'pqc'`, newest row per host | `assets_total`, `assets_quantum_vulnerable`, `assets_pqc`, `violation_entries`, `compliance_percentage`, `compliant`, `evaluated_at`, `mlkem_available`, `openssl_version`, `crypto_policy`, `profile`, `route` (when the stored row carries one) |
| `cmdb` | ServiceNow, class `cmdb_ci_server` unless `pqc_cmdb_class` says otherwise | identity, ownership, lifecycle and descriptive fields, listed below |

Three more lists. Nothing is dropped and nothing is guessed:

| List | Meaning |
|---|---|
| `scan_only` | AAC scanned the host; the CMDB has no record for it |
| `cmdb_only` | The CMDB has the record; no PQC scan result is stored for it |
| `ambiguous` | Two or more CMDB records match one host, or one record matches two scanned hosts. Every candidate is listed and none is chosen |

A CMDB field with no value is written as `unknown`. It is never read as a status. The scan numbers
are `unknown` when the stored row does not carry them; they are never defaulted to zero.

Output: `reports/pqc_cmdb_join_<timestamp>.json` and `.csv` in the project checkout
(`pqc_cmdb_report_dir` to change it), the same directory the PQC assessment writes to.

### Matching

`pqc_cmdb_match_keys` is an ordered list from `fqdn`, `name`, `serial_number`, `short_name`
(default `[fqdn, name]`). Keys are tried in order, and the first key that finds any CMDB record for
a host settles that host. Comparison ignores case, surrounding space and one trailing dot.
`short_name` compares the first DNS label and is the key most likely to produce ambiguous matches.
`serial_number` matches only when the stored scan row carries a serial number; the serial is never
taken from the CMDB to make a match.

## CMDB fields read

All from the configuration item record (`cmdb_ci` and the class tables that extend it). The column
names are the ones the certified collection documents in the return value of
[`servicenow.itsm.configuration_item_info`](https://docs.ansible.com/ansible/latest/collections/servicenow/itsm/configuration_item_info_module.html)
(checked against collection 2.17.0). ServiceNow's own page
[Asset fields for enterprise assets](https://www.servicenow.com/docs/r/EdiPWhlSAqBiE0AMK4k9bQ/PFnsrf5FRIirJCdZXgF5rg)
(Yokohama) describes the labels marked with an asterisk.

| Group | Columns |
|---|---|
| Identity | `sys_id`, `name`, `fqdn`, `serial_number`*, `sys_class_name` |
| Ownership | `owned_by`*, `managed_by`*, `support_group`*, `assigned_to`, `environment` |
| Lifecycle | `install_status`, `operational_status`, `life_cycle_stage`, `life_cycle_stage_status`, `install_date`, `warranty_expiration`* |
| Descriptive | `model_id`*, `manufacturer`, `asset_tag` |

Values are read as display values (the owner's name, the status label), so status labels follow
the instance's own choice lists and language.

**Not read: end-of-life and retirement dates.** ServiceNow documents "Scheduled retirement" and
"Retired date" as labels on the asset record, but the page gives no column names, and no
documentation page was found that names an end-of-life column on the model record. Fields that
could not be confirmed are left out. To add them at a site, confirm the column names in that
instance's dictionary and extend `pqc_cmdb_fields` in the playbook and `CMDB_FIELDS` in the
script together; a test keeps the two lists equal.

## Credentials

The playbook uses the variables the existing ServiceNow playbook
(`ansible/playbooks/notify_servicenow_violations.yml`) uses: `snow_instance`, `snow_username`,
`snow_password`. Supply them from an AAP credential (a custom credential type that injects the three
as extra variables) or from the vault. In `site_config.yml`:

```yaml
snow_instance: "<instance>.service-now.com"
snow_username: "{{ vault_snow_username }}"
snow_password: "{{ vault_snow_password }}"
```

The account needs read access to the CMDB class (the `itil` role reads `cmdb_ci` and its subclasses
by default). The join report needs no write role. The instance certificate is verified unless
`snow_validate_certs: false` is set. The database password is `compliance_db_password`, as for
every report.

The execution environment needs the certified `servicenow.itsm` collection; it is now listed in
`ansible/execution-environments/aac-compliance-ee/requirements.yml`, so the image must be rebuilt
before the report can run.

## The change gate

The PQC remediation waits on the change record the patch lifecycle already has
([patch remediation lifecycle](../patch_remediation_lifecycle.md), §10.2). There is no second
mechanism.

| Step | What runs | PQC-specific input |
|---|---|---|
| 1. Open | "AAC - Patch Change Record (open/close)" | `action: open`, `kind: pqc_change`, `target_hostname`, `severity`, `summary` (the host's quantum-vulnerable count and scan time, from the report). Publishes `patch_ticket_id` |
| 2. Approve | AAP workflow approval node, or an Automation Orchestrator approval step, with a timeout | none. A denial or a timeout fails the node, and the remediation on its success edge never starts |
| 3. Gate | `ansible/tasks/pqc_change_gate.yml`, included as the first task of the remediation play | `pqc_change_verdict` (`approved` is the only value that passes) and the change reference (`pqc_change_ref`, or the published `patch_ticket_id`) |
| 4. Close | the same template | `action: close`, `kind: pqc_change`, `outcome`. `rejected` leaves the finding open |

The gate fails closed: `rejected`, `cancelled`, `timed_out`, `pending`, any other value, a missing
verdict or a missing reference all stop the play before anything changes on the host. A remediation
template launched on its own, outside the workflow, stops at the gate.

```yaml
- name: PQC remediation
  hosts: "{{ target_host }}"
  tasks:
    - name: Wait on the change record
      ansible.builtin.include_tasks: ../tasks/pqc_change_gate.yml
    # remediation tasks follow
```

`patch_change_record.yml` records the change in the product's own change table (provider `native`).
Its `servicenow` provider is a declared contract with no implementation and is still refused when
selected, so a ServiceNow change request is not opened or polled by this release. Where the approval
is given in ServiceNow, the orchestrator's approval step passes the verdict to the gate.

## What was run and what was tested on fixtures

| Item | Status |
|---|---|
| Join logic: matching, case, key order, ambiguity both ways, both one-sided lists, unknown lifecycle fields, CSV, CLI | Tested with pytest on constructed fixtures (`tests/fixtures/servicenow_cmdb_ci_server.json`, `tests/fixtures/pqc_compliance_results_rows.json`) |
| Change gate | Run: the task file is executed by `ansible-playbook` on localhost in the test suite for eleven verdict and reference combinations; only an approved change with a reference lets the following task run |
| Report playbook | Static tests (read-only modules, `no_log`, no secret on a command line, `become: false`) and `ansible-playbook --syntax-check` with the collection installed. Not run as a job |
| CMDB read against a ServiceNow instance | Not run. The fixtures are constructed from the documented record shape, not captured from an instance |
| Read of stored PQC rows from PostgreSQL | Not run against a database |
| `patch_change_record.yml` with `kind: pqc_change` | Static tests and syntax check. Not run as a job |
| Execution environment with `servicenow.itsm` | Not built |
