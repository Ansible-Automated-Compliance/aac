# ServiceNow and the PQC path: CMDB join and change gate

**Version:** v1.5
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
| Change gate | `ansible/tasks/pqc_change_gate.yml` | First task of a PQC remediation play: reads the stored change record and stops unless it is for this host, of kind `pqc_change`, open and marked approved |
| Change record | `ansible/playbooks/patch_change_record.yml` (existing) | Now takes `kind: pqc_change` and a `summary`, so the PQC path opens and closes its record with the template the patch path already uses. New `action: approve` records who approved the change, read from the AAP workflow approval record |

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

Output: `reports/pqc_cmdb_join_<timestamp>.json` and `.csv` in the project checkout, the same
directory the PQC assessment writes to. The directory, the file names and the timestamp tag are
fixed: the playbook builds the two paths, checks them, and stops if a launch-time variable tried
to move them.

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
snow_instance_allowlist:
  - "<instance>.service-now.com"
snow_username: "{{ vault_snow_username }}"
snow_password: "{{ vault_snow_password }}"
```

The account needs read access to the CMDB class (the `itil` role reads `cmdb_ci` and its subclasses
by default). The join report needs no write role. The database password is
`compliance_db_password`, as for every report.

Two checks protect the ServiceNow password:

- `snow_instance` is checked before any request is sent. It must be a bare lower-case host name
  (no scheme, path, port, user, query or fragment) and an exact entry in `snow_instance_allowlist`
  in `ansible/vars/site_config.yml`. The operator lists their instance there. There is no wildcard
  for `service-now.com`, because anyone can own a tenant under that domain. The list is read from
  the file only; a variable of the same name passed at launch is ignored. When the file or the
  list is missing or empty, the job stops.
- The instance certificate is always verified. There is no variable that turns verification off.

The execution environment needs the certified `servicenow.itsm` collection; it is now listed in
`ansible/execution-environments/aac-compliance-ee/requirements.yml`, so the image must be rebuilt
before the report can run.

## The change gate

The PQC remediation waits on the change record the patch lifecycle already has
([patch remediation lifecycle](../patch_remediation_lifecycle.md), §10.2). There is no second
mechanism.

| Step | What runs | PQC-specific input |
|---|---|---|
| 1. Open | "AAC - Patch Change Record (open/close)" | `action: open`, `kind: pqc_change`, `target_hostname`, `severity`, `summary` (the host's quantum-vulnerable count and scan time, from the report). Writes the record to `helpdesk_tickets` and publishes its id as `patch_ticket_id` |
| 2. Approve | an AAP workflow approval node, then "AAC - Patch Change Record (open/close)" with `action: approve`, `kind: pqc_change`, `target_hostname` on its success edge | none from the caller. The step reads the approval from the controller and writes `phase = 'approved'`, `approved_by`, `approved_at` on the record |
| 3. Gate | `ansible/tasks/pqc_change_gate.yml`, included as the first task of the remediation play | `pqc_change_ref` (or the published `patch_ticket_id`) |
| 4. Close | the same template | `action: close`, `kind: pqc_change`, `outcome`. `rejected` leaves the finding open |

The gate reads the record where it is stored and decides from that. It does not take a verdict
from a variable, because a caller that could pass "approved" would be approving itself. The record
must be the given reference, for this host (`inventory_hostname`), of kind `pqc_change`, with
status `open` and phase `approved`. No such row, another host's record, another kind of change, a
closed or rejected record, or a record with no approval all stop the play before anything changes
on the host.

The gate reaches the database the way the evidence store does (`aac_store_results` and the report
playbooks): `pg_host`, `pg_port`, `pg_user`, `pg_db`, `pg_ssl_mode` and `pg_password` or
`compliance_db_password`. Before it connects, it compares every field that selects the data source
(host, port, database, user) with `ansible/vars/site_config.yml` when that file exists
(`scripts/check_site_db_target.py`) and stops if one differs or cannot be read from the file, so a
launch-time variable cannot point the gate at another database. The query names the table as
`public.helpdesk_tickets`.

**Known limit: no site configuration file on the platform.** `site_config.yml` is git-ignored and
absent from an AAP project checkout. With no file there is nothing to compare against, and the
gate trusts the job's own connection settings exactly as the evidence writers do. Those settings
must come from an AAP credential or the inventory, and **the job template that runs the
remediation must not prompt for variables on launch**.

Known limit, shared with every evidence reader and writer: the product has no read-only database
role (readers connect as `pg_user`, `postgres` unless the site sets another) and no setting for the
database server's certificate (`pg_ssl_mode` defaults to `prefer`, which encrypts when the server
offers it and does not authenticate the server). The gate uses those settings as they are. A site
that sets `pg_user` to a read-only role and `pg_ssl_mode` to `verify-full` gets both in the gate.

### Recording the approval

`patch_change_record.yml` with `action: approve` is the only writer of the approval marker (a test
keeps it so). It works for `patch_change` and `pqc_change`.

- **Not self-asserted.** No launch variable names the approver. The step reads the controller's own
  record and stops if a variable was passed in to stand in for what it reads.
- **Source `aap_workflow` (implemented).** The job runs as a workflow node after a workflow
  approval node.
  1. This job's identity is not taken from a variable. The job id is `JOB_ID` in the job
     environment (AWX `awx/main/tasks/jobs.py`, `env['JOB_ID']`). `GET /api/controller/v2/jobs/<id>/`
     must return that job with `status: running`, and the workflow job is the one the job's own
     record names, `summary_fields.source_workflow_job.id` (AWX `awx/api/serializers.py`,
     `UnifiedJobSerializer.get_summary_fields`). If `awx_job_id` or `awx_workflow_job_id` are
     present and disagree with the record, the step fails.
  2. `GET /api/controller/v2/workflow_jobs/<id>/workflow_nodes/` lists the nodes: `id`, `job`,
     `do_not_run`, `success_nodes`, `failure_nodes`, `always_nodes`, `summary_fields.job.type`
     (AWX `awx/api/serializers.py`, `WorkflowJobNodeSerializer`; `awx/api/urls/workflow_job.py`).
  3. `scripts/workflow_approval.py` walks back from this job's node through the parents that ran.
     On each path the first approval node met gates the job and must lead on by its success edge.
     Every path must meet one. An approval node on another branch does not count.
  4. `GET /api/controller/v2/workflow_approvals/<id>/` reads each gating approval: `status`
     (`successful` when approved, `failed` when denied), `timed_out`, `finished`,
     `summary_fields.approved_or_denied_by.username` (AWX `awx/main/models/workflow.py`,
     `WorkflowApproval.approve` / `deny`; `awx/api/urls/workflow_approval.py`).
  5. Only when every gating approval is approved does the step write `phase = 'approved'`,
     `approved_by` (the user names), `approved_at` (the latest `finished`), `approval_source`
     (`aap_workflow`), `approval_ref` and `approval_ids` (the workflow job and approval ids).
     Denied, timed out, pending, canceled or missing records nothing and fails the node.
- **Bound to the record the workflow opened.** The open step stores the workflow job
  (`workflow_job_id`) and the opening job (`opened_by_job_id`) on the record and publishes the
  record id as `patch_ticket_id`. Both are read the same way as in approve: `JOB_ID` of the job
  environment, then that job's own record on the controller. A supplied `awx_job_id` or
  `awx_workflow_job_id` that disagrees fails the open; a job no workflow owns stores no workflow.
  The approve step requires the numeric record id and updates only that record, and only if it is
  for this host and kind, still `open` and in phase `opened`, was opened by the same workflow job
  whose approval was read, and its opening job is a node of that workflow job. Nothing is chosen by
  "latest open record". No matching row fails the node.
- **The open node needs the token too.** Without the "AAP Token (extra_vars)" credential (or
  without a job environment or a usable controller address) the open step works exactly as before
  and stores neither value; a claimed `awx_workflow_job_id` is not stored. A record opened that
  way cannot be approved. To record approvals, attach the token credential to the open node as
  well as the approve node.
- **One approval, one record.** The same statement refuses an approval id that any other record
  already carries, and a unique index on (`approval_source`, `approval_ref`) backs it. An approval
  from another workflow job, or one already used, cannot be replayed onto a second record. A
  workflow therefore needs one approval node per change record.
- **Controller access.** GET only. The address is the job environment's (`CONTROLLER_HOST` /
  `AWX_HOST`), or `aap_url` when it equals `aap_url` in `site_config.yml`; it must be `https://`.
  The token is `aap_token` from the "AAP Token (extra_vars)" credential and its tasks are `no_log`.
  The certificate is verified unless `aac_validate_certs: false` is set in `site_config.yml`
  itself.
- **Source `orchestrator` (not implemented).** Declared and refused when selected, like the
  `servicenow` provider.
- **Columns.** `approved_by`, `approved_at`, `approval_source`, `approval_ref`, `approval_ids`, `workflow_job_id`, `opened_by_job_id` and the unique index are added to
  `helpdesk_tickets` by `ansible/files/patch_change_schema.sql` (`ADD COLUMN IF NOT EXISTS`, applied
  on every run of the playbook).

This step has not run as an AAP job. The API paths and field names were checked against AWX source
(`devel` branch), not against a running controller, and the `/api/controller/v2` prefix follows the
other playbooks in this repository.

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
selected, so a ServiceNow change request is not opened or polled by this release.

## What was run and what was tested on fixtures

| Item | Status |
|---|---|
| Join logic: matching, case, key order, ambiguity both ways, both one-sided lists, unknown lifecycle fields, CSV, CLI | Tested with pytest on constructed fixtures (`tests/fixtures/servicenow_cmdb_ci_server.json`, `tests/fixtures/pqc_compliance_results_rows.json`) |
| Change gate | Run in the test suite: `ansible-playbook` executes the task file on localhost against constructed change records, with a stand-in for the database module that applies the query's own host, kind and id arguments. Only an open, approved `pqc_change` record for the host lets the following task run; a caller-supplied verdict, or a launch-time variable named like the stored result, changes nothing; a database host or port other than the site's stops the gate before it connects |
| Report playbook | Run in the test suite on localhost with stand-ins for the ServiceNow and database modules that return the fixtures: one full run to the written report, and runs showing that an instance that is not in the site allowlist (including another `service-now.com` tenant), a missing or empty allowlist, a launch-time allowlist, and launch-time report paths stop the job before any request. The runs use a copy of the shipped files with their own site configuration. Also static tests and `ansible-playbook --syntax-check` with the real collections installed. Not run as an AAP job |
| CMDB read against a ServiceNow instance | Not run. The fixtures are constructed from the documented record shape, not captured from an instance |
| Read of stored PQC rows from PostgreSQL | Not run against a database |
| `patch_change_record.yml` with `kind: pqc_change`, `action: open` | Run in the test suite on localhost with the database stand-in and the constructed controller: the workflow job and opening job are stored from the controller's record; a disagreeing claim is refused; with no token, no job environment or an unreachable controller the record is opened as before with neither stored. Not run as an AAP job |
| `patch_change_record.yml`, `action: approve` | Run in the test suite on localhost against a constructed controller API (HTTPS on 127.0.0.1, self-signed) and the database stand-in: approved is recorded with the approver the controller names; denied, timed out, pending and canceled record nothing; launch variables naming an approver are ignored or stop the job; a self-signed controller is refused while verification is on; an approval from a different workflow job, a record opened by a different workflow, an approval already recorded on another record, `awx_*` variables that disagree with the controller, a job that is not running, and a record whose opening job is not a node of the approving workflow all record nothing. The node walk is tested in `tests/test_workflow_approval.py` on constructed node lists. **Not run as an AAP job, and not run against a real controller** |
| Gate after a real approval | Not run end to end: the gate is tested against constructed records in the state the approve step writes |
| Execution environment with `servicenow.itsm` | Not built |
