> [!NOTE]
> **Not re-verified (2026-12-15):** the answers under *Scale and Performance* and the server counts under *What infrastructure do I need?* — no scale test is recorded in this repository, so capacity depends on the size of the AAP installation, the OPA replicas and the database host. Everything else was checked against the tree on that date.

# Frequently Asked Questions - CIS Compliance Validation System

**Authors:** Tim Coulter & Claude
**Date:** October 15, 2025
**Last reviewed:** 2026-12-15

Placeholders used below: `<controller-host>` is the AAP gateway and `<opa-host>` the host that runs the OPA containers.

## Storage and Retention

### Q: Do we have the ability to store the results from gather_facts for up to 1 month?

**A: Yes.**

Facts and results are stored in PostgreSQL. The schema is created by the `aac_compliance_db` role (`ansible/roles/aac_compliance_db/tasks/schema.yml`) and described in [DATABASE_ARCHITECTURE.md](../architecture/DATABASE_ARCHITECTURE.md) and [DATABASE_DICTIONARY.md](DATABASE_DICTIONARY.md).

#### Storage Features:
- **Fact snapshots:** `host_facts` and `compliance_facts` (JSONB), one row per collection
- **Results:** `compliance_results`, one row per host, framework and evaluation, written only by the `aac_store_results` role and protected by an append-only trigger ([EVIDENCE_IMMUTABILITY.md](../EVIDENCE_IMMUTABILITY.md))
- **Indexing:** by host, framework and timestamp, plus GIN indexes on the fact JSONB
- **Retention:** the decided rule is that fact snapshots stay in the database for 13 months and then move to nearline storage. It is not implemented yet: there is no retention job and the fact tables are not partitioned or compressed, so rows stay until an operator removes them (DATABASE_ARCHITECTURE.md §7)

#### What You Can Do:

1. **Query Historical Facts:**
   ```sql
   -- Get all fact snapshots for a host from the last 30 days
   SELECT *
   FROM compliance_facts
   WHERE hostname = 'server-123'
     AND collected_at > NOW() - INTERVAL '30 days'
   ORDER BY collected_at DESC;
   ```

2. **Compare Over Time:**
   ```sql
   -- See how one fact changed for a host
   SELECT
       DATE(collected_at) AS date,
       facts->'host_grub_facts' AS grub_facts
   FROM compliance_facts
   WHERE hostname = 'server-123'
     AND collected_at > NOW() - INTERVAL '30 days'
   ORDER BY date;
   ```
   The keys inside `facts` depend on the collector that produced the snapshot.

3. **Detect Drift:**
   `ansible/playbooks/detect_fact_drift.yml` compares the two most recent snapshots of each host and stores the differences in `fact_changes`; `compare_to_baseline.yml` compares the latest snapshot with an approved baseline set by `set_baseline.yml`.

4. **Trend Analysis:**
   ```sql
   -- Show compliance trend for last month
   SELECT
       DATE(evaluation_timestamp) AS date,
       AVG(compliance_percentage) AS compliance_pct
   FROM compliance_results
   WHERE hostname = 'server-123'
     AND evaluation_timestamp > NOW() - INTERVAL '30 days'
   GROUP BY DATE(evaluation_timestamp)
   ORDER BY date;
   ```

#### Storage Capacity:

Size depends on the number of hosts, how often facts are collected and how large each snapshot is; this repository records no measured figures. Plan from a sample: collect one host, read the row size with `pg_column_size(facts)`, and multiply by hosts and collections per retention period.

## Scale and Performance

### Q: Can this really handle 100,000 nodes?

**A:** The design scales with the platform underneath it, and no 100,000-node test is recorded in this repository.

| Component | How it scales |
|-----------|---------------|
| Fact collection | AAP execution nodes and automation mesh; job slicing and forks in the job template |
| Stored-facts evaluation | `evaluate_stored_facts.yml` evaluates snapshots from the database, so evaluation does not need a connection to the hosts |
| OPA | Three services by domain; each can run several replicas behind HAProxy through the `replicas` setting of `ansible/roles/aac_opa_containers` |
| Database | A single PostgreSQL instance as shipped; sizing and high availability are the operator's choice |

### Q: How do we collect facts from 100,000 nodes efficiently?

**A:** Using the scaling features of AAP:

1. **Execution nodes and mesh:**
   - Place execution nodes close to the managed hosts
   - Use instance groups to spread jobs across them

2. **Batch Processing:**
   - Job slicing on the job template splits one inventory across several jobs
   - Forks control how many hosts one job works on at a time

3. **Store, then evaluate:**
   - `aac_gather_facts.yml` stores the facts; `evaluate_stored_facts.yml` evaluates them later, against any framework, without returning to the host

4. **Rate Limiting:**
   - Schedule collection in windows so that target hosts and the database are not all busy at once

## Coverage and Features

### Q: What's our current CIS coverage?

**A:** The CIS RHEL 9 policy implements CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0 and evaluates 352 recommendations (measured; see [FRAMEWORK_COVERAGE.md](FRAMEWORK_COVERAGE.md), which is generated from the policy library and lists every framework key). The number in a given report is the recommendations applicable to the selected profile (`level1_server`, `level2_server`, `level1_workstation`, `level2_workstation`).

Facts for the assessment are collected by `ansible/tasks/collect_linux_compliance_facts.yml` (used by `ansible/playbooks/cis_rhel9_assessment.yml`). The `aac.host_facts` collection also ships fact-gathering roles by area:

| Role (`collections/ansible_collections/aac/host_facts/roles/`) | Area |
|------|------|
| `gather_grub_security` | Boot loader |
| `gather_firewalld_detailed` | Firewall |
| `gather_auditd_facts` | Audit daemon |
| `gather_ssh_config` | SSH server |
| `gather_pam_config` | PAM and password policy |
| `gather_user_security` | Users and groups |
| `gather_filesystem_config` | Partitions and mount options |
| `gather_logging_config` | rsyslog and journald |
| `gather_file_permissions` | Critical file permissions |
| `gather_service_config` | Services |
| `gather_network_config` | Network parameters |

A recommendation whose fact was not collected is reported as `evidence missing` and counts as a failure; it is never passed silently.

### Q: How does this compare to Ansible Lockdown?

**A:** We're complementary, not competitive:

| Feature | AAC | Ansible Lockdown |
|---------|-------------------|------------------|
| **Purpose** | Assessment, evidence and history | Remediation + Hardening |
| **Approach** | Fact gathering + OPA policy decision | Direct system modification |
| **Risk** | Assessment is read-only | Modifies systems |
| **Multi-Framework** | Yes (CIS, STIG, NIST, PCI DSS, SOC 2 and the rest of the catalogue) | CIS and STIG baselines, one role per baseline |
| **Historical Tracking** | Yes (results stored in PostgreSQL) | No |
| **Best For** | Assessment, verification, monitoring | Initial hardening |

**Recommended Workflow:**
1. Assess with AAC (baseline)
2. Remediate with Ansible Lockdown or with an approved AAC remediation job
3. Verify with AAC (post-remediation check)
4. Monitor continuously with AAC (detect drift)

`ansible/playbooks/ansible_lockdown_audit.yml` also ingests the goss audit results that Ansible Lockdown produces and stores them in `compliance_results`.

## Remediation

### Q: Can this fix issues automatically?

**A: Yes, as a separate, approved step.** Assessment is read-only; remediation runs only when an operator launches it.

**Assessment:**
- Collect facts
- Identify violations
- Generate reports with remediation guidance

**Remediation:**
- `generate_remediation_playbook.yml` builds restore-to-baseline tasks for a host from the difference between its approved baseline and its latest snapshot, and stores them in `remediation_actions`
- `apply_remediation.yml` applies them, with safety gates:
  - **Dry-run mode:** `dry_run=true` prints what would change and changes nothing
  - **Check mode:** the generated tasks can be run with `--check`
  - **Verification:** facts are collected again afterwards and compared with the baseline
- Patch remediation follows the lifecycle in [patch_remediation_lifecycle.md](../patch_remediation_lifecycle.md)

### Q: Can I use Ansible Lockdown with this?

**A: Absolutely!** Recommended hybrid approach, as an AAP workflow:

1. Job template "CIS RHEL 9 Assessment" (`cis_rhel9_assessment.yml`) — assess
2. Your Ansible Lockdown job template (for example the `RHEL9-CIS` role) — remediate
3. "CIS RHEL 9 Assessment" again — verify
4. Compare the two results:
   ```sql
   SELECT evaluation_timestamp, passed_controls, failed_controls, compliance_percentage
   FROM compliance_results
   WHERE hostname = 'server-123' AND framework = 'cis_rhel9'
   ORDER BY evaluation_timestamp DESC
   LIMIT 2;
   ```

## Reporting

### Q: What reports are generated?

**A:** Reports are produced by job templates from the stored results; see [COMPLIANCE_REPORTING.md](../operations/COMPLIANCE_REPORTING.md).

1. **Compliance report from the database** — `generate_compliance_report_from_db.yml`, `cis_benchmark_report.yml`
2. **Findings workbook** — `compliance_findings_workbook.yml` (one row per finding, for review and tracking)
3. **Trend and drift** — `compliance_trending_report.yml`, `drift_report.yml`
4. **Remediation and closure** — `remediation_report.yml`, `compliance_closure_report.yml`
5. **Framework-specific PDF reports** — `nerc_cip_pdf_report.yml`, `ds_pdf_report.yml`
6. **Machine-readable exports** — `export_oscal_assessment.yml` (OSCAL), `export_sarif_assessment.yml` (SARIF), `export_hdf.yml` (HDF)
7. **Dashboards** — the Grafana dashboards in `grafana/dashboards/`, deployed by `deploy_grafana_dashboard.yml`

### Q: Can I customize reports?

**A: Yes.** The HTML reports are Jinja2 templates in `ansible/templates/` (for example `compliance_report.j2`, `cis_benchmark_report.html.j2`, `consolidated_compliance_report.html.j2`). Copy a template, change it, and point the report playbook at your copy. The data behind every report is in PostgreSQL, so a custom report can also query it directly with the read-only `compliance_reader` role.

## Integration

### Q: Can this integrate with other tools?

**A: Yes**, multiple integration points:

1. **OPA Policy API:**
   ```bash
   curl -X POST http://<opa-host>:8181/v1/data/cis_rhel9/main/compliance_report \
        -H "Content-Type: application/json" \
        -d '{"input": {...facts...}}'
   ```
   Port 8181 is the security service on a single-host container deployment. Playbooks never carry a literal OPA URL: they set `framework` and include `ansible/tasks/resolve_opa_url.yml`.

2. **Database Queries:**
   ```sql
   -- Read-only SQL access for custom analysis (role compliance_reader)
   SELECT * FROM compliance_results WHERE ...
   ```

3. **Event-Driven Ansible:**
   - The rulebooks in `extensions/eda/rulebooks/` receive webhooks and file or system events and launch assessment job templates

4. **Results from other tools:**
   - `ingest_scanner_findings.yml`, `openscap_assess.yml`, `hdf_ingest.yml`, `kubescape_assess.yml` and `trivy_assess_artifact.yml` bring results from integrated products into the same evidence store

5. **SIEM and monitoring:**
   - SARIF, OSCAL and HDF exports; `notify_nagios_compliance.yml`; `deploy_prometheus_exporter.yml`

6. **Ticketing Systems:**
   - `notify_servicenow_violations.yml`, `close_helpdesk_ticket.yml`

7. **AI tooling:**
   - The OPA-governed MCP server; see [AAP_MCP_CAPABILITIES.md](AAP_MCP_CAPABILITIES.md)

More integrations are listed in [`integrations/README.md`](../../integrations/README.md).

## Multi-Framework Support

### Q: Can I validate against multiple frameworks simultaneously?

**A: Yes!** That's a key advantage:

**Collect Facts Once:** the job template "AAC - Gather Facts (All Systems)" (`aac_gather_facts.yml`) stores a fact snapshot per host.

**Validate Against Multiple Frameworks:** the job template "AAC - Evaluate Stored Facts" (`evaluate_stored_facts.yml`) evaluates the stored snapshots against one policy or all of them, without connecting to the hosts again. `generic_framework_assessment.yml` assesses any framework key in the catalogue (`ansible/vars/framework_catalog.yml`).

To evaluate policy files directly during development:
```bash
# CIS RHEL 9
opa eval -d policies/benchmarks/cis/rhel_9 --input input.json 'data.cis_rhel9.main.compliance_report'

# NIST SP 800-53
opa eval -d policies/frameworks/federal/nist --input input.json 'data.nist_800_53.main.compliance_report'

# PCI DSS
opa eval -d policies/frameworks/financial/pci_dss --input input.json 'data.pci_dss.main.compliance_report'

# SOC 2
opa eval -d policies/frameworks/management/soc2 --input input.json 'data.soc2.main.compliance_report'

# Corporate policies
ls policies/frameworks/management/corporate
```

**Storage:** each evaluation writes its own row in `compliance_results`, with the framework key in the `framework` column, so one snapshot produces one result row per framework it is evaluated against.

## Getting Started

### Q: How do I start using this for my environment?

**A:** Quick start guide:

1. **Clone Repository:**
   ```bash
   git clone --recurse-submodules https://github.com/Ansible-Automated-Compliance/aac.git
   cd aac
   ```

2. **Choose an install path:** [`install/README.md`](../../install/README.md) lists them; `install/standard/` is the canonical, profile-driven path and `install/existing-aap/` adds AAC to an AAP you already run.

3. **Review the building blocks:**
   ```bash
   ls ansible/roles/                                           # shared roles, see ansible/roles/README.md
   ls collections/ansible_collections/aac/host_facts/roles/    # fact-gathering roles
   ```

4. **Add your hosts to an AAP inventory** and attach a machine credential.

5. **Launch the assessment job template** ("CIS RHEL 9 Assessment") from the AAP UI or API. Assessments run as job templates, not as `ansible-playbook` from a shell.

6. **Review the result:**
   ```sql
   SELECT hostname, framework, compliance_percentage, failed_controls, evaluation_timestamp
   FROM compliance_results
   ORDER BY evaluation_timestamp DESC
   LIMIT 10;
   ```

7. **Verify the install** with the job template that runs `ansible/playbooks/verify_install.yml`.

### Q: What infrastructure do I need?

**A:** Depends on scale:

**Small (1-100 nodes):**
- 1 AAP instance
- PostgreSQL database (single instance)
- The three OPA containers on one host
- `scripts/check_requirements.sh` checks the controller host: it fails below 4 vCPUs, 8 GB RAM or 40 GB free disk

**Medium (100-10,000 nodes):**
- AAP with execution nodes
- PostgreSQL with a replica
- OPA replicas behind HAProxy (`replicas` in `aac_opa_containers`)

**Large (10,000-100,000 nodes):**
- AAP with automation mesh and several instance groups
- A PostgreSQL deployment sized and made highly available by the operator
- More OPA replicas per service

## Next Steps

### Q: What's the immediate priority?

**A:** Planned work is tracked in the roadmap section of [`README.md`](../../README.md) and in `CHANGELOG.md` under *Unreleased*. For CIS, the measured state per framework is [FRAMEWORK_COVERAGE.md](FRAMEWORK_COVERAGE.md), and the known gaps are listed in `ansible/vars/framework_coverage_known_gaps.yml`.

### Q: Where can I learn more?

**A:** Documentation:

- [`README.md`](../../README.md) - Project overview
- [`docs/README.md`](../README.md) - Index of the documentation
- [cis_rhel9_data_flow.md](../architecture/cis_rhel9_data_flow.md) - How a CIS RHEL 9 assessment flows from facts to evidence
- [DATABASE_ARCHITECTURE.md](../architecture/DATABASE_ARCHITECTURE.md) - The data model
- [FRAMEWORK_COVERAGE.md](FRAMEWORK_COVERAGE.md) - Measured coverage per framework
- [`ansible/roles/README.md`](../../ansible/roles/README.md) - Role guide
- `collections/ansible_collections/aac/host_facts/roles/*/README.md` - Individual collector role docs

**Contact:**
- GitHub Issues: https://github.com/Ansible-Automated-Compliance/aac/issues
- Project Repository: https://github.com/Ansible-Automated-Compliance/aac

AAC is a community open-source project. It is not a Red Hat product and is not supported by Red Hat.

## Common Issues

### Q: What if fact collection fails on some nodes?

**A:** A host that cannot be reached fails in the job and the other hosts continue, as in any Ansible run. What matters for compliance is that a missing fact is never read as a pass:

1. **Fail closed:** a recommendation whose fact was not collected is reported as `evidence missing` and counts as a failure. A missing or empty report fails the job instead of storing an empty result.

2. **See what was missing:** the CIS RHEL 9 report lists `missing_inputs`, `sections_not_assessed` and `assessment_coverage_percentage`.

3. **Monitoring:**
   - `aac_assert_fresh_results.yml` fails when stored results are older than expected
   - `aac_daily_health_check.yml` checks the services when it is scheduled

4. **Find hosts without a recent result:**
   ```sql
   SELECT hostname, MAX(evaluation_timestamp) AS last_result
   FROM compliance_results
   GROUP BY hostname
   HAVING MAX(evaluation_timestamp) < NOW() - INTERVAL '2 days';
   ```

### Q: What about nodes behind firewalls?

**A:** AAP supports various connection methods:

- **SSH through jump hosts**
- **Execution nodes and hop nodes (automation mesh)** placed inside the segment; see [AAP_EXECUTION_NODES_AND_MESH.md](../architecture/AAP_EXECUTION_NODES_AND_MESH.md)
- **WinRM for Windows nodes** (for example `cis_windows_server_2022_assessment.yml`)
- **API-based fact gathering** for network devices, cloud accounts and SaaS tenants through the facts and info modules of their Ansible collections

### Q: How do I secure the compliance database?

**A:** Security best practices:

1. **Network Security:**
   - Private network; no inbound rule for the database port from outside
   - Firewall rules restricting access
   - TLS/SSL for all connections

2. **Database Security:**
   - Passwords from an AAP credential or an encrypted vault, never in a playbook or on a command line
   - Separate roles: `compliance_writer` (INSERT and SELECT only) for assessment jobs and `compliance_reader` (read-only) for dashboards and reports
   - Append-only triggers on `compliance_results` and `compliance_certifications` ([EVIDENCE_IMMUTABILITY.md](../EVIDENCE_IMMUTABILITY.md))
   - Audit logging enabled

3. **Data Protection:**
   - Encryption at rest
   - Encryption in transit
   - Regular backups (`backup_compliance_db.yml`, `restore_compliance_db.yml`)

4. **Compliance:**
   - Facts may contain sensitive data
   - PII/PHI considerations
   - Data retention policies
   - GDPR compliance if applicable
