# AAP + OPA Integration Quick Reference
## CIS RHEL 9 Compliance

**Version:** 1.1
**Last reviewed:** 2026-12-15

> [!NOTE]
> **Not re-verified (2026-12-15):** the AAP controller API calls under *Run Compliance Checks* and the AAP UI paths under *Log Locations* — they are behaviour of a running AAP controller and cannot be checked from this repository. Everything else was checked against the tree on that date.

Placeholders used below: `<controller-host>` is the AAP gateway, `<opa-host>` is the host that runs the OPA containers. Ports 8181, 8182 and 8183 are those of a single-host container deployment; on OpenShift the three OPA services are told apart by name and each listens on 8181. Playbooks never carry a literal OPA URL: the site configuration or environment profile supplies it.

---

## 🚀 Quick Commands

### OPA Server Management
```bash
# The three OPA services run as podman containers with systemd units
# (deployed by the aac_opa_containers role / ansible/playbooks/deploy_opa_containers.yml)
podman ps --filter name=opa-

# Check OPA health (security, compliance, OT)
curl http://<opa-host>:8181/health
curl http://<opa-host>:8182/health
curl http://<opa-host>:8183/health

# List loaded policies
curl http://<opa-host>:8181/v1/policies | jq '.result[].id'

# Restart one service
sudo systemctl restart container-opa-security.service
```

Policies are loaded by the job template that runs `ansible/playbooks/load_opa_policies.yml`. Which bundles it loads is set by `ansible/vars/framework_catalog.yml` (the `enabled_by_default` entries) plus what discovery and the operator add.

### Test OPA Policies
The request body is the facts wrapped in an `input` key: `{"input": { ... }}`.

```bash
# The report the assessment playbook stores
curl -X POST http://<opa-host>:8181/v1/data/cis_rhel9/main/compliance_report \
  -H "Content-Type: application/json" \
  -d @input.json | jq '.result'

# Violations of one section
curl -X POST http://<opa-host>:8181/v1/data/cis_rhel9/filesystem/violations \
  -H "Content-Type: application/json" \
  -d @input.json | jq '.result'

# Check if compliant
curl -X POST http://<opa-host>:8181/v1/data/cis_rhel9/compliant \
  -H "Content-Type: application/json" \
  -d @input.json | jq '.result'
```

A report built from empty input is populated and non-compliant, never `{}`: missing facts are reported as `evidence missing`.

### Run Compliance Checks
Assessments run as AAP job templates, not as `ansible-playbook` from a shell. The CIS RHEL 9 template is named "CIS RHEL 9 Assessment" and runs `ansible/playbooks/cis_rhel9_assessment.yml`.

```bash
# Find the template id (ids differ per controller)
curl -s -H "Authorization: Bearer $AAP_TOKEN" \
  "https://<controller-host>/api/controller/v2/job_templates/?name=CIS%20RHEL%209%20Assessment" | jq '.results[].id'

# Launch against one host with a chosen profile
curl -s -X POST -H "Authorization: Bearer $AAP_TOKEN" -H "Content-Type: application/json" \
  "https://<controller-host>/api/controller/v2/job_templates/<id>/launch/" \
  -d '{"limit": "host01", "extra_vars": {"cis_rhel9_profile": "level1_server"}}'

# Check the job
curl -s -H "Authorization: Bearer $AAP_TOKEN" \
  "https://<controller-host>/api/controller/v2/jobs/<job-id>/" | jq '.status'
```

`cis_rhel9_profile` is one of `level1_server` (default), `level2_server`, `level1_workstation`, `level2_workstation`. Manual recommendations are answered with `cis_rhel9_attestations` (`ansible/tasks/cis_rhel9_profile_attest.yml`).

---

## 📋 Deployment Checklist

Follow an install path from [`install/README.md`](../../install/README.md); the list below is the order the pieces come up in.

### Phase 1: OPA and Database
- [ ] Deploy the three OPA containers (`deploy_opa_containers.yml`, or `deploy_infrastructure.yml` for PostgreSQL + OPA + MCP together)
- [ ] Deploy PostgreSQL and the schema (`aac_compliance_db` role)
- [ ] Load policies (`load_opa_policies.yml`)
- [ ] Verify OPA health: `curl http://<opa-host>:8181/health`
- [ ] Query a framework with empty input and confirm a populated report comes back

### Phase 2: AAP Integration
- [ ] Create the project, credentials and execution environment in AAP
- [ ] Seed the job templates (the `seed_*.yml` playbooks under `ansible/playbooks/`)
- [ ] Set the site configuration or environment profile (`ansible/vars/profiles/`) so `opa_security_url`, `opa_compliance_url`, `opa_ot_url` and the database settings resolve
- [ ] Launch "CIS RHEL 9 Assessment" against one host
- [ ] Run the post-install gate (`verify_install.yml`)

### Phase 3: Automation
- [ ] Create a workflow for scheduled checks
- [ ] Set up schedules (daily/weekly) in AAP
- [ ] Configure notifications (email/Slack)
- [ ] Configure ServiceNow integration (optional; `notify_servicenow_violations.yml`)
- [ ] Review remediation playbooks (`generate_remediation_playbook.yml`, `apply_remediation.yml`)
- [ ] Deploy the Grafana dashboards (`deploy_grafana_dashboard.yml`; dashboards in `grafana/dashboards/`)

### Phase 4: Testing
- [ ] Test with compliant server
- [ ] Test with non-compliant server
- [ ] Verify violations are detected
- [ ] Verify results are stored in `compliance_results`
- [ ] Test remediation workflows
- [ ] Test failure scenarios (OPA unreachable, missing facts)

### Phase 5: Production
- [ ] Document procedures
- [ ] Train team members
- [ ] Deploy to production
- [ ] Monitor for issues
- [ ] Review reports regularly

---

## 🔧 Configuration

### OPA Containers
Defined by `ansible/roles/aac_opa_containers/defaults/main.yml`:

| Container | Host port | systemd unit | Policy directory on the host |
|-----------|-----------|--------------|------------------------------|
| `opa-security` | 8181 | `container-opa-security.service` | `/etc/opa/security` |
| `opa-compliance` | 8182 | `container-opa-compliance.service` | `/etc/opa/compliance` |
| `opa-ot` | 8183 | `container-opa-ot.service` | `/etc/opa/ot` |

### How a Playbook Finds OPA
A playbook sets `framework` and includes `ansible/tasks/resolve_opa_url.yml`, which looks the key up in `opa_framework_map`, maps the result (security, compliance or ot) through `opa_endpoints`, and sets `opa_server_url`. The CIS RHEL 9 playbook takes `opa_security_url` from the same site configuration. Neither holds a literal address.

```yaml
# Site configuration (shape shown in ansible/vars/site_config.yml.example)
opa_security_url:   "http://<opa-host>:8181"
opa_compliance_url: "http://<opa-host>:8182"
opa_ot_url:         "http://<opa-host>:8183"
```

### Job Template Extra Variables
```yaml
cis_rhel9_profile: level1_server     # or level2_server, level1_workstation, level2_workstation
cis_rhel9_attestations: {}           # answers for Manual recommendations
```

---

## 🎯 Common Use Cases

### 1. Continuous Compliance Monitoring
```
Schedule in an AAP workflow, daily at 02:00:
  1. Collect facts from all RHEL 9 servers (aac_gather_facts.yml → host_facts)
  2. Evaluate the stored facts with OPA (evaluate_stored_facts.yml)
  3. Results stored in compliance_results by the aac_store_results role
  4. Reports and notifications
```

### 2. Change Validation
```
Workflow:
  1. Job template that makes the change
  2. "CIS RHEL 9 Assessment" limited to the changed hosts
  3. On a failed assessment: notification or rollback job template
```

### 3. Event-Driven Re-assessment
The rulebooks in `extensions/eda/rulebooks/` launch an assessment when a watched file or event changes; `authorized_keys_drift.yml` launches "CIS RHEL 9 Assessment" for the host whose `authorized_keys` changed.

### 4. Audit Preparation
Reports are generated from the stored results by the report playbooks (for example `generate_compliance_report_from_db.yml`, `compliance_findings_workbook.yml`, `export_oscal_assessment.yml`); see [COMPLIANCE_REPORTING.md](../operations/COMPLIANCE_REPORTING.md). Signed audit rows are written to `compliance_certifications` for the playbooks that set `aac_caa_enabled: true`, CIS RHEL 9 among them.

---

## 📊 Understanding Results

### Compliance Report Structure
Fields of `data.cis_rhel9.main.compliance_report` (values are illustrative):

```json
{
  "framework": "cis_rhel9",
  "benchmark": "CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0",
  "version": "v3.0.0",
  "profile": "level1_server",
  "total_controls": 0,
  "passed_controls": 0,
  "failed_controls": 0,
  "compliance_percentage": 0,
  "compliant": false,
  "violations": ["1.1.1.1: not met — cramfs kernel module must be blocked from loading"],
  "section_results": {},
  "sections_not_assessed": [],
  "missing_inputs": {},
  "assessment_coverage_percentage": 0,
  "control_results": [],
  "control_result_counts": {}
}
```

`total_controls` is the number of recommendations applicable to the selected profile, and `passed_controls + failed_controls` equals it. Each entry of `control_results` has an `id` and a `status` of `pass`, `fail`, `evidence_missing`, `not_attested` or `not_applicable`.

### Reading a Violation
A violation is a string that starts with the recommendation number:

- `<id>: not met — <what is required>` — the fact was collected and fails the recommendation
- `<id>: evidence missing — <fact> not collected` — the fact was not supplied, which counts as a failure

### Section Packages
One package per benchmark area under `cis_rhel9`: `filesystem`, `initial_setup`, `boot_security`, `selinux`, `services`, `network`, `auditd`, `logging`, `cron`, `ssh`, `sudo`, `pam`, `file_permissions`, `user_group`, plus `l2` and the extended hardening packages `storage_encryption`, `certificate_validation` and `authorized_keys`.

---

## 🐛 Troubleshooting Quick Fixes

### OPA Not Responding
```bash
# Check status
sudo systemctl status container-opa-security.service

# Check logs
podman logs --tail 100 opa-security

# Restart service
sudo systemctl restart container-opa-security.service
```

### Report Comes Back Empty (`{}`) or Undefined
```bash
# Is the policy loaded?
curl -s http://<opa-host>:8181/v1/policies | jq -r '.result[].id'

# Evaluate from the policy files directly
opa eval -d policies/benchmarks/cis/rhel_9 -f pretty 'data.cis_rhel9.main.compliance_report'

# Check policy syntax and run the tests
opa check policies/benchmarks/cis/rhel_9
opa test policies/benchmarks/cis/rhel_9
```

If the bundle is not loaded, run the load-policies job template again.

### No Violations Detected (False Negative)
```bash
# Look at what the report says was not supplied
curl -s -X POST http://<opa-host>:8181/v1/data/cis_rhel9/main/compliance_report \
  -H "Content-Type: application/json" -d @input.json \
  | jq '.result | {missing_inputs, sections_not_assessed, assessment_coverage_percentage}'
```

### Too Many Violations (Need Filtering)
Select the right profile with `cis_rhel9_profile`, and record accepted exceptions as waivers; see [WAIVERS.md](../operations/WAIVERS.md).

---

## 📞 Support Resources

### Log Locations
- **OPA Logs**: `podman logs opa-security` (or `journalctl -u container-opa-security.service`)
- **AAP Job Logs**: AAP UI → Jobs → Select Job → Output
- **Results**: the `compliance_results` table in the `compliance` database
- **Report files written by the assessment playbook**: the `reports/` directory of the project checkout

### Useful Debug Commands
```bash
# View full OPA evaluation trace
opa eval --explain full -d policies/benchmarks/cis/rhel_9 --input input.json 'data.cis_rhel9.main.compliance_report'

# Syntax-check a playbook
ansible-playbook --syntax-check ansible/playbooks/cis_rhel9_assessment.yml
```

### API Endpoints
Relative to the OPA security service.

| Endpoint | Purpose | Method |
|----------|---------|--------|
| `/health` | OPA health check | GET |
| `/v1/data/cis_rhel9/main/compliance_report` | The report the playbook stores | POST |
| `/v1/data/cis_rhel9/compliant` | Overall compliance status | POST |
| `/v1/data/cis_rhel9/all_violations` | All violations | POST |
| `/v1/data/cis_rhel9/compliance_assessment` | Summary object | POST |
| `/v1/data/cis_rhel9/filesystem/violations` | Filesystem violations | POST |
| `/v1/data/cis_rhel9/services/violations` | Service violations | POST |
| `/v1/data/cis_rhel9/network/violations` | Network violations | POST |
| `/v1/policies` | List loaded policies | GET |

---

## 📈 Monitoring & Metrics

### Key Metrics to Track
- **Compliance Rate**: Percentage of compliant systems
- **Violation Trends**: Violations over time
- **Time to Remediate**: Average time to fix violations
- **Critical Issues**: Count of critical risk violations
- **Coverage**: Percentage of systems being monitored

### Sample Dashboard Queries
The Grafana dashboards in `grafana/dashboards/` read the database, not OPA.

```sql
-- Latest result per host for CIS RHEL 9
SELECT DISTINCT ON (hostname)
       hostname, compliance_percentage, failed_controls, evaluation_timestamp
FROM compliance_results
WHERE framework = 'cis_rhel9'
ORDER BY hostname, evaluation_timestamp DESC;

-- Compliance trend, last 30 days
SELECT date_trunc('day', evaluation_timestamp) AS day,
       avg(compliance_percentage) AS avg_compliance
FROM compliance_results
WHERE framework = 'cis_rhel9'
  AND evaluation_timestamp > now() - interval '30 days'
GROUP BY 1
ORDER BY 1;
```

---

## ✅ Success Criteria

Your integration is successful when:

1. ✅ All three OPA services respond to health checks
2. ✅ Policies load without errors
3. ✅ A query with empty input returns a populated, non-compliant report
4. ✅ The assessment job template runs successfully
5. ✅ Violations are detected and reported correctly
6. ✅ Results are stored in `compliance_results`
7. ✅ The post-install gate (`verify_install.yml`) passes
8. ✅ Team can interpret compliance reports
9. ✅ Remediation workflows are in place
10. ✅ Regular compliance checks are scheduled

---

**Last Updated**: 2025-10-16
**Maintainer**: Security & Compliance Team
