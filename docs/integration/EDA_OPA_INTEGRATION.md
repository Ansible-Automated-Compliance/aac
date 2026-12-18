> [!NOTE]
> **Not re-verified (2026-12-15):** the AAP user-interface navigation ("Access EDA Controller", "EDA Project Setup in AAP", "Notification Configuration", "Check Activation Status"), the behaviour of a running activation in "Testing EDA Integration", and the log command in "View EDA Logs" — these depend on a running AAP and cannot be checked from this repository. Everything else was checked against the tree on that date.

# Event Driven Ansible + OPA Integration Guide

**Last reviewed:** 2026-12-15

## Overview

This guide describes how to integrate **Event Driven Ansible (EDA)** with OPA compliance validation to enable **continuous compliance monitoring** and automated revalidation when environmental changes occur.

## Architecture

```
Environmental Changes → EDA Controller → Rulebooks → Job Templates → OPA Validation → Report Generation
```

### Key Components

1. **Event Sources**: Monitor for changes in infrastructure
2. **EDA Rulebooks**: Define conditions that trigger compliance revalidation (`extensions/eda/rulebooks/`)
3. **AAP Job Templates**: Execute compliance assessment playbooks (`ansible/playbooks/`)
4. **OPA Policies**: Validate compliance against frameworks (CIS, FISMA, NERC-CIP, etc.)
5. **Notification System**: Alert on compliance drift

EDA does not evaluate compliance. A rulebook launches a job template by name; the playbook behind that template collects facts, queries OPA and stores the result. See the [AAP + OPA Integration Guide](AAP_OPA_INTEGRATION_GUIDE.md).

## EDA Installation (AAP 2.6 and later)

### Prerequisites

- AAP 2.6 or later with Automation Controller already installed
- The Event-Driven Ansible component of that AAP installation
- An AAP account that may create EDA projects, credentials and rulebook activations

### Install EDA Controller

On AAP 2.6 and later the Event-Driven Ansible controller is a component of the containerized or OpenShift operator installation. There is no separate EDA installer step, and the older approach (an `[automationedacontroller]` inventory block and `setup.sh -e eda_install=true`) does not apply. `scripts/install_eda.sh` is kept only to say so; it installs nothing.

AAC's EDA content is configured on the running AAP:

- Rulebooks: `extensions/eda/rulebooks/`
- EDA project and a first activation: `ansible/playbooks/setup_eda_drift_detection.yml`
- Config as code for an existing AAP: `install/existing-aap/extended/playbooks/bootstrap_eda.yml`
- After a rulebook change: sync the EDA project, then **restart** the activation. A sync alone does not refresh a running rulebook.

### Access EDA Controller

- **URL**: `https://<controller-host>` (integrated with AAP UI)
- **Navigation**: Automation Decisions → Event Driven Ansible
- **Login**: Same credentials as Automation Controller

## Event Sources for Compliance Monitoring

### 1. File System Monitoring (inotify)

Detect configuration file changes that require compliance revalidation.

**Events to Monitor:**
- `/etc/security/` - Security configuration changes
- `/etc/ssh/sshd_config` - SSH configuration changes
- `/etc/audit/` - Audit configuration changes
- `/etc/pam.d/` - Authentication changes
- `/etc/firewalld/` - Firewall rule changes
- Application config files

A rulebook activation runs in its own container or pod and has no access to a managed node's file system. `compliance_drift_detection.yml` therefore receives file-change events over a webhook, posted by a small watcher on each host (or a journald-to-webhook bridge). `authorized_keys_drift.yml` and `compliance_oracle_events.yml` use the `ansible.eda.file_watch` source and only see paths that are visible to the activation.

### 2. System Log Monitoring (journald/syslog)

Monitor system logs for security-relevant events (`compliance_system_events.yml`).

**Events to Monitor:**
- Package installation/removal
- Service start/stop/restart
- User account creation/modification
- Privilege escalation
- Failed authentication attempts
- Firewall rule changes

### 3. Webhook Events

Receive events from external systems (`compliance_webhook_events.yml`).

**Event Sources:**
- CI/CD pipeline deployments
- Infrastructure as Code changes (Terraform, CloudFormation)
- Cloud provider events (AWS EventBridge, Azure Event Grid)
- Security tool alerts (SIEM, vulnerability scanners)
- Configuration management tools (Puppet, Chef, Salt)

### 4. Oracle Database Events

Monitor Oracle database for configuration changes (`compliance_oracle_events.yml`).

**Events to Monitor:**
- Listener and network encryption configuration changes (`listener.ora`, `sqlnet.ora`)
- Password file changes
- Init parameter file changes
- Audit trail activity

`ansible.eda.file_watch` reports file events, not log content. To act on statements such as `ALTER SYSTEM` or `GRANT`, route the Oracle audit log through a log aggregator to the webhook rulebook.

### 5. Ansible Facts Changes

Periodic fact collection to detect drift.

**Events to Monitor:**
- Installed package changes
- Service status changes
- Firewall rule changes
- User account changes
- File permission changes

Hourly and daily assessments are AAP schedules on the job templates, not rulebooks. `compliance_scheduled_drift.yml` covers only a 30-minute check of the `critical_infrastructure` group.

## EDA Rulebooks

The rulebooks ship in `extensions/eda/rulebooks/`. EDA finds them by bare file name in that directory, so do not move them. [`extensions/eda/rulebooks/README.md`](../../extensions/eda/rulebooks/README.md) classifies every rulebook.

| Rulebook | Source | Launches |
|---|---|---|
| `compliance_drift_detection.yml` | `ansible.eda.webhook`, port 5004 | `CIS RHEL 9 Assessment` |
| `compliance_system_events.yml` | `ansible.eda.journald` | `CIS RHEL 9 Assessment` |
| `compliance_webhook_events.yml` | `ansible.eda.webhook`, port 5000 | `CIS RHEL 9 Assessment`, `AAC - Load OPA Policies`, `AAC - NERC CIP Compliance Report`, `AAC - CAF Assessment and Store` |
| `compliance_scheduled_drift.yml` | `ansible.eda.tick`, every 30 minutes | `AAC - NERC CIP Compliance Report`, `CIS RHEL 9 Assessment` |
| `compliance_oracle_events.yml` | `ansible.eda.file_watch` | `CIS Oracle 19c Assessment` |
| `authorized_keys_drift.yml` | `ansible.eda.file_watch` | `CIS RHEL 9 Assessment` |
| `nerc_cip_events.yml` | `ansible.eda.webhook`, port 5005 | `AAC - NERC CIP Compliance Report` |

Two of these names need care (`extensions/eda/rulebooks/known_unseeded.yml`):

- `CIS Oracle 19c Assessment` has no playbook or seeder in this repository. `compliance_oracle_events.yml` is not ready to activate until one exists. The Oracle Database 19c STIG assessment (`ansible/playbooks/stig_oracle_database_19c_assessment.yml`) is a different template.
- `AAC - CAF Assessment and Store` is defined in the separate aac-demos repository and resolves only where that content is installed.

### Rulebook 1: Configuration Drift Detection

**File**: `extensions/eda/rulebooks/compliance_drift_detection.yml`

A watcher on the managed node posts the changed path:

```
POST http://<eda-host>:5004/   Content-Type: application/json
{"path": "/etc/ssh/sshd_config", "change_type": "modified", "meta": {"host": "<hostname>"}}
```

```yaml
---
- name: Compliance Drift Detection
  hosts: all
  sources:
    - name: drift_webhook
      ansible.eda.webhook:
        host: 0.0.0.0
        port: 5004

  rules:
    - name: SSH Configuration Drift Detected
      condition: event.payload.path is search("/etc/ssh/")
      throttle:
        once_within: 5 minutes
        group_by_attributes:
          - event.payload.path
      action:
        run_job_template:
          name: "CIS RHEL 9 Assessment"
          organization: Default
          job_args:
            limit: "{{ event.payload.meta.host | default('localhost') }}"
            extra_vars:
              drift_trigger: ssh_config
              changed_file: "{{ event.payload.path }}"
              change_type: "{{ event.payload.change_type | default('modified') }}"
              priority: critical
```

The shipped file has further rules of the same shape for PAM and `/etc/security/`, audit, firewall, kernel parameters, SELinux, cron, account files and sudoers.

### Rulebook 2: System Event Monitoring

**File**: `extensions/eda/rulebooks/compliance_system_events.yml`

```yaml
---
- name: Compliance System Event Monitoring
  hosts: all
  sources:
    - name: journald_monitor
      ansible.eda.journald:
        match:
          - "systemd"
          - "sshd"
          - "auditd"
          - "firewalld"
          - "sudo"
          - "su"

  rules:
    - name: Package Installed or Removed
      condition: >
        event.MESSAGE is match(".*installed.*|.*removed.*|.*upgraded.*") and
        event._SYSTEMD_UNIT is match("packagekit\\.service|dnf\\.service|yum\\.service")
      throttle:
        once_within: 15 minutes
        group_by_attributes:
          - event.meta.host
      action:
        run_job_template:
          name: "CIS RHEL 9 Assessment"
          organization: Default
          job_args:
            limit: "{{ event.meta.host }}"
            extra_vars:
              compliance_trigger: package_change
              event_message: "{{ event.MESSAGE }}"
              priority: critical

    - name: Critical Service State Changed
      condition: >
        event._SYSTEMD_UNIT is match("sshd\\.service|auditd\\.service|firewalld\\.service") and
        event.MESSAGE is match(".*Started.*|.*Stopped.*|.*Failed.*")
      throttle:
        once_within: 5 minutes
        group_by_attributes:
          - event.meta.host
          - event._SYSTEMD_UNIT
      action:
        run_job_template:
          name: "CIS RHEL 9 Assessment"
          organization: Default
          job_args:
            limit: "{{ event.meta.host }}"
            extra_vars:
              compliance_trigger: critical_service_change
              service_unit: "{{ event._SYSTEMD_UNIT }}"
              event_message: "{{ event.MESSAGE }}"
              priority: critical
```

The shipped file also has rules for user account changes, sudo, SSH authentication and audit daemon events.

### Rulebook 3: Oracle Database Event Monitoring

**File**: `extensions/eda/rulebooks/compliance_oracle_events.yml`

It watches the Oracle network configuration, password file and parameter files with `ansible.eda.file_watch` on the `oracle_servers` group and launches `CIS Oracle 19c Assessment`. That template is not provided here (see above).

### Rulebook 4: Webhook-Based Change Detection

**File**: `extensions/eda/rulebooks/compliance_webhook_events.yml`

```yaml
---
- name: Webhook-Based Compliance Triggers
  hosts: localhost
  sources:
    - name: webhook_listener
      ansible.eda.webhook:
        host: 0.0.0.0
        port: 5000

  rules:
    - name: Policy Repository Updated — Reload OPA
      condition: >
        event.payload.event_type == "policy_repo_push" and
        event.payload.branch == "main"
      throttle:
        once_within: 2 minutes
        group_by_attributes: []
      action:
        run_job_template:
          name: "AAC - Load OPA Policies"
          organization: Default
          job_args:
            extra_vars:
              compliance_trigger: policy_repo_push
              commit_sha: "{{ event.payload.commit_sha | default('unknown') }}"
              pushed_by: "{{ event.payload.pusher | default('unknown') }}"
```

Other `event_type` values the shipped file handles: `compliance_drift`, `deployment`, `config_drift`, `manual_check`, and rules for a critical vulnerability, a security scan with findings, and incident response. Each launches `CIS RHEL 9 Assessment`, except the critical-infrastructure incident rule (`AAC - NERC CIP Compliance Report`) and the NCSC CAF drift rule (`AAC - CAF Assessment and Store`).

### Rulebook 5: Scheduled Drift Detection

**File**: `extensions/eda/rulebooks/compliance_scheduled_drift.yml`

```yaml
---
- name: Critical Infrastructure Continuous Compliance Check
  hosts: critical_infrastructure
  sources:
    - name: tick_30min
      ansible.eda.tick:
        interval: 1800  # 30 minutes

  rules:
    - name: NERC-CIP Continuous Compliance Check
      condition: event.tick is defined
      throttle:
        once_within: 25 minutes  # Prevent overlap if job runs long
      action:
        run_job_template:
          name: "AAC - NERC CIP Compliance Report"
          organization: Default
          job_args:
            extra_vars:
              compliance_trigger: scheduled_critical_tick
              priority: high
```

## AAP Job Template Configuration

### Job templates the rulebooks launch

A rulebook launches a template **by name**. A template that was renamed or never created makes the rule a silent no-op: the event fires, nothing runs and nothing reports an error. `scripts/check_eda_template_refs.py` (CI) checks that every name a rulebook dispatches appears elsewhere in the repository; create the templates on your controller under exactly these names.

#### 1. CIS RHEL 9 Assessment

```yaml
Name: CIS RHEL 9 Assessment
Job Type: Run
Inventory: Compliance Infrastructure
Project: Compliance Automation
Playbook: ansible/playbooks/cis_rhel9_assessment.yml
Execution Environment: AAC Compliance EE
Credentials: Compliance SSH Credential, Ansible Vault
Options:
  - Privilege Escalation
  - Prompt on launch: Limit, Variables
```

The rulebooks pass `limit` and `extra_vars` (for example `compliance_trigger`), so the template must prompt for both on launch. The OPA address is not a template variable: the playbook reads `opa_security_url` from the environment profile.

Other parts of the repository use different names for a template on the same playbook (`CIS RHEL 9 Compliance Assessment` in `ansible/playbooks/seed_cis_compliance_workflow.yml`, `AAC_CIS_RHEL9_Assessment` in `install/existing-aap/extended/`). The rulebooks find only `CIS RHEL 9 Assessment`.

#### 2. AAC - NERC CIP Compliance Report

```yaml
Name: AAC - NERC CIP Compliance Report
Job Type: Run
Project: Compliance Automation
Playbook: ansible/playbooks/nerc_cip_compliance_report.yml
```

#### 3. AAC - Load OPA Policies

```yaml
Name: AAC - Load OPA Policies
Job Type: Run
Project: Compliance Automation
Playbook: ansible/playbooks/load_opa_policies.yml
```

`scripts/configure_aap.sh` creates this template.

## EDA Project Setup in AAP

`ansible/playbooks/setup_eda_drift_detection.yml` does the two steps below through the EDA API (`/api/eda/v1/`): it creates the project `AAC Compliance Automation` and an activation `Compliance Drift Detection`, and prints the manual steps when the activation cannot be completed.

### 1. Create EDA Project

```bash
# In AAP UI: Automation Decisions → Projects

Name: AAC Compliance Automation
SCM Type: Git
SCM URL: https://github.com/ansible-automated-compliance/aac.git   # or your fork or mirror
SCM Branch: main
```

### 2. Create EDA Rulebook Activations

```bash
# In AAP UI: Automation Decisions → Rulebook Activations

Name: Compliance Drift Detection
Project: AAC Compliance Automation
Rulebook: compliance_drift_detection.yml
Decision Environment: Default Decision Environment
Restart Policy: on-failure
Enabled: Yes

---

Name: System Event Compliance Monitoring
Project: AAC Compliance Automation
Rulebook: compliance_system_events.yml
Decision Environment: Default Decision Environment
Restart Policy: on-failure
Enabled: Yes

---

Name: Webhook Compliance Triggers
Project: AAC Compliance Automation
Rulebook: compliance_webhook_events.yml
Decision Environment: Default Decision Environment
Restart Policy: on-failure
Enabled: Yes
```

Each activation needs an AAP credential that lets the rulebook launch job templates on the controller. Each webhook activation needs its own port: `compliance_drift_detection.yml` listens on 5004 and `compliance_webhook_events.yml` on 5000.

## Notification Configuration

### Configure Notifications for Compliance Drift

```yaml
# In AAP: Settings → Notifications

Name: Compliance Drift Alert - Email
Type: Email
Host: smtp.example.com
Port: 587
Username: compliance-alerts@example.com
Password: ********
Use TLS: Yes
Sender Email: noreply@example.com
Recipients:
  - security-team@example.com
  - compliance-team@example.com

Notification Messages:
  Started: "Compliance validation triggered: {{ job.name }}"
  Success: "Compliance validation completed: {{ job.name }}"
  Error: "Compliance validation failed: {{ job.name }}"

---

Name: Compliance Drift Alert - Slack
Type: Slack
Target URL: https://hooks.slack.com/services/YOUR/WEBHOOK/URL
Channels:
  - #compliance-alerts
  - #security-ops

---

Name: Compliance Drift Alert - Webhook
Type: Webhook
Target URL: https://your-siem.example.com/api/events
HTTP Method: POST
HTTP Headers:
  Authorization: Bearer YOUR_TOKEN
  Content-Type: application/json
```

Playbooks in this repository that notify other systems after an assessment: `ansible/playbooks/notify_servicenow_violations.yml` and `ansible/playbooks/notify_nagios_compliance.yml`.

## Testing EDA Integration

### 1. Test Drift Detection

```bash
# Report a change to the drift webhook (what the host watcher sends)
curl -X POST http://<eda-host>:5004/ \
  -H "Content-Type: application/json" \
  -d '{
    "path": "/etc/ssh/sshd_config",
    "change_type": "modified",
    "meta": {"host": "<hostname>"}
  }'

# Verify in EDA Controller:
# - Rulebook activation log shows event received
# - Job template was triggered
# - Compliance validation completed
```

### 2. Test Webhook Trigger

```bash
# Send webhook event
curl -X POST http://<eda-host>:5000/ \
  -H "Content-Type: application/json" \
  -d '{
    "event_type": "deployment",
    "deployment_id": "deploy-12345",
    "hosts": ["server1.example.com", "server2.example.com"]
  }'

# Verify in EDA Controller UI
```

## Continuous Compliance Workflow

### Complete Flow

1. **Change Detected**
   - Configuration change reported to the drift webhook
   - System event (journald)
   - External webhook
   - Scheduled check

2. **EDA Rulebook Evaluation**
   - Event matches rule condition
   - Rule action executed

3. **Job Template Triggered**
   - Compliance validation playbook runs
   - Facts collected from target systems
   - OPA policies evaluated

4. **Results Processing**
   - OPA returns the compliance report (violations, control counts, percentage)
   - The playbook stores it through the role `aac_store_results`

5. **Notifications Sent**
   - Email to compliance team
   - Slack message to security channel
   - SIEM event generated
   - Ticket created (if configured)

6. **Remediation (Optional)**
   - Auto-remediation playbook triggered for approved changes
   - Manual remediation workflow initiated

## Best Practices

### 1. Event Filtering

Avoid alert fatigue by filtering events intelligently:

```yaml
rules:
  - name: Only significant changes
    condition: >
      event.payload.path is search("/etc/ssh/") and
      event.payload.change_type in ["created", "modified"]
    action: ...
```

### 2. Debouncing

Prevent rapid-fire revalidations:

```yaml
rules:
  - name: Debounced validation
    condition: event.payload.path is search("/etc/security/")
    throttle:
      once_within: 5 minutes
      group_by_attributes:
        - event.payload.path
    action: ...
```

### 3. Compliance Severity Levels

Route events based on criticality. The shipped rulebooks do this with a short throttle window and a `priority` extra variable for critical paths, and a longer window for the rest:

```yaml
rules:
  - name: Critical change - immediate validation
    condition: event.payload.path is search("/etc/ssh/")
    throttle:
      once_within: 5 minutes
      group_by_attributes:
        - event.payload.path
    action:
      run_job_template:
        name: "CIS RHEL 9 Assessment"
        organization: Default
        job_args:
          extra_vars:
            priority: critical
```

### 4. Multi-Stage Validation

Validate different compliance frameworks based on event type. Each action must name a job template that exists on the controller:

```yaml
rules:
  - name: Critical infrastructure incident
    condition: event.payload.event_type == "incident"
    actions:
      - run_job_template:
          name: "CIS RHEL 9 Assessment"
          organization: Default
      - run_job_template:
          name: "AAC - NERC CIP Compliance Report"
          organization: Default
```

## Monitoring and Troubleshooting

### View EDA Logs

```bash
# On AAP server
journalctl -u automation-eda-controller -f

# Via CLI
ansible-rulebook --rulebook extensions/eda/rulebooks/compliance_drift_detection.yml --verbose
```

### Check Activation Status

```bash
# In AAP UI: Automation Decisions → Rulebook Activations
# - Shows active/inactive status
# - Event count
# - Last event timestamp
# - Triggered jobs
```

### Debug Rulebook

```bash
# Test rulebook locally
ansible-rulebook \
  --rulebook extensions/eda/rulebooks/compliance_drift_detection.yml \
  --inventory inventory/hosts.yml \
  --verbose
```

### A rule fires but no job runs

The template name in the rule does not exist on the controller. Compare the names in the rulebook with the job templates on the controller, and run `python3 scripts/check_eda_template_refs.py` in the repository.

## Integration with OPA

EDA triggers compliance validation, which queries OPA for policy evaluation:

```
EDA Event → Job Template → Ansible Playbook → Gather Facts → OPA Evaluation → Report
```

### Example Playbook Task

From `ansible/playbooks/cis_rhel9_assessment.yml`. `opa_server_url` comes from the environment profile; a playbook that serves several frameworks sets `framework` and includes `ansible/tasks/resolve_opa_url.yml` to obtain it.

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

The playbook then fails the job if OPA did not answer with a complete report, and stores the report through `aac_store_results`.

## Compliance Drift Dashboard

Create custom dashboard in AAP showing:
- Recent compliance events
- Triggered validations
- Compliance status by host
- Trend analysis

The stored results are in the `compliance_results` table; the Grafana dashboards and report playbooks read from it. See [Compliance reporting](../operations/COMPLIANCE_REPORTING.md).

## References

- [Event Driven Ansible Documentation](https://access.redhat.com/documentation/en-us/red_hat_ansible_automation_platform/2.6/html/getting_started_with_event-driven_ansible)
- [EDA Rulebook Syntax](https://ansible.readthedocs.io/projects/rulebook/)
- [OPA REST API](https://www.openpolicyagent.org/docs/latest/rest-api/)
- [AAP 2.6 Installation Guide](https://access.redhat.com/documentation/en-us/red_hat_ansible_automation_platform/2.6)

## License

Same as parent repository.
