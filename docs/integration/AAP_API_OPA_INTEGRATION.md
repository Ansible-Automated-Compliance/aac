> [!NOTE]
> **Not re-verified (2026-12-15):** the web UI token steps (Authentication, Option A), the ad-hoc command endpoint (Method 3), the `stdout` formats and query parameters, the `/me/` and `/jobs/{id}/cancel/` endpoints, and the layout of job output text that the parsing examples read — these depend on a running controller and cannot be checked from this repository. Everything else was checked against the tree on that date.

# Accessing OPA Through the AAP API
## API Integration Guide (AAP 2.6 and later)

**Last reviewed:** 2026-12-15

This guide shows how to trigger OPA compliance validation through the AAP REST API. The controller API is served under `/api/controller/v2/` on AAP 2.6 and later; the scripts and seed playbooks in this repository use that path (`scripts/configure_aap.sh`, `ansible/playbooks/seed_cis_compliance_workflow.yml`).

How the integration works: an assessment playbook, run as a job template, scans the managed hosts with Ansible fact gathering, posts the facts to OPA, and stores OPA's report in PostgreSQL through the role `aac_store_results`. There is no callback plugin. See the [AAP + OPA Integration Guide](AAP_OPA_INTEGRATION_GUIDE.md).

---

## 📋 Table of Contents

1. [Authentication](#authentication)
2. [API Workflow Overview](#api-workflow-overview)
3. [Method 1: Launch an Assessment Job Template](#method-1-launch-an-assessment-job-template)
4. [Method 2: Custom Workflow Job](#method-2-custom-workflow-job)
5. [Method 3: Ad-Hoc Commands](#method-3-ad-hoc-commands)
6. [Method 4: Workflow Templates](#method-4-workflow-templates)
7. [Retrieving OPA Results](#retrieving-opa-results)
8. [Complete Examples](#complete-examples)

---

## Authentication

### Get API Token

**Option A: Via AAP Web UI**
```
1. Login to: https://<controller-host>
2. Click: Your username (top right)
3. Go to: Tokens
4. Click: Add
5. Application: Leave empty (personal token)
6. Scope: Write
7. Click: Save
8. Copy the token (shown only once!)
```

**Option B: Via API (username/password)**

On AAP 2.6 and later tokens are created at the platform gateway (`/api/gateway/v1/tokens/`), as `scripts/configure_aap.sh` does. Keep the password out of scripts and the shell history: read it into a variable.

```bash
# Get token
read -r -s -p "AAP password: " AAP_PASSWORD; echo
curl -X POST "https://<controller-host>/api/gateway/v1/tokens/" \
  -H "Content-Type: application/json" \
  -u "<aap-user>:${AAP_PASSWORD}" \
  --insecure \
  -d '{
    "description": "API Token for OPA Integration",
    "scope": "write"
  }'

# Response includes:
{
  "id": 1,
  "token": "your-token-here",
  ...
}
```

### Test Authentication

```bash
# Set variables (keep the token in a variable or a secrets store, never in a script)
export AAP_HOST="<controller-host>"
export AAP_TOKEN="<token>"

# Test connection
curl -X GET "https://${AAP_HOST}/api/controller/v2/me/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '.'
```

`--insecure` skips certificate verification. Use it only while the controller's certificate is not yet trusted by the client; otherwise drop it or pass `--cacert <ca-file>`.

---

## API Workflow Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                 AAP REST API (2.6 and later)                     │
│  https://<controller-host>/api/controller/v2/                    │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 1: Launch Job Template                                    │
│  POST /api/controller/v2/job_templates/{id}/launch/             │
│  • Triggers playbook execution                                   │
│  • Returns job_id                                                │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 2: Assessment Playbook Runs                                │
│  • Gathers facts from target hosts                               │
│  • Playbook posts the facts to the OPA service for the framework │
│  • OPA evaluates the policies and returns the report             │
│  • Role aac_store_results writes the row to compliance_results   │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 3: Retrieve Job Status and Output                          │
│  GET /api/controller/v2/jobs/{job_id}/                          │
│  GET /api/controller/v2/jobs/{job_id}/stdout/                   │
│  • Output carries the compliance summary                         │
│  • A job fails when OPA gave no usable answer (fail closed)      │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 4: Use the Results                                         │
│  • Evidence of record: compliance_results in PostgreSQL          │
│  • Job output: a human-readable summary                          │
│  • Reports and dashboards read the database                      │
└─────────────────────────────────────────────────────────────────┘
```

---

## Method 1: Launch an Assessment Job Template

This is the **recommended** method. The assessment playbook (for example `ansible/playbooks/cis_rhel9_assessment.yml`) collects facts, queries OPA and stores the result in one job.

### Step 1: Find Your Job Template

```bash
# List all job templates
curl -X GET "https://${AAP_HOST}/api/controller/v2/job_templates/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '.results[] | {id: .id, name: .name}'

# Search for specific template
curl -X GET "https://${AAP_HOST}/api/controller/v2/job_templates/?name__icontains=compliance" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '.results[] | {id: .id, name: .name}'
```

### Step 2: Launch the Job

```bash
# Basic launch
curl -X POST "https://${AAP_HOST}/api/controller/v2/job_templates/TEMPLATE_ID/launch/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{}'

# Launch with extra variables (the template must allow them: survey or
# "prompt on launch"). The OPA address is not a launch variable: it comes from
# the environment profile.
curl -X POST "https://${AAP_HOST}/api/controller/v2/job_templates/TEMPLATE_ID/launch/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "extra_vars": {
      "cis_rhel9_profile": "level1_server"
    }
  }'

# Launch with specific inventory and limit
curl -X POST "https://${AAP_HOST}/api/controller/v2/job_templates/TEMPLATE_ID/launch/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "inventory": 2,
    "limit": "webserver-01"
  }'

# Response:
{
  "job": 123,
  "ignored_fields": {},
  "id": 123,
  "type": "job",
  "url": "/api/controller/v2/jobs/123/",
  ...
}
```

### Step 3: Monitor Job Status

```bash
# Get job status
JOB_ID=123

curl -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '{status: .status, failed: .failed}'

# Poll until complete
while true; do
  STATUS=$(curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/" \
    -H "Authorization: Bearer ${AAP_TOKEN}" \
    --insecure | jq -r '.status')

  echo "Job status: $STATUS"

  if [[ "$STATUS" == "successful" ]] || [[ "$STATUS" == "failed" ]]; then
    break
  fi

  sleep 5
done
```

### Step 4: Retrieve OPA Results from Job Output

The CIS RHEL 9 playbook prints a summary block headed `CIS RHEL 9 Compliance Assessment Results` with the lines `Compliance Status:`, `Passed / Failed:` and `Compliance:`. The evidence of record is the row in `compliance_results`; treat job output as a convenience.

```bash
# Get full stdout (includes the compliance summary)
curl -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure

# Get just the compliance summary lines
curl -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | grep -oE "Compliance Status: [A-Z-]+|Passed / Failed: [0-9]+ / [0-9]+|Compliance: [0-9.]+%"

# Get JSON output (if available)
curl -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=json" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '.event_data.res.msg' 2>/dev/null || echo "JSON not available"
```

---

## Method 2: Custom Workflow Job

Create a workflow that:
1. Collects facts and stores a snapshot (job template `AAC - Collect Facts`, `collect_all_facts.yml`)
2. Evaluates the stored facts in OPA and stores results (job template `AAC - Evaluate Stored Facts`, `evaluate_stored_facts.yml`)

Both templates are created by `ansible/playbooks/seed_phase2_templates.yml`. The calls below follow `ansible/playbooks/seed_cis_compliance_workflow.yml`, which builds a workflow the same way.

### Step 1: Create Workflow Template

```bash
# Create workflow template
curl -X POST "https://${AAP_HOST}/api/controller/v2/workflow_job_templates/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "name": "OPA Compliance Workflow",
    "description": "Collect facts and validate with OPA",
    "organization": ORGANIZATION_ID,
    "inventory": INVENTORY_ID
  }'

# Response includes workflow ID
```

### Step 2: Add Workflow Nodes

```bash
WORKFLOW_ID=5

# Node 1: Collect facts (note the node id in the response)
curl -X POST "https://${AAP_HOST}/api/controller/v2/workflow_job_templates/${WORKFLOW_ID}/workflow_nodes/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "unified_job_template": COLLECT_JOB_TEMPLATE_ID
  }'

# Node 2: Evaluate with OPA (note the node id in the response)
curl -X POST "https://${AAP_HOST}/api/controller/v2/workflow_job_templates/${WORKFLOW_ID}/workflow_nodes/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "unified_job_template": EVALUATE_JOB_TEMPLATE_ID
  }'

# Edge: run Node 2 when Node 1 succeeds
curl -X POST "https://${AAP_HOST}/api/controller/v2/workflow_job_template_nodes/NODE_1_ID/success_nodes/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{"id": NODE_2_ID}'
```

Use `failure_nodes/` or `always_nodes/` in place of `success_nodes/` for the other edge types.

### Step 3: Launch Workflow

```bash
curl -X POST "https://${AAP_HOST}/api/controller/v2/workflow_job_templates/${WORKFLOW_ID}/launch/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{}'
```

---

## Method 3: Ad-Hoc Commands

Run ad-hoc Ansible commands that query OPA directly. Use this for a connectivity check from the controller's point of view, not for assessments: an ad-hoc query stores no evidence. `<opa-security-url>` is `opa_security_url` from your environment profile (`ansible/vars/profiles/`).

### Create Ad-Hoc Command to Query OPA

```bash
# Launch ad-hoc command
curl -X POST "https://${AAP_HOST}/api/controller/v2/inventories/INVENTORY_ID/ad_hoc_commands/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "module_name": "uri",
    "module_args": "url=<opa-security-url>/health method=GET return_content=yes",
    "limit": "localhost",
    "credential": CREDENTIAL_ID
  }'

# Query the CIS RHEL 9 report with empty input (the policy fails closed:
# every control is reported as failed)
curl -X POST "https://${AAP_HOST}/api/controller/v2/inventories/INVENTORY_ID/ad_hoc_commands/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{
    "module_name": "uri",
    "module_args": "url=<opa-security-url>/v1/data/cis_rhel9/main/compliance_report method=POST body_format=json body=\"{\\\"input\\\":{}}\" return_content=yes",
    "limit": "localhost",
    "credential": CREDENTIAL_ID
  }'
```

---

## Method 4: Workflow Templates

Create a comprehensive workflow that integrates OPA validation.

### Example Workflow Job Template

```bash
# Create a workflow template, then add nodes and edges as in Method 2.
# Nodes are job templates that exist on your controller, for example an
# assessment, a report (ansible/playbooks/generate_compliance_report_from_db.yml)
# and a notification (ansible/playbooks/notify_servicenow_violations.yml).

cat > workflow_definition.json <<'EOF'
{
  "name": "Complete OPA Compliance Validation",
  "description": "Full compliance validation workflow with OPA",
  "organization": ORGANIZATION_ID,
  "inventory": INVENTORY_ID
}
EOF

curl -X POST "https://${AAP_HOST}/api/controller/v2/workflow_job_templates/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d @workflow_definition.json
```

---

## Retrieving OPA Results

The authoritative result of an assessment is the row that `aac_store_results` writes to `compliance_results` (`hostname`, `framework`, `policy_name`, `total_controls`, `passed_controls`, `failed_controls`, `compliance_percentage`, `compliant`, `violations`, `evaluation_timestamp`). Read it there when another system needs the result; see [Database architecture](../architecture/DATABASE_ARCHITECTURE.md). The functions below read the summary that the CIS RHEL 9 playbook prints in job output.

### Parse Job Output for OPA Data

```bash
# Function to extract OPA results from job output
extract_opa_results() {
  JOB_ID=$1

  # Get stdout
  OUTPUT=$(curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
    -H "Authorization: Bearer ${AAP_TOKEN}" \
    --insecure)

  # Extract the status line and the control counts
  echo "$OUTPUT" | grep -oE "Compliance Status: [A-Z-]+" | head -1
  echo "$OUTPUT" | grep -oE "Passed / Failed: [0-9]+ / [0-9]+" | head -1
  echo "$OUTPUT" | grep -oE "Compliance: [0-9.]+%" | head -1
}

# Use it
extract_opa_results 123
```

### Extract Results to JSON

```bash
# Extract OPA results and format as JSON
get_opa_results_json() {
  JOB_ID=$1

  OUTPUT=$(curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
    -H "Authorization: Bearer ${AAP_TOKEN}" \
    --insecure)

  # Parse and create JSON. Anything other than an explicit COMPLIANT is false.
  COMPLIANT=$(echo "$OUTPUT" | grep -q "Compliance Status: COMPLIANT" && echo "true" || echo "false")
  FAILED=$(echo "$OUTPUT" | grep -oE "Passed / Failed: [0-9]+ / [0-9]+" | head -1 | awk '{print $NF}')

  cat <<EOF
{
  "job_id": ${JOB_ID},
  "compliant": ${COMPLIANT},
  "failed_controls": ${FAILED:-null},
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
}

# Use it
get_opa_results_json 123 | jq '.'
```

---

## Complete Examples

### Example 1: Simple Compliance Check

```bash
#!/bin/bash
# Simple compliance check via AAP API

set -e

AAP_HOST="<controller-host>"
: "${AAP_TOKEN:?export AAP_TOKEN first}"
TEMPLATE_ID="<job-template-id>"

echo "=== Launching Compliance Check ==="

# Launch job
RESPONSE=$(curl -s -X POST "https://${AAP_HOST}/api/controller/v2/job_templates/${TEMPLATE_ID}/launch/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  -H "Content-Type: application/json" \
  --insecure \
  -d '{}')

JOB_ID=$(echo "$RESPONSE" | jq -r '.job')
echo "Job ID: $JOB_ID"

echo "=== Waiting for job to complete ==="

# Wait for completion
while true; do
  STATUS=$(curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/" \
    -H "Authorization: Bearer ${AAP_TOKEN}" \
    --insecure | jq -r '.status')

  echo "Status: $STATUS"

  if [[ "$STATUS" == "successful" ]] || [[ "$STATUS" == "failed" ]]; then
    break
  fi

  sleep 5
done

echo "=== Retrieving OPA Results ==="

# Get the compliance summary
curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | grep -oE "Compliance Status: [A-Z-]+|Passed / Failed: [0-9]+ / [0-9]+|Compliance: [0-9.]+%"

echo "=== Complete ==="
```

### Example 2: Compliance Check with Result Processing

```bash
#!/bin/bash
# Advanced compliance check with result processing

AAP_HOST="<controller-host>"
: "${AAP_TOKEN:?export AAP_TOKEN first}"
TEMPLATE_ID="<job-template-id>"

# Launch job
launch_compliance_check() {
  curl -s -X POST "https://${AAP_HOST}/api/controller/v2/job_templates/${TEMPLATE_ID}/launch/" \
    -H "Authorization: Bearer ${AAP_TOKEN}" \
    -H "Content-Type: application/json" \
    --insecure \
    -d '{}' | jq -r '.job'
}

# Wait for job
wait_for_job() {
  JOB_ID=$1

  while true; do
    STATUS=$(curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/" \
      -H "Authorization: Bearer ${AAP_TOKEN}" \
      --insecure | jq -r '.status')

    if [[ "$STATUS" == "successful" ]] || [[ "$STATUS" == "failed" ]]; then
      echo "$STATUS"
      return
    fi

    sleep 5
  done
}

# Extract OPA results
extract_results() {
  JOB_ID=$1

  OUTPUT=$(curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
    -H "Authorization: Bearer ${AAP_TOKEN}" \
    --insecure)

  # Parse results. Anything other than an explicit COMPLIANT is false.
  if echo "$OUTPUT" | grep -q "Compliance Status: COMPLIANT"; then
    COMPLIANT="true"
  else
    COMPLIANT="false"
  fi

  COUNTS=$(echo "$OUTPUT" | grep -oE "Passed / Failed: [0-9]+ / [0-9]+" | head -1)
  PASSED=$(echo "$COUNTS" | awk '{print $4}')
  FAILED=$(echo "$COUNTS" | awk '{print $6}')

  # Create result JSON
  cat <<EOF
{
  "job_id": ${JOB_ID},
  "compliant": ${COMPLIANT},
  "passed_controls": ${PASSED:-null},
  "failed_controls": ${FAILED:-null},
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
}

# Main execution
echo "Launching compliance check..."
JOB_ID=$(launch_compliance_check)
echo "Job ID: $JOB_ID"

echo "Waiting for completion..."
STATUS=$(wait_for_job $JOB_ID)
echo "Job completed with status: $STATUS"

echo "Extracting results..."
RESULTS=$(extract_results $JOB_ID)

echo "Results:"
echo "$RESULTS" | jq '.'

# Save results
echo "$RESULTS" > "compliance_results_${JOB_ID}.json"
echo "Results saved to: compliance_results_${JOB_ID}.json"

# Check compliance
if echo "$RESULTS" | jq -e '.compliant == true' > /dev/null; then
  echo "✓ SYSTEM IS COMPLIANT"
  exit 0
else
  echo "✗ SYSTEM IS NON-COMPLIANT"
  echo "Failed controls:"
  echo "$RESULTS" | jq '.failed_controls'
  exit 1
fi
```

### Example 3: Python Script

```python
#!/usr/bin/env python3
"""
OPA Compliance Check via AAP API
"""

import os
import re
import requests
import time
import json
import sys
from urllib3.exceptions import InsecureRequestWarning

# Disable SSL warnings for self-signed certs
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

class AAPOPAClient:
    def __init__(self, host, token):
        self.host = host
        self.token = token
        self.base_url = f"https://{host}/api/controller/v2"
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json"
        }

    def launch_job(self, template_id, extra_vars=None):
        """Launch a job template"""
        url = f"{self.base_url}/job_templates/{template_id}/launch/"
        data = {}

        if extra_vars:
            data['extra_vars'] = extra_vars

        response = requests.post(
            url,
            headers=self.headers,
            json=data,
            verify=False
        )
        response.raise_for_status()

        return response.json()['job']

    def wait_for_job(self, job_id, poll_interval=5):
        """Wait for job to complete"""
        url = f"{self.base_url}/jobs/{job_id}/"

        while True:
            response = requests.get(url, headers=self.headers, verify=False)
            response.raise_for_status()

            status = response.json()['status']
            print(f"Job {job_id} status: {status}")

            if status in ['successful', 'failed']:
                return status

            time.sleep(poll_interval)

    def get_job_output(self, job_id):
        """Get job output"""
        url = f"{self.base_url}/jobs/{job_id}/stdout/?format=txt"
        response = requests.get(url, headers=self.headers, verify=False)
        response.raise_for_status()

        return response.text

    def parse_opa_results(self, output):
        """Parse OPA results from job output"""
        results = {
            'compliant': False,
            'passed_controls': None,
            'failed_controls': None
        }

        # Anything other than an explicit COMPLIANT is non-compliant
        if re.search(r'Compliance Status: COMPLIANT', output):
            results['compliant'] = True

        counts = re.search(r'Passed / Failed: (\d+) / (\d+)', output)
        if counts:
            results['passed_controls'] = int(counts.group(1))
            results['failed_controls'] = int(counts.group(2))

        return results

def main():
    # Configuration
    AAP_HOST = "<controller-host>"
    AAP_TOKEN = os.environ["AAP_TOKEN"]
    TEMPLATE_ID = int(os.environ["AAP_TEMPLATE_ID"])

    # Create client
    client = AAPOPAClient(AAP_HOST, AAP_TOKEN)

    print("=== Launching Compliance Check ===")

    # Launch job
    job_id = client.launch_job(TEMPLATE_ID)
    print(f"Job ID: {job_id}")

    # Wait for completion
    print("\n=== Waiting for Job Completion ===")
    status = client.wait_for_job(job_id)
    print(f"Job completed with status: {status}")

    # Get output
    print("\n=== Retrieving OPA Results ===")
    output = client.get_job_output(job_id)

    # Parse results
    results = client.parse_opa_results(output)

    print("\n=== Results ===")
    print(json.dumps(results, indent=2))

    # Save results
    filename = f"compliance_results_{job_id}.json"
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"\nResults saved to: {filename}")

    # Exit code based on compliance
    if results['compliant']:
        print("\n✓ SYSTEM IS COMPLIANT")
        sys.exit(0)
    else:
        print("\n✗ SYSTEM IS NON-COMPLIANT")
        print(f"Failed controls: {results['failed_controls']}")
        sys.exit(1)

if __name__ == '__main__':
    main()
```

---

## API Reference Summary

### Key AAP API Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/api/controller/v2/job_templates/` | GET | List job templates |
| `/api/controller/v2/job_templates/{id}/` | GET | Get template details |
| `/api/controller/v2/job_templates/{id}/launch/` | POST | Launch job |
| `/api/controller/v2/jobs/{id}/` | GET | Get job status |
| `/api/controller/v2/jobs/{id}/stdout/` | GET | Get job output |
| `/api/controller/v2/jobs/{id}/cancel/` | POST | Cancel running job |
| `/api/controller/v2/workflow_job_templates/` | GET/POST | Workflow templates |
| `/api/controller/v2/workflow_job_templates/{id}/workflow_nodes/` | GET/POST | Workflow nodes |
| `/api/controller/v2/workflow_job_template_nodes/{id}/success_nodes/` | POST | Workflow edges (also `failure_nodes/`, `always_nodes/`) |
| `/api/gateway/v1/tokens/` | POST | Create an API token |
| `/api/controller/v2/inventories/{id}/ad_hoc_commands/` | POST | Ad-hoc commands |

### Common Query Parameters

```bash
# Pagination
?page=1&page_size=20

# Filtering
?name__icontains=compliance
?status=successful

# Ordering
?order_by=-created

# Format
?format=json
?format=txt
```

---

## Troubleshooting

### Issue: Token Authentication Failed

```bash
# Verify token is valid
curl -X GET "https://${AAP_HOST}/api/controller/v2/me/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure

# If failed, create new token (see Authentication, Option B)
curl -X POST "https://${AAP_HOST}/api/gateway/v1/tokens/" \
  -H "Content-Type: application/json" \
  -u "<aap-user>:${AAP_PASSWORD}" \
  --insecure \
  -d '{"description": "New token", "scope": "write"}'
```

### Issue: Job Template Not Found

```bash
# List all templates to find correct ID
curl -X GET "https://${AAP_HOST}/api/controller/v2/job_templates/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '.results[] | {id: .id, name: .name}'
```

### Issue: OPA Results Not in Output

The summary is printed only after OPA has answered. When OPA is unreachable or its report is incomplete, the playbook fails at the task `Refuse to fabricate a result when OPA did not answer` and the job status is `failed`.

```bash
# Check the job status first
curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | jq '{status: .status, failed: .failed}'

# Then look for the fail-closed message in the output
curl -s -X GET "https://${AAP_HOST}/api/controller/v2/jobs/${JOB_ID}/stdout/?format=txt" \
  -H "Authorization: Bearer ${AAP_TOKEN}" \
  --insecure | grep -i "OPA did not return an evaluation"
```

If that message appears, check that the OPA service is healthy and that policies are loaded (job template `AAC - Load OPA Policies`).

---

## Best Practices

1. **Use API tokens** instead of username/password
2. **Set reasonable timeouts** when polling job status
3. **Implement retry logic** for API calls
4. **Read results from the database** (`compliance_results`) when another system depends on them; job output is a summary
5. **Let the playbook store results** through `aac_store_results`; do not write evidence from API clients
6. **Use workflow templates** for complex validation scenarios
7. **Monitor API rate limits** and implement backoff

---

## Next Steps

1. ✅ Set up AAP API authentication
2. ✅ Create compliance check job template
3. ✅ Test launching jobs via API
4. ✅ Read OPA results from job output and the database
5. ⬜ Build automated compliance monitoring
6. ⬜ Integrate with CI/CD pipelines
7. ⬜ Create compliance dashboard

---

**Your AAP API Endpoint**: `https://<controller-host>/api/controller/v2/`

**OPA is queried by the assessment playbook** each time the job runs; no plugin or controller setting is involved.
