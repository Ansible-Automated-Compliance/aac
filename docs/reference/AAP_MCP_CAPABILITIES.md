# AAP MCP Server Capabilities

**Product:** Ansible Automated Compliance (AAC)
**Component:** AAP MCP Server
**Version:** 1.1
**Last reviewed:** 2026-12-15
**Endpoint:** `http://<mcp-host>:8004/mcp` (streamable HTTP; `/sse` returns 404)

> [!NOTE]
> **Not re-verified (2026-12-15):** the per-category rows of the two capability tables below — each tool is generated at start-up from the AAP Controller OpenAPI document mounted into the container (`/app/aap-controller-api.json`), which is not in this repository, so the exact tool list depends on the controller version it was taken from. The rules that decide which operations become tools, the blocked operations, the policy check and the endpoint were checked against `services/mcp-server/server_opa.py` and `ansible/roles/aac_mcp_server/`. Everything else was checked against the tree on that date.

---

## Overview

The AAP MCP server (`services/mcp-server/server_opa.py`, deployed by the `aac_mcp_server` role) exposes the Ansible Automation Platform Controller API through the Model Context Protocol (MCP), giving an MCP client such as Claude Code governed read and write access to AAP.

Three layers decide what an agent can do:

1. **Tool list.** Tools are generated from the Controller OpenAPI document. Only `GET` and `POST` operations become tools (`PUT`, `PATCH` and `DELETE` are never offered), and a fixed list of privileged `POST` operations is removed (see *What Is NOT Available*).
2. **Policy check on every call.** Each tool call is sent to OPA (`/v1/data/ai_governance/mcp/response`, policy in `policies/governance/mcp/`) with the tool name, its arguments and the agent identity. A deny, a timeout or an unreachable OPA refuses the call. There is no setting that turns this off.
3. **Decision log.** Every verdict, allow or deny, is written append-only to `ai_action_log` in the compliance database when `aac_mcp_decision_log_dsn` is set; with `aac_mcp_decision_log_required: true` a call that cannot be logged is refused.

The tables below list what the Controller API offers through `GET` and `POST`; whether a given call is allowed is decided by the policy at call time.

---

## Read / Query Capabilities

| Category | What You Can Do |
|----------|----------------|
| **Jobs** | List jobs, read job details, get stdout, get job events, get host summaries |
| **Job Templates** | List, read, get launch config, list associated credentials/schedules/labels |
| **Workflow Jobs** | List, read, get workflow nodes and their status |
| **Workflow Job Templates** | List, read, get nodes/labels/schedules |
| **Inventories** | List, read, get hosts/groups/sources, get inventory script/tree |
| **Hosts** | List, read, get ansible_facts, get groups, get job history |
| **Groups** | List, read, get children groups and member hosts |
| **Projects** | List, read, get available playbooks, get schedules |
| **Credentials** | List, read, get owners and input sources (secret values are never returned by the Controller API) |
| **Execution Environments** | List, read, get associated job templates |
| **Schedules** | List, read, get jobs run from a schedule |
| **Organizations / Teams / Users** | List, read, get role assignments and permissions |
| **Instances / Instance Groups** | List, read, get health status and capacity |
| **Roles / RBAC** | List role definitions, read user and team assignments |
| **Activity Stream** | Full audit trail of all AAP actions |
| **Dashboard / Metrics** | Job graphs, metrics endpoint |
| **Notifications** | List notification templates and notification history |
| **Config / Settings** | Read AAP system settings by category |
| **Feature Flags** | Read current feature flag state |

---

## Write / Execute Capabilities

| Category | What You Can Do |
|----------|----------------|
| **Launch Jobs** | Launch a job template (with extra vars and survey answers), relaunch, create schedules from jobs |
| **Launch Workflows** | Launch workflow job templates, relaunch, approve or deny workflow approval nodes |
| **Ad-hoc Commands** | Run ad-hoc Ansible modules on inventory hosts, cancel, relaunch |
| **Sync Operations** | Trigger project sync (git pull), trigger inventory source sync |
| **Create Job Templates** | Create templates, add credentials, add labels/instance groups, set survey spec |
| **Create Workflow Templates** | Create workflow templates, add nodes, link nodes (success/failure/always), copy workflows |
| **Create Inventories & Hosts** | Create inventories, add hosts and groups, bulk-create or bulk-delete hosts |
| **Create Projects** | Create SCM-backed projects (GitHub, GitLab, etc.) |
| **Create Schedules** | Create recurring schedules for templates, workflows, projects, and inventory sources |
| **Create Instance Groups** | Create instance groups, add execution nodes |
| **Create Notifications** | Create notification templates (email, Slack, webhook, PagerDuty), send test notifications |
| **Bulk Operations** | Bulk-create hosts, bulk-delete hosts, bulk-launch multiple jobs simultaneously |
| **RBAC Assignments** | Create user role assignments, create team role assignments |

---

## What Is NOT Available

| Limitation | Workaround |
|-----------|-----------|
| Cannot edit existing resources (`PUT` and `PATCH` are not offered) | Use the AAP UI, the API or configuration as code |
| Cannot delete resources (`DELETE` is not offered) | Use the AAP UI or the API |
| Cannot create or change credentials, or test them | Use the AAP UI or configuration as code |
| Cannot create or change users, organizations, organization admins or teams | Use the AAP UI or configuration as code |
| Cannot create or change execution environments | Use the AAP UI or configuration as code |
| Cannot change system settings or post to the `config` endpoint | Use the AAP UI |
| Cannot cancel a job or a workflow job | Use the AAP UI |
| No direct SSH / shell access to managed hosts | Use ad-hoc commands via MCP, where the policy allows them |
| No direct PostgreSQL queries | Use AAC playbooks that query the database |
| No file system access on the AAP controller | Use AAP job templates to write files |

The blocked operations are the `BLOCKED_OPERATIONS` list in `services/mcp-server/server_opa.py`.

---

## Common MCP Workflows

### Run a Compliance Assessment
1. Launch job template — get job ID
2. Poll job status until `successful` or `failed`
3. Retrieve stdout for full playbook output

### Create a New Job Template and Launch It
1. Create job template (playbook, inventory, execution environment)
2. Attach credentials
3. Set survey spec if needed
4. Launch template — get job ID

### Sync Project and Launch
1. Trigger project update (git pull)
2. Poll project update status until complete
3. Launch dependent job templates

### Bulk Host Onboarding
1. Create inventory
2. Bulk-create hosts with variables
3. Create groups and assign hosts
4. Launch job template against new inventory

---

## Authentication

All MCP tool calls are authenticated with a Bearer token passed in the `Authorization` header of the MCP connection. The server validates it against the AAP gateway as a gateway token or JWT, so the caller acts with the permissions of the AAP user the token belongs to. Use a token for a user with only the roles the agent needs.

The server's own token is kept in `mcp.env` in the server's application directory on the MCP host (written by the role, never placed on the command line) and is rotated by `ansible/playbooks/rotate_mcp_token.yml`. An MCP client keeps its token in its own configuration (for Claude Code, the `headers.Authorization` field of the server entry).

One deployed server serves one agent identity (`aac_mcp_agent_id`); that identity is what the policy sees as `input.agent` and what the decision log records.

---

*Generated: 2026-03-18 (AAC v2.3.1, AAP 2.6). Revised 2026-12-15 against AAC 2.8.0; AAP 2.6 and later are supported, 2.7 is the reference.*
