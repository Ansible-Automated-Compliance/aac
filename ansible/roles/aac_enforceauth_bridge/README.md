# aac_enforceauth_bridge

**Last reviewed:** 2026-12-15

Deploys the **AAC Compliance-State API** — a read-only service that exposes the
latest compliance assessment per host as runtime authorization context for
EnforceAuth. AAC enforces policy on *state*; EnforceAuth enforces at *runtime*;
this bridge lets EnforceAuth's OPA read AAC state when deciding whether an identity
(human or AI agent) may act on a host.

Full integration write-up: [`integrations/enforceauth/`](../../../integrations/enforceauth/).

## What it does

1. Syncs the API source (`integrations/enforceauth/app/`) to `aac_eauth_app_dir` on `aac_host`.
2. Writes `compliance-state.env` with the read-only `compliance_reader` password (`0600`, `no_log`).
3. Builds the image from `Containerfile` via rootless `podman build`.
4. Runs the container on port 8090 with `--restart=always`.
5. Polls `/health` (200 healthy, 503 = DB unreachable). A 503 prints a warning; it does not fail the play.
6. Installs and enables a user-level systemd unit (`container-aac-compliance-state.service`, with linger) so it survives reboots. Skipped when `aac_eauth_generate_systemd` is `false`.

Every task is delegated to `aac_host`, so the play itself runs on `localhost`.

## Requirements

- `aac_host`, `aap_ssh_user` (from `site_config.yml`). `aap_ssh_user` is the OS user that owns the rootless container; when it is not set the role falls back to `aapuser1` (`aac_eauth_run_user`).
- `compliance_reader_password` (from `vault_secrets.yml`)
- podman on `aac_host`; the `compliance_reader` role (created by `aac_compliance_db`)
- RHEL 8 or 9 on `aac_host` (`meta/main.yml`)

## Key variables

| Variable | Default | Purpose |
|---|---|---|
| `aac_eauth_port` | `8090` | Published port. It is mapped to the same port number inside the container, and the image listens on 8090 (`integrations/enforceauth/app/Containerfile`), so keep the default unless you change the image too |
| `aac_eauth_container_name` | `aac-compliance-state` | Container name; also names the systemd unit |
| `aac_eauth_image` | `aac-compliance-state:v1.0` | Built image tag |
| `aac_eauth_app_dir` | `/opt/aac-compliance-state` | Source + build dir on host |
| `aac_eauth_src_dir` | `{{ role_path }}/../../../integrations/enforceauth/app` | API source on the control node |
| `aac_eauth_run_user` | `{{ aap_ssh_user \| default('aapuser1') }}` | OS user that builds and runs the rootless container |
| `aac_eauth_db_host` | `host.containers.internal` | DB host as seen from the container (see the note below) |
| `aac_eauth_db_port` | `5432` | DB port |
| `aac_eauth_db_name` | `compliance` | Database name |
| `aac_eauth_db_user` | `compliance_reader` | Read-only DB role |
| `aac_eauth_db_password` | `{{ compliance_reader_password \| default('') }}` | Password of that role, from Ansible Vault |
| `aac_eauth_max_age_seconds` | `86400` | Assessments older than this are marked stale |
| `aac_eauth_generate_systemd` | `true` | Install the user systemd unit |

## Usage

```yaml
- hosts: localhost
  connection: local
  vars_files:
    - ../vars/site_config.yml          # paths relative to ansible/playbooks/
    - ../vars/vault_secrets.yml
  roles:
    - role: aac_enforceauth_bridge
```

Or run the packaged playbook: `ansible/playbooks/deploy_enforceauth_bridge.yml`.

> **Where the database is.** The default, `host.containers.internal`, reaches the
> podman `postgresql` container that `aac_compliance_db` deploys on `aac_host`. If
> your compliance DB runs somewhere else, for example in OpenShift
> (`compliance-db.aac.svc.cluster.local`), set `aac_eauth_db_host` (and
> `aac_eauth_db_port`) to an address the container can reach.
