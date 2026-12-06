# aac_db_connection

The one definition of how AAC reaches its PostgreSQL database. The role holds defaults and
runs no tasks.

## The five settings

| Setting | Default | Notes |
|---|---|---|
| `pg_host` | `aac_host`, when that is set | No other default. A task that uses it unset stops and says where to set it |
| `pg_port` | `5432` | The port the installer publishes |
| `pg_db` | `compliance` | |
| `pg_user` | `postgres` | The database owner. Evidence is written as `aac_evidence_writer_user` when that is configured |
| `pg_password` | none | From the vault or the Postgresql credential. Never on a command line |

## Where to set them

Role defaults are the lowest precedence in Ansible, so a value from any of these wins:

1. the inventory (`[all:vars]` in `install/aac-install-inventory`),
2. a profile under `ansible/vars/profiles/` or a local `site_config.yml`,
3. the **Postgresql** credential in AAP, which injects all five as extra vars,
4. `-e` on the command line (not for the password).

## Rules for playbooks and roles

- A play that talks to the database lists the role and uses the five names as they are:

  ```yaml
  roles:
    - role: aac_db_connection
  tasks:
    - community.postgresql.postgresql_query:
        login_host: "{{ pg_host }}"
        login_port: "{{ pg_port }}"
        login_db: "{{ pg_db }}"
        login_user: "{{ pg_user }}"
        login_password: "{{ pg_password }}"
  ```

- A role that talks to the database names `aac_db_connection` under `dependencies` in its
  `meta/main.yml`. Its own connection variables (`aac_result_pg_host`, `findings_pg_port`) default
  to the five settings.
- Nothing else gives the five a value or a fallback. No `pg_port: 5432` in a play, no
  `pg_port | default(5432)` at a use. A play that treats the database as optional may test for it:
  `pg_host | default('', true) | length > 0`, `pg_password | default(omit)`.
- One spelling. `db_host`, `postgres_db`, `pg_database` and `compliance_db_name` are not used.

`scripts/check_db_connection.py` enforces these rules and runs with the test suite
(`tests/test_db_connection_settings.py`).

## Older names

`compliance_db_host`, `compliance_db_port`, `compliance_db_name`, `compliance_db_user` and
`compliance_db_password` are still read, in this role only, so an existing vault, inventory or
credential keeps working. The vault example keeps `compliance_db_password` as the stored name for
the same reason. New configuration should set the `pg_*` names.
