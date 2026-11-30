#!/usr/bin/env python3
"""One name for each database connection setting, defined in one place.

The five settings are pg_host, pg_port, pg_db, pg_user and pg_password. Their
defaults live in ansible/roles/aac_db_connection/defaults/main.yml and nowhere
else. This check fails when:

  1. an older spelling is used (db_host, postgres_db, pg_database,
     compliance_db_name, ...);
  2. a playbook defines one of the five itself (a play-level or task-level
     `pg_port: 5432`), which would silently outrank the operator's inventory;
  3. a use carries its own fallback (`pg_port | default(5432)`), which is how
     two default ports came to exist. Testing for "not set" is still allowed:
     `pg_host | default('', true)` and `pg_password | default(omit)`;
  4. a play uses the settings without listing the aac_db_connection role;
  5. a table is created in more than one file.

Usage: python3 scripts/check_db_connection.py
  exit 0 = clean; exit 1 = findings
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLE = "aac_db_connection"
PG = r"pg_(?:host|port|db|user|password)"

ALIASES = re.compile(
    r"(?<![A-Za-z0-9_.])("
    r"pg_database|db_(?:host|port|name|user|password)"
    r"|postgres_(?:host|port|db|database)"
    r"|compliance_db_(?:host|port|name|user|password)"
    r")(?![A-Za-z0-9_])"
)

# (path prefix, reason). A prefix that names one file exempts that file only.
ALIAS_ALLOW = [
    ("ansible/roles/aac_db_connection/", "the one place the older compliance_db_* names are read"),
    ("ansible/vars/vault_secrets", "the stored secret keeps its name so existing vaults keep working"),
    ("ansible/vars/vault_rhpds", "the stored secret keeps its name so existing vaults keep working"),
    ("ansible/playbooks/install_preflight.yml", "checks the vault entry by its stored name"),
    ("ansible/playbooks/verify_install.yml", "checks the vault entry by its stored name"),
    ("ansible/playbooks/fresh_install_05_install_aac.yml", "reads the vault entry by its stored name"),
    ("ansible/playbooks/aac_comply_runtime_allow.yml", "demo application variables, not the AAC database"),
    ("ansible/playbooks/aac_comply_runtime_demo.yml", "demo application variables, not the AAC database"),
    ("ansible/files/evidence_append_only.sql", "db_user is a column of evidence_maintenance_log"),
    ("ansible/playbooks/verify_evidence_chain.yml", "db_user is a column of evidence_maintenance_log"),
    ("install/existing-aap/", "the credential type injects the older password name beside pg_password"),
    ("collections/ansible_collections/aac/m365/", "standalone collection: honours the older name as a fallback"),
]

SCAN_DIRS = ["ansible", "extensions", "collections", "install"]
SUFFIXES = (".yml", ".yaml", ".j2", ".sql")

DEFINITION = re.compile(rf"^\s*(?:-\s+)?({PG})\s*:\s*(\S.*)?$")
DEF_DIRS = ("ansible/playbooks/", "ansible/tasks/", "extensions/")
INLINE = re.compile(rf"(?<![A-Za-z0-9_])({PG})\s*\|\s*default\(\s*(?!omit\b|''\s*,\s*true\s*\))")
CREATE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)", re.I)
# Tasks files that use the settings: the play that includes one needs the role.
TASKS_DIR = "ansible/tasks/"


def tracked(*dirs: str) -> list[str]:
    out = subprocess.check_output(["git", "ls-files", *dirs], cwd=ROOT, text=True)
    return [f for f in out.split("\n") if f]


def allowed(path: str) -> bool:
    return any(path.startswith(prefix) for prefix, _ in ALIAS_ALLOW)


def plays(lines: list[str]) -> list[tuple[int, list[str]]]:
    starts = [i for i, line in enumerate(lines) if re.match(r"^- \S", line)]
    return [
        (start, lines[start : (starts[n + 1] if n + 1 < len(starts) else len(lines))])
        for n, start in enumerate(starts)
    ]


def main() -> int:
    findings: list[str] = []
    files = [f for f in tracked(*SCAN_DIRS) if f.endswith(SUFFIXES)]
    tasks_using = {
        Path(f).name
        for f in files
        if f.startswith(TASKS_DIR) and re.search(PG, (ROOT / f).read_text(errors="replace"))
    }

    for f in files:
        text = (ROOT / f).read_text(errors="replace")
        lines = text.split("\n")
        in_role = f.startswith(f"ansible/roles/{ROLE}/")
        for n, line in enumerate(lines, 1):
            code = line.split(" #", 1)[0] if not line.lstrip().startswith("#") else ""
            if not allowed(f):
                m = ALIASES.search(code)
                if m:
                    findings.append(f"{f}:{n}: older name '{m.group(1)}' (use the pg_* name)")
            if in_role:
                continue
            if f.startswith(DEF_DIRS) and DEFINITION.match(code):
                findings.append(f"{f}:{n}: defines {DEFINITION.match(code).group(1)} (set it in the inventory, a profile or the credential)")
            # An inventory is read outside any play, so it cannot lean on the role.
            m = None if f.startswith("ansible/inventory/") else INLINE.search(code)
            if m:
                findings.append(f"{f}:{n}: {m.group(1)} carries its own fallback (the default lives in the {ROLE} role)")

        if f.startswith("ansible/playbooks/") and f.endswith(".yml"):
            for start, body in plays(lines):
                joined = "\n".join(body)
                if "hosts:" not in joined:
                    continue
                uses = re.search(PG, joined) or any(t in joined for t in tasks_using)
                if uses and ROLE not in joined:
                    findings.append(f"{f}:{start + 1}: play uses the connection settings without the {ROLE} role")

    created: dict[str, set[str]] = {}
    for f in tracked("ansible", "scripts", "install", "collections", "services"):
        if not f.endswith((".yml", ".sql", ".sh", ".py", ".j2")) or f == "scripts/check_db_connection.py":
            continue
        for m in CREATE.finditer((ROOT / f).read_text(errors="replace")):
            created.setdefault(m.group(1).lower(), set()).add(f)
    for table, where in sorted(created.items()):
        if len(where) > 1:
            findings.append(f"table {table} is created in {len(where)} files: {', '.join(sorted(where))}")

    for line in findings:
        print(line)
    print(f"{len(findings)} finding(s)" if findings else "database connection settings: clean")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
