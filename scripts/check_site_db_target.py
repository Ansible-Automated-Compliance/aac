#!/usr/bin/env python3
"""Check that a database target is the one in the site configuration.

A task that trusts what it reads from the evidence database must not be pointed
at another database by a launch-time variable. ansible/tasks/pqc_change_gate.yml
runs this before it connects; the task fails on a non-zero exit, which no
variable can override.

    check_site_db_target.py --site-config <path> --host <pg_host> --port <pg_port>
                            --db <pg_db> --user <pg_user>

Every field that selects the data source is compared: host, port, database
and user.

Exit 0  host, port, database and user equal the file's pg_host, pg_port
        (default 5432), pg_db (default compliance) and pg_user (default
        postgres), the defaults the evidence store uses.
Exit 0  the file does not exist. site_config.yml is git-ignored and absent
        from an AAP project checkout, so there is nothing to compare against.
        The caller then trusts the job's own connection settings exactly as
        the evidence writers do. Those settings must come from an AAP
        credential or the inventory, and the job template must not prompt for
        variables on launch. The message printed says so.
Exit 2  a field differs, or the file exists and a value cannot be read from
        it. A value written as a reference to another key of the same file
        ("{{ aac_host }}") is followed; a reference the file cannot resolve
        fails, because the target cannot be verified.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

import yaml

_REF = re.compile(r"^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$")


class SiteTargetError(ValueError):
    pass


def resolve(config, key, default=None):
    """The literal value of `key`, following whole-value references within the file."""
    value = config.get(key, default)
    for _hop in range(8):
        if not isinstance(value, str):
            break
        ref = _REF.match(value.strip())
        if not ref:
            break
        if ref.group(1) not in config:
            raise SiteTargetError("%s refers to %s, which the site configuration does not set" % (key, ref.group(1)))
        value = config[ref.group(1)]
    if value is None or (isinstance(value, str) and ("{{" in value or "{%" in value or not value.strip())):
        raise SiteTargetError("%s cannot be read as a literal from the site configuration" % key)
    return value


NO_SITE_FILE = (
    "no site configuration file, so there is nothing to compare against: this job's own "
    "connection settings are trusted exactly as the evidence writers trust them. They must "
    "come from an AAP credential or the inventory, and the job template must not prompt for "
    "variables on launch."
)


def check(site_config, host, port, db, user):
    path = pathlib.Path(site_config)
    if not path.exists():
        return NO_SITE_FILE
    try:
        config = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise SiteTargetError("the site configuration cannot be read: %s" % exc)
    if not isinstance(config, dict):
        raise SiteTargetError("the site configuration is not a mapping")
    want_host = str(resolve(config, "pg_host")).strip().lower().rstrip(".")
    try:
        want_port = int(str(resolve(config, "pg_port", 5432)).strip())
        got_port = int(str(port).strip())
    except ValueError:
        raise SiteTargetError("the database port is not a number")
    got_host = str(host).strip().lower().rstrip(".")
    want_db = str(resolve(config, "pg_db", "compliance")).strip()
    want_user = str(resolve(config, "pg_user", "postgres")).strip()
    got = (got_host, got_port, str(db).strip(), str(user).strip())
    want = (want_host, want_port, want_db, want_user)
    if got != want:
        raise SiteTargetError(
            "the database target %s:%s/%s as %s is not the one in the site configuration (%s:%s/%s as %s)"
            % (got + want)
        )
    return "database target matches the site configuration"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--site-config", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--user", required=True)
    args = parser.parse_args(argv)
    try:
        print(check(args.site_config, args.host, args.port, args.db, args.user))
    except SiteTargetError as exc:
        print("check_site_db_target: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
