#!/usr/bin/env python3
"""Check that a database host and port are the ones in the site configuration.

A task that trusts what it reads from the evidence database must not be pointed
at another database by a launch-time variable. ansible/tasks/pqc_change_gate.yml
runs this before it connects; the task fails on a non-zero exit, which no
variable can override.

    check_site_db_target.py --site-config <path> --host <pg_host> --port <pg_port>

Exit 0  the file does not exist (nothing to compare against), or host and
        port equal the file's pg_host and pg_port (port defaults to 5432).
Exit 2  they differ, or the file exists and the values cannot be read from
        it. A pg_host written as a reference to another key of the same file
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


def check(site_config, host, port):
    path = pathlib.Path(site_config)
    if not path.exists():
        return "no site configuration file; nothing to compare against"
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
    if got_host != want_host or got_port != want_port:
        raise SiteTargetError(
            "the database target %s:%s is not the one in the site configuration (%s:%s)"
            % (got_host, got_port, want_host, want_port)
        )
    return "database target matches the site configuration"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--site-config", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True)
    args = parser.parse_args(argv)
    try:
        print(check(args.site_config, args.host, args.port))
    except SiteTargetError as exc:
        print("check_site_db_target: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
