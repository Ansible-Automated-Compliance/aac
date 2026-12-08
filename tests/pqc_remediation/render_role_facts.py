#!/usr/bin/env python3
"""Render the set_fact tasks of an aac.pqc remediation role with Ansible's own
templating engine: no playbook run, no host.

Usage: render_role_facts.py <request.json>
  request.json  {"file": "<task file>", "task": "<task name>", "vars": {...}}
Prints the rendered set_fact mapping as JSON; for an assert task, each
condition and whether it holds. The collection's filters are
resolved the way a job resolves them, through ANSIBLE_COLLECTIONS_PATH, which
the caller sets to the repository's collections/ directory.
"""
import json
import os
import sys

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar

try:
    # ansible-core 2.19 and later template only text marked as a trusted template.
    from ansible.template import trust_as_template
except ImportError:
    trust_as_template = None


def _trusted(value):
    if trust_as_template is None:
        return value
    if isinstance(value, str):
        return trust_as_template(value)
    if isinstance(value, dict):
        return {k: _trusted(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_trusted(v) for v in value]
    return value


def _walk(tasks):
    for task in tasks or []:
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key))
        yield task


def main():
    request = json.load(open(sys.argv[1]))
    # a job gets this from the CLI start-up; a bare Templar has no collection finder yet
    from ansible.plugins.loader import init_plugin_loader
    init_plugin_loader([p for p in os.environ.get("ANSIBLE_COLLECTIONS_PATH", "").split(os.pathsep) if p])
    tasks = yaml.safe_load(open(request["file"]))
    task = next(t for t in _walk(tasks) if t.get("name") == request["task"])
    if "ansible.builtin.assert" in task:
        # each condition is evaluated the way `that` evaluates it; the answer is {condition: bool}
        body = {c: "{{ (%s) | bool }}" % c for c in task["ansible.builtin.assert"]["that"]}
    else:
        body = task.get("ansible.builtin.set_fact") or task["vars"]  # an include's vars are rendered the same way
    variables = dict(request["vars"])
    rendered = Templar(loader=DataLoader(), variables=variables).template(_trusted(body))
    json.dump(rendered, sys.stdout, default=str)


if __name__ == "__main__":
    main()
