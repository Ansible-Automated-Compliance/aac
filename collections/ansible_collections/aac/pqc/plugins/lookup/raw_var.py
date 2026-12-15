# -*- coding: utf-8 -*-
"""A variable as it was given, as JSON text, without templating it.

    {{ lookup('aac.pqc.raw_var', 'pqc_import_document') }}               -> JSON text, or nothing
    {{ lookup('aac.pqc.raw_var', 'pqc_import_document', exists=true) }}  -> true / false

WHY. A document that reaches a play as a variable (an AAP workflow artifact, an
extra var) is untrusted data. Ansible templates a variable when a playbook
names it, including `x is defined` and, from ansible-core 2.19, `vars['x']`:
any "{{ lookup('pipe', ...) }}" inside the document would run on the
controller. This lookup reads the variable from the plugin's variable table,
where it is still as given, and returns it as JSON text. Text returned by a
lookup is not a template, and the import filters parse it themselves and
refuse a document that holds template text at all. The document is never named
in a Jinja expression.
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = """
name: raw_var
short_description: A variable as it was given, as JSON text, never templated
description:
  - Returns the named variable serialised as JSON without templating it, so that an untrusted
    document handed over as a variable is never evaluated.
options:
  _terms:
    description: Variable names.
    required: true
  exists:
    description: Return whether the variable is set instead of its value.
    type: bool
    default: false
"""

import json

from ansible.plugins.lookup import LookupBase


def _plain(value):
    return str(value)


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        exists = bool(kwargs.get("exists", False))
        table = variables if variables is not None else {}
        out = []
        for name in terms:
            present = name in table
            if exists:
                out.append(present)
            elif present:
                out.append(json.dumps(table[name], default=_plain))
        return out
