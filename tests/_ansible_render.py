"""Render Ansible task expressions with Ansible's own templating engine.

Shared by the tests that prove a mapper or a role computes what it should
without a playbook run, a host, OPA or a database: the task's `vars` are
rendered in order, then the requested `set_fact` keys.

ansible-core 2.19 and later only render strings marked as trusted templates;
the task file's own expressions are marked, the host data never is.
"""
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar

try:  # ansible-core 2.19+
    from ansible.template import trust_as_template
except ImportError:  # older ansible-core renders every string
    def trust_as_template(value):
        return value


def trust(obj):
    if isinstance(obj, str):
        return trust_as_template(obj)
    if isinstance(obj, dict):
        return {k: trust(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [trust(v) for v in obj]
    return obj


def template(expr, ctx):
    return Templar(loader=DataLoader(), variables=ctx).template(trust(expr))


def render_set_fact(task, ctx, module="set_fact"):
    """Render one set_fact task: its vars in order, then every fact it sets.

    Returns the facts it sets. Facts are rendered against the context as it
    was before the task ran (as Ansible does), not against each other.
    """
    ctx = dict(ctx)
    for key, expr in (task.get("vars") or {}).items():
        ctx[key] = template(expr, ctx)
    return {key: template(expr, ctx) for key, expr in task[module].items()}


def truthy(value):
    """Ansible's `| bool` for a rendered `when:` expression."""
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "on")
    return bool(value)


def when_true(task, ctx):
    """True when every `when:` condition of the task holds in ctx."""
    conds = task.get("when", [])
    if not isinstance(conds, list):
        conds = [conds]
    ctx = dict(ctx)
    for key, expr in (task.get("vars") or {}).items():
        ctx[key] = template(expr, ctx)
    return all(truthy(template("{{ (" + str(c) + ") | bool }}", ctx)) if isinstance(c, str) else bool(c) for c in conds)
