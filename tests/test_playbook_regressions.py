"""Regressions found by running the playbooks as scheduled AAP jobs."""
from pathlib import Path

import yaml

PLAYBOOKS = Path(__file__).resolve().parents[1] / "ansible" / "playbooks"


def _tasks(node, conditional=False):
    """Every task as (task, conditional); a task inherits `when` from its blocks."""
    if isinstance(node, list):
        for item in node:
            yield from _tasks(item, conditional)
    elif isinstance(node, dict):
        is_play = "hosts" in node
        here = conditional or (not is_play and "when" in node)
        if "name" in node and not is_play:
            yield node, here
        for key in ("tasks", "pre_tasks", "post_tasks", "block", "rescue", "always"):
            yield from _tasks(node.get(key) or [], here)


def _load(name):
    return list(_tasks(yaml.safe_load((PLAYBOOKS / name).read_text())))


def test_registry_retirement_age_is_cast():
    """named_args arrive as text; uncast, `'0.0' * 3600` is typed integer and fails."""
    task = next(t for t, _ in _load("estate_continuity_check.yml") if t["name"] == "Update the registry")
    query = next(v for v in task.values() if isinstance(v, dict) and "query" in v)["query"]
    assert "%(retired_hours)s::double precision" in query
    assert "%(retired_hours)s *" not in query


def test_conditional_tasks_never_register_into_opa_response():
    """A skipped task still overwrites its register target."""
    tasks = _load("generic_framework_assessment.yml")
    writers = [(t, cond) for t, cond in tasks if t.get("register") == "opa_response"]
    assert writers, "the first OPA query must register opa_response"
    conditional = [t["name"] for t, cond in writers if cond]
    assert not conditional, f"conditional tasks register into opa_response: {conditional}"


def test_loader_keeps_failures_whose_retry_was_skipped():
    """Skipped loop items carry no `failed` key; the list must be built from the status."""
    import jinja2

    task = next(t for t, _ in _load("load_opa_policies.yml")
                if t["name"] == "Keep only the policy files that still fail after the retry")
    expr = task["ansible.builtin.set_fact"]["failed_policies"]
    assert "selectattr('failed'" not in expr
    env = jinja2.Environment(extensions=["jinja2.ext.do"])
    env.filters["basename"] = lambda p: p.rsplit("/", 1)[-1]
    results = [
        {"skipped": True, "item": {"path": "/x/skipped.rego"}},
        {"status": 400, "failed": True, "item": {"path": "/x/refused.rego"}},
        {"status": 200, "failed": False, "item": {"path": "/x/loaded.rego"}},
    ]
    out = env.from_string(expr).render(load_retry_results={"results": results})
    assert "skipped.rego" in out and "refused.rego" in out and "loaded.rego" not in out
