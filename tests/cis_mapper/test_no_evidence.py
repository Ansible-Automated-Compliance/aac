"""No evidence, no passing value: the CIS Linux mapper on a host that returned nothing.

Every collector task timed out or failed, so every raw text is empty. The mapper
must send no section built from them (the policy reports each as NOT ASSESSED),
and must never state a clean result of its own: a world-writable sweep without
its count is incomplete, not "0 files, compliant".

Renders the mapper with Ansible's own templating: no hosts, no OPA.
"""
import json
import pathlib
import sys

import pytest
import yaml
from ansible.utils.unsafe_proxy import wrap_var

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
from _ansible_render import render_set_fact  # noqa: E402

MAPPER = ROOT / "ansible" / "tasks" / "cis_linux_build_opa_input.yml"
FIXTURE = HERE / "fixtures" / "rhel9_facts.fixture.json"


def _render(custom_facts):
    tasks = yaml.safe_load(MAPPER.read_text())
    build = next(t for t in tasks if "set_fact" in t and "opa_input" in t["set_fact"])
    data = {"ansible_facts": {"hostname": "fixture-host", "distribution": "RedHat", "distribution_version": "9.4",
                              "distribution_major_version": "9"},
            "custom_facts": custom_facts}
    return render_set_fact(build, {"opa_hostname": "fixture-host", "inventory_hostname": "fixture-host",
                                   "facts_data": wrap_var(data)})["opa_input"]


def _blank(value):
    if isinstance(value, str):
        return ""
    if isinstance(value, list):
        return []
    if isinstance(value, dict):
        return {}
    return None


def _walk(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, f"{path}.{k}" if path else k)
    else:
        yield path, node


def test_empty_evidence_states_nothing_clean():
    shipped = json.loads(FIXTURE.read_text())["custom_facts"]
    out = _render({k: _blank(v) for k, v in shipped.items()})
    clean = [p for p, v in _walk(out) if v is True and p.split(".")[-1] in ("compliant", "count_complete")]
    assert clean == [], f"stated without evidence: {clean}"
    ww = out.get("world_writable")
    assert ww is None or (ww.get("truncated") is True and ww["compliant"] is False)
    # the sections the policy scores are built only from collected text
    for section in ("ssh", "pam", "auditd", "sudo", "selinux", "services", "network", "user_group", "cron",
                    "mounts", "sticky_bit", "unowned_files", "ungrouped_files"):
        assert section not in out, f"{section} was sent without evidence"


@pytest.mark.parametrize("custom_facts", [
    {"world_writable_files": []},                                  # a row older than the count
    {"world_writable_files": [], "world_writable_count": None},    # the sweep timed out
    {"world_writable_files": [], "world_writable_count": ""},
])
def test_a_world_writable_list_without_its_count_is_not_a_clean_sweep(custom_facts):
    ww = _render(custom_facts)["world_writable"]
    assert ww["truncated"] is True and ww["compliant"] is False and ww["count_complete"] is False


def test_a_finished_clean_sweep_is_still_clean():
    ww = _render({"world_writable_files": [], "world_writable_count": 0, "world_writable_truncated": False})["world_writable"]
    assert ww["compliant"] is True and ww["count_complete"] is True and "truncated" not in ww
