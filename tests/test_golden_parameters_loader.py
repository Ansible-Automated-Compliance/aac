"""Golden benchmark support: the loader pushes the library's parameters as OPA
data.

Checks on the task files. The loader itself was run against local OPA servers
in the pull request that added these tasks.
"""
import json
from pathlib import Path

import yaml
from _ansible_render import template

ROOT = Path(__file__).resolve().parents[1]
LOADER = ROOT / "ansible/playbooks/load_opa_policies.yml"
PUSH = "Push the golden benchmark parameters as OPA data"


def _task(path, name):
    tasks = yaml.safe_load(path.read_text())[0]["tasks"]
    return next(t for t in tasks if t.get("name") == name)


def test_each_platform_goes_to_its_own_data_path(tmp_path):
    files = []
    for platform in ("rhel_9", "some_new_platform"):
        path = tmp_path / "golden/parameters" / platform / "data.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"limit": {"default": 3, "platform": platform}}))
        files.append({"path": str(path)})
    push = _task(LOADER, PUSH)
    pairs = template(push["loop"], {
        "opa_containers_active": [{"name": "opa-security", "url": "http://opa.example"}],
        "_golden_parameter_files": {"files": files},
    })
    sent = {template(push["ansible.builtin.uri"]["url"], {"item": i}):
            template(push["ansible.builtin.uri"]["body"], {"item": i}) for i in pairs}
    assert sent == {
        f"http://opa.example/v1/data/golden/parameters/{p}": {"limit": {"default": 3, "platform": p}}
        for p in ("rhel_9", "some_new_platform")
    }


def test_library_without_golden_parameters_pushes_nothing():
    push = _task(LOADER, PUSH)
    assert template(push["loop"], {
        "opa_containers_active": [{"name": "opa-security", "url": "http://opa.example"}],
        "_golden_parameter_files": {"files": []},
    }) == []


def test_a_failed_push_fails_the_job():
    push = _task(LOADER, PUSH)
    assert "ignore_errors" not in push
    assert "failed_when" not in push
