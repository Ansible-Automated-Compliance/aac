"""Static and behavioural checks on the PQC ServiceNow integration:
the CMDB join report playbook, the change gate task file, and the change-record
playbook the gate reuses."""
import importlib.util
import pathlib
import re
import shutil
import subprocess

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "ansible/playbooks/pqc_cmdb_join_report.yml"
GATE = ROOT / "ansible/tasks/pqc_change_gate.yml"
CHANGE = ROOT / "ansible/playbooks/patch_change_record.yml"

spec = importlib.util.spec_from_file_location("pqc_cmdb_join", ROOT / "scripts/pqc_cmdb_join.py")
pj = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pj)


def _play():
    return yaml.safe_load(PLAYBOOK.read_text())[0]


def _task(name_part):
    return next(t for t in _play()["tasks"] if name_part in t["name"])


def test_report_play_runs_on_the_controller_without_privilege():
    play = _play()
    assert play["hosts"] == "localhost" and play["connection"] == "local"
    assert play["become"] is False
    assert not any(t.get("become") for t in play["tasks"])


def test_cmdb_read_is_the_certified_info_module_and_is_not_logged():
    task = _task("Read ownership and lifecycle")
    assert task["no_log"] is True
    args = task["servicenow.itsm.configuration_item_info"]
    assert set(args["instance"]) == {"host", "username", "password", "validate_certs"}
    assert args["instance"]["password"] == "{{ snow_password }}"
    assert "default(true)" in args["instance"]["validate_certs"]


def test_playbook_only_reads_servicenow():
    modules = {k for t in _play()["tasks"] for k in t if k.startswith("servicenow.")}
    assert modules == {"servicenow.itsm.configuration_item_info"}
    text = PLAYBOOK.read_text()
    assert "uri:" not in text and "method:" not in text


def test_fields_requested_are_the_fields_the_join_reads():
    assert tuple(_play()["vars"]["pqc_cmdb_fields"]) == pj.CMDB_FIELDS


def test_stored_results_are_read_not_written():
    query = _task("Read the latest stored PQC scan result")["community.postgresql.postgresql_query"]
    sql = query["query"]
    assert sql.lstrip().upper().startswith("SELECT")
    assert not re.search(r"\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b", sql, re.I)
    assert "%(fw)s" in sql and query["named_args"] == {"fw": "pqc"}
    assert "{{" not in sql
    assert sum("postgresql" in k for t in _play()["tasks"] for k in t) == 1


def test_no_secret_reaches_a_command_line():
    for task in _play()["tasks"]:
        cmd = task.get("ansible.builtin.command")
        if not cmd:
            continue
        joined = " ".join(cmd["argv"])
        assert "password" not in joined and "snow_" not in joined and "token" not in joined
        assert "password" not in cmd["stdin"] and "snow_" not in cmd["stdin"]
    assert _task("Load vault secrets")["no_log"] is True
    # the input check prints which rule failed, never a value
    validate = _task("Validate inputs")["ansible.builtin.assert"]
    assert "snow_password }}" not in validate["fail_msg"] and "compliance_db_password }}" not in validate["fail_msg"]


def test_empty_reads_stop_the_job():
    names = [t["name"] for t in _play()["tasks"]]
    assert names.index("Refuse to join against an empty CMDB read") < names.index("Join the two (JSON)")
    assert names.index("Refuse to report when no PQC scan result is stored") < names.index("Join the two (JSON)")


def test_no_environment_values_in_the_new_files():
    for path in (PLAYBOOK, GATE, ROOT / "scripts/pqc_cmdb_join.py"):
        text = path.read_text()
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text), path
        assert not re.search(r"[a-z0-9-]+\.service-now\.com", text), path
        assert "/v1/data" not in text and ":8181" not in text, path


# ── the change gate ──────────────────────────────────────────────────

def test_gate_is_one_assert_that_only_passes_on_approved():
    tasks = yaml.safe_load(GATE.read_text())
    assert len(tasks) == 1
    gate = tasks[0]
    assert set(gate) == {"name", "ansible.builtin.assert", "vars", "become", "any_errors_fatal"}
    assert gate["become"] is False and gate["any_errors_fatal"] is True
    assert "when" not in gate and "ignore_errors" not in gate and "failed_when" not in gate
    that = gate["ansible.builtin.assert"]["that"]
    assert "_pqc_change_verdict == 'approved'" in that and "_pqc_change_ref | length > 0" in that


def test_change_record_playbook_accepts_the_pqc_kind_and_defaults_to_patch():
    play = yaml.safe_load(CHANGE.read_text())[0]
    assert play["vars"]["change_kind"] == "{{ kind | default('patch_change') }}"
    validate = next(t for t in play["tasks"] if t["name"] == "Validate inputs")
    assert "change_kind in ['patch_change', 'pqc_change']" in validate["ansible.builtin.assert"]["that"]
    text = CHANGE.read_text()
    assert "'patch_change', %(sev)s" not in text and "incident_type = 'patch_change'" not in text
    assert text.count("%(kind)s") == 2
    # the ServiceNow and Jira providers are still refused, not silently accepted
    refuse = next(t for t in play["tasks"] if t["name"] == "Refuse unimplemented providers")
    assert refuse["when"] == "change_provider not in ['native']"


GATE_CASES = [
    ({"pqc_change_ref": "CHG0000001", "pqc_change_verdict": "approved"}, True),
    ({"patch_ticket_id": "42", "pqc_change_verdict": "Approved"}, True),
    ({"pqc_change_ref": "CHG0000001", "pqc_change_verdict": "rejected"}, False),
    ({"pqc_change_ref": "CHG0000001", "pqc_change_verdict": "cancelled"}, False),
    ({"pqc_change_ref": "CHG0000001", "pqc_change_verdict": "timed_out"}, False),
    ({"pqc_change_ref": "CHG0000001", "pqc_change_verdict": "pending"}, False),
    ({"pqc_change_ref": "CHG0000001", "pqc_change_verdict": "not approved"}, False),
    ({"pqc_change_ref": "CHG0000001"}, False),
    ({"pqc_change_verdict": "approved"}, False),
    ({"pqc_change_ref": "  ", "pqc_change_verdict": "approved"}, False),
    ({}, False),
]


@pytest.mark.skipif(shutil.which("ansible-playbook") is None, reason="ansible-playbook not installed")
@pytest.mark.parametrize("extra,passes", GATE_CASES)
def test_gate_runs_and_fails_closed(tmp_path, extra, passes):
    """Runs the real task file on localhost (an assert only; nothing is contacted)
    in front of a marker task that stands in for the remediation."""
    marker = tmp_path / "remediated"
    book = tmp_path / "gate.yml"
    book.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "tasks": [
            {"name": "gate", "ansible.builtin.include_tasks": str(GATE)},
            {"name": "remediation stand-in", "ansible.builtin.copy": {"dest": str(marker), "content": "x"}},
        ],
    }]))
    out = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(book), "-e", yaml.safe_dump(extra, default_flow_style=True).strip()],
        capture_output=True, text=True, cwd=tmp_path, check=False,
    )
    assert (out.returncode == 0) is passes, out.stdout[-800:]
    assert marker.exists() is passes
