"""Static and behavioural checks on the PQC ServiceNow integration:
the CMDB join report playbook, the change gate task file, and the change-record
playbook the gate reuses."""
import importlib.util
import json
import os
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
    assert args["instance"]["host"] == "https://{{ snow_instance }}"
    # certificate verification is a literal: no variable can turn it off
    assert args["instance"]["validate_certs"] is True
    assert "validate_certs" not in PLAYBOOK.read_text().replace("validate_certs: true", "")


def test_instance_and_paths_are_checked_before_the_first_request():
    names = [t["name"] for t in _play()["tasks"]]
    read = names.index("Read ownership and lifecycle from the CMDB (read-only)")
    assert names.index("Refuse a ServiceNow instance that is not a plain, expected host name") < read
    assert names.index("Build the two report paths under the fixed report directory") \
        < names.index("Refuse report paths outside the fixed report directory") < read
    # nothing that can be set at launch feeds the report location
    assert not {"pqc_cmdb_report_dir", "pqc_cmdb_tag", "pqc_cmdb_json", "pqc_cmdb_csv"} & set(_play()["vars"])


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


# ── stand-ins so the real files run with no ServiceNow and no database ──

STUB_SNOW = """
import json, os
from ansible.module_utils.basic import AnsibleModule
m = AnsibleModule(argument_spec=dict(instance=dict(type='dict', no_log=True), sys_class_name=dict(),
    sysparm_query=dict(), sysparm_display_value=dict(), return_fields=dict(type='list')))
open(os.environ['STUB_SNOW_CALLS'], 'a').write(json.dumps(
    {'host': m.params['instance']['host'], 'validate_certs': m.params['instance']['validate_certs']}) + '\\n')
m.exit_json(changed=False, records=json.load(open(os.environ['STUB_SNOW_RECORDS']))['records'])
"""

STUB_PG = """
import json, os
from ansible.module_utils.basic import AnsibleModule
m = AnsibleModule(argument_spec=dict(login_host=dict(), login_port=dict(), login_user=dict(),
    login_password=dict(no_log=True), login_db=dict(), ssl_mode=dict(), query=dict(),
    named_args=dict(type='dict')))
rows = json.load(open(os.environ['STUB_PG_ROWS']))['rows']
cols = {'id': 'id', 'host': 'hostname', 'kind': 'incident_type'}
for arg, col in cols.items():
    if arg in (m.params['named_args'] or {}):
        rows = [r for r in rows if str(r.get(col)) == str(m.params['named_args'][arg])]
m.exit_json(changed=False, query_result=rows, rowcount=len(rows))
"""

needs_ansible = pytest.mark.skipif(shutil.which("ansible-playbook") is None, reason="ansible-playbook not installed")


@pytest.fixture()
def stubs(tmp_path):
    for coll, name, body in (("servicenow/itsm", "configuration_item_info", STUB_SNOW),
                             ("community/postgresql", "postgresql_query", STUB_PG)):
        base = tmp_path / "collections/ansible_collections" / coll
        (base / "plugins/modules").mkdir(parents=True)
        (base / "plugins/modules" / (name + ".py")).write_text(body)
        ns, cname = coll.split("/")
        (base / "galaxy.yml").write_text("namespace: %s\nname: %s\nversion: 0.0.1\n" % (ns, cname))
    calls = tmp_path / "snow_calls"
    calls.write_text("")
    env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(tmp_path / "collections"),
               ANSIBLE_CONFIG=str(tmp_path / "none.cfg"), STUB_SNOW_CALLS=str(calls),
               STUB_SNOW_RECORDS=str(ROOT / "tests/fixtures/servicenow_cmdb_ci_server.json"),
               STUB_PG_ROWS=str(ROOT / "tests/fixtures/pqc_compliance_results_rows.json"))
    return tmp_path, env, calls


def _run(book, extra, env, cwd):
    vars_file = cwd / "extra.json"
    vars_file.write_text(json.dumps(extra))
    return subprocess.run(["ansible-playbook", "-i", "localhost,", str(book), "-e", "@" + str(vars_file)],
                          capture_output=True, text=True, cwd=cwd, env=env, check=False)


# ── the report playbook, run with the stand-ins ──────────────────────

BASE = {"snow_instance": "example.service-now.com", "snow_username": "u", "snow_password": "constructed",
        "compliance_db_password": "constructed", "pg_host": "db.invalid"}


def _reports():
    return set((ROOT / "reports").glob("pqc_cmdb_join_*")) if (ROOT / "reports").is_dir() else set()


@needs_ansible
def test_report_playbook_runs_end_to_end_on_fixtures(stubs):
    tmp, env, calls = stubs
    before = _reports()
    out = _run(PLAYBOOK, BASE, env, tmp)
    new = sorted(_reports() - before)
    try:
        assert out.returncode == 0, out.stdout[-1500:]
        assert json.loads(calls.read_text()) == {"host": "https://example.service-now.com", "validate_certs": True}
        assert [p.suffix for p in new] == [".csv", ".json"]
        report = json.loads(new[1].read_text())
        assert report["summary"] == {"scanned_hosts": 4, "cmdb_records": 5, "matched": 2,
                                     "ambiguous": 1, "scan_only": 1, "cmdb_only": 1}
        assert "constructed" not in out.stdout
    finally:
        for path in new:
            path.unlink()


BAD_INSTANCES = [
    "https://example.service-now.com", "example.service-now.com/x", "user@example.service-now.com",
    "example.service-now.com#f", "example.service-now.com?q=1", "example.service-now.com:8443",
    "example.service-now.com.attacker.example", "attacker.example", "evil.example/.service-now.com",
    "Example.service-now.com", "example.service-now.com\n", " example.service-now.com", "", 7,
]


@needs_ansible
@pytest.mark.parametrize("instance", BAD_INSTANCES)
def test_bad_instance_stops_before_any_request(stubs, instance):
    tmp, env, calls = stubs
    before = _reports()
    out = _run(PLAYBOOK, dict(BASE, snow_instance=instance), env, tmp)
    assert out.returncode != 0
    assert calls.read_text() == "" and _reports() == before


@needs_ansible
@pytest.mark.parametrize("extra", [
    {"snow_instance": "attacker.example", "snow_instance_allowlist": ["attacker.example"]},
    {"snow_validate_certs": False, "validate_certs": False},
])
def test_launch_time_vars_cannot_widen_the_allowlist_or_turn_off_verification(stubs, extra):
    tmp, env, calls = stubs
    before = _reports()
    out = _run(PLAYBOOK, dict(BASE, **extra), env, tmp)
    new = _reports() - before
    for path in new:
        path.unlink()
    if "snow_instance" in extra:
        assert out.returncode != 0 and calls.read_text() == ""
    else:
        assert json.loads(calls.read_text())["validate_certs"] is True


@needs_ansible
@pytest.mark.parametrize("extra", [
    {"pqc_cmdb_json": "/tmp/elsewhere.json"},
    {"pqc_cmdb_csv": "../../elsewhere.csv"},
    {"pqc_cmdb_report_dir": "/tmp"},
    {"pqc_cmdb_tag": "x/../../../y"},
    {"pqc_cmdb_tag": "2026\n"},
])
def test_report_paths_cannot_be_moved_at_launch(stubs, extra):
    tmp, env, calls = stubs
    before = _reports()
    out = _run(PLAYBOOK, dict(BASE, **extra), env, tmp)
    assert out.returncode != 0
    assert calls.read_text() == "" and _reports() == before
    assert not pathlib.Path("/tmp/elsewhere.json").exists()


# ── the change gate ──────────────────────────────────────────────────

def test_gate_reads_the_stored_record_and_takes_no_verdict_variable():
    tasks = yaml.safe_load(GATE.read_text())
    assert [next(k for k in t if "." in k) for t in tasks] == [
        "ansible.builtin.assert", "community.postgresql.postgresql_query", "ansible.builtin.assert"]
    for task in tasks:
        assert task["become"] is False and task["any_errors_fatal"] is True
        assert not {"when", "ignore_errors", "failed_when"} & set(task)
    code = "\n".join(l for l in GATE.read_text().splitlines() if not l.lstrip().startswith("#"))
    assert "pqc_change_verdict" not in code
    read = tasks[1]["community.postgresql.postgresql_query"]
    sql = read["query"]
    assert sql.lstrip().upper().startswith("SELECT") and "helpdesk_tickets" in sql and "{{" not in sql
    assert not re.search(r"\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b", sql, re.I)
    for clause in ("id = %(id)s", "hostname = %(host)s", "incident_type = %(kind)s"):
        assert clause in sql
    assert read["named_args"]["host"] == "{{ inventory_hostname }}" and read["named_args"]["kind"] == "pqc_change"
    that = tasks[2]["ansible.builtin.assert"]["that"]
    for rule in ("pqc_change_record_read.query_result | length == 1",
                 "pqc_change_record_read.query_result[0].hostname == inventory_hostname",
                 "pqc_change_record_read.query_result[0].incident_type == 'pqc_change'",
                 "pqc_change_record_read.query_result[0].status == 'open'",
                 "pqc_change_record_read.query_result[0].phase == 'approved'"):
        assert rule in that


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


def test_nothing_shipped_records_an_approval_on_the_change_record():
    """The gate needs phase = 'approved' on the record. Nothing writes it today,
    so the gate stops every PQC remediation. When a step starts recording
    approval this test fails and the docs must change with it."""
    writers = [p for p in list((ROOT / "ansible").rglob("*.yml")) + list((ROOT / "ansible").rglob("*.sql"))
               if p != GATE and re.search(r"phase\s*=\s*'approved'", p.read_text(errors="ignore"))]
    assert writers == []


def _row(**over):
    return dict({"id": 42, "hostname": "localhost", "incident_type": "pqc_change",
                 "status": "open", "phase": "approved"}, **over)


GATE_CASES = [
    # (stored rows, extra vars, passes)
    ([_row()], {"pqc_change_ref": "42"}, True),
    ([_row()], {"patch_ticket_id": 42}, True),
    # what the product writes today: opened, never approved
    ([_row(phase="opened")], {"pqc_change_ref": "42"}, False),
    ([_row(phase=None)], {"pqc_change_ref": "42"}, False),
    # the caller cannot approve itself
    ([_row(phase="opened")], {"pqc_change_ref": "42", "pqc_change_verdict": "approved"}, False),
    ([], {"pqc_change_verdict": "approved"}, False),
    ([_row(hostname="otherhost")], {"pqc_change_ref": "42"}, False),
    ([_row(incident_type="patch_change")], {"pqc_change_ref": "42"}, False),
    ([_row(status="rejected")], {"pqc_change_ref": "42"}, False),
    ([_row(status="closed")], {"pqc_change_ref": "42"}, False),
    ([_row(phase="closed", status="closed_unresolved")], {"pqc_change_ref": "42"}, False),
    ([_row()], {"pqc_change_ref": "43"}, False),
    ([_row()], {"pqc_change_ref": "42 OR 1=1"}, False),
    ([_row()], {"pqc_change_ref": "CHG0000001"}, False),
    ([_row()], {"pqc_change_ref": "  "}, False),
    ([_row()], {}, False),
    ([], {"pqc_change_ref": "42"}, False),
    # an unbound ticket id published by another host's or another kind's open step
    ([_row(hostname="otherhost")], {"patch_ticket_id": 42}, False),
    ([_row(incident_type="patch_change")], {"patch_ticket_id": 42}, False),
]


@needs_ansible
@pytest.mark.parametrize("rows,extra,passes", GATE_CASES)
def test_gate_runs_against_the_stored_record_and_fails_closed(stubs, rows, extra, passes):
    """Runs the real task file on localhost in front of a marker task that
    stands in for the remediation. The database module is a stand-in that
    applies the query's own host, kind and id arguments to constructed rows."""
    tmp, env, _calls = stubs
    stored = tmp / "rows.json"
    stored.write_text(json.dumps({"rows": rows}))
    marker = tmp / "remediated"
    book = tmp / "gate.yml"
    book.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "tasks": [
            {"name": "gate", "ansible.builtin.include_tasks": str(GATE)},
            {"name": "remediation stand-in", "ansible.builtin.copy": {"dest": str(marker), "content": "x"}},
        ],
    }]))
    extra = dict({"pg_host": "db.invalid", "compliance_db_password": "constructed"}, **extra)
    out = _run(book, extra, dict(env, STUB_PG_ROWS=str(stored)), tmp)
    assert (out.returncode == 0) is passes, out.stdout[-1200:]
    assert marker.exists() is passes
