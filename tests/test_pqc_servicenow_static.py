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
import sys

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
open(os.environ['STUB_PG_CALLS'], 'a').write(json.dumps({k: m.params[k] for k in
    ('login_host', 'login_port', 'login_user', 'login_db', 'ssl_mode')}) + '\\n')
rows = json.load(open(os.environ['STUB_PG_ROWS']))['rows']
cols = {'id': 'id', 'host': 'hostname', 'kind': 'incident_type'}
for arg, col in cols.items():
    if arg in (m.params['named_args'] or {}):
        rows = [r for r in rows if str(r.get(col)) == str(m.params['named_args'][arg])]
m.exit_json(changed=False, query_result=rows, rowcount=len(rows))
"""

needs_ansible = pytest.mark.skipif(shutil.which("ansible-playbook") is None, reason="ansible-playbook not installed")

SITE = {"aac_host": "db.invalid", "pg_host": "{{ aac_host }}", "pg_port": 5432,
        "snow_instance_allowlist": ["example.service-now.com"]}
SHIPPED = ("ansible/playbooks/pqc_cmdb_join_report.yml", "ansible/tasks/pqc_change_gate.yml",
           "scripts/pqc_cmdb_join.py", "scripts/check_site_db_target.py")


class Tree:
    """A copy of the shipped files in the product layout, with its own
    site_config.yml and reports directory, so nothing in the checkout is
    read or written."""

    def __init__(self, tmp_path):
        self.root = tmp_path / "product"
        for rel in SHIPPED:
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, self.root / rel)
        (self.root / "ansible/vars").mkdir(parents=True)
        for coll, name, body in (("servicenow/itsm", "configuration_item_info", STUB_SNOW),
                                 ("community/postgresql", "postgresql_query", STUB_PG)):
            base = tmp_path / "collections/ansible_collections" / coll
            (base / "plugins/modules").mkdir(parents=True)
            (base / "plugins/modules" / (name + ".py")).write_text(body)
        self.tmp = tmp_path
        self.snow_calls = tmp_path / "snow_calls"
        self.pg_calls = tmp_path / "pg_calls"
        self.snow_calls.write_text("")
        self.pg_calls.write_text("")
        self.env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(tmp_path / "collections"),
                        ANSIBLE_CONFIG=str(tmp_path / "none.cfg"),
                        STUB_SNOW_CALLS=str(self.snow_calls), STUB_PG_CALLS=str(self.pg_calls),
                        STUB_SNOW_RECORDS=str(ROOT / "tests/fixtures/servicenow_cmdb_ci_server.json"),
                        STUB_PG_ROWS=str(ROOT / "tests/fixtures/pqc_compliance_results_rows.json"))
        self.playbook = self.root / "ansible/playbooks/pqc_cmdb_join_report.yml"

    def site(self, config):
        path = self.root / "ansible/vars/site_config.yml"
        if config is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(yaml.safe_dump(config))

    def reports(self):
        return sorted((self.root / "reports").glob("*")) if (self.root / "reports").is_dir() else []

    def run(self, book, extra, **env):
        vars_file = self.tmp / "extra.json"
        vars_file.write_text(json.dumps(extra))
        return subprocess.run(["ansible-playbook", "-i", "localhost,", str(book), "-e", "@" + str(vars_file)],
                              capture_output=True, text=True, cwd=self.tmp, env=dict(self.env, **env), check=False)


@pytest.fixture()
def tree(tmp_path):
    t = Tree(tmp_path)
    t.site(SITE)
    return t


# ── the report playbook, run with the stand-ins ──────────────────────

BASE = {"snow_instance": "example.service-now.com", "snow_username": "u", "snow_password": "constructed",
        "compliance_db_password": "constructed"}


@needs_ansible
def test_report_playbook_runs_end_to_end_on_fixtures(tree):
    out = tree.run(tree.playbook, BASE)
    assert out.returncode == 0, out.stdout[-1500:]
    assert json.loads(tree.snow_calls.read_text()) == {"host": "https://example.service-now.com", "validate_certs": True}
    new = tree.reports()
    assert [p.suffix for p in new] == [".csv", ".json"]
    assert all(re.fullmatch(r"pqc_cmdb_join_[0-9T]+\.(csv|json)", p.name) for p in new)
    report = json.loads(new[1].read_text())
    assert report["summary"] == {"scanned_hosts": 4, "cmdb_records": 5, "matched": 2,
                                 "ambiguous": 1, "scan_only": 1, "cmdb_only": 1}
    assert "constructed" not in out.stdout


BAD_INSTANCES = [
    # another tenant under the vendor domain is not the site's instance
    "other.service-now.com", "attacker.service-now.com",
    "https://example.service-now.com", "example.service-now.com/x", "user@example.service-now.com",
    "example.service-now.com#f", "example.service-now.com?q=1", "example.service-now.com:8443",
    "example.service-now.com.attacker.example", "attacker.example", "evil.example/.service-now.com",
    "Example.service-now.com", "example.service-now.com\n", " example.service-now.com",
    "example.service-now", "", 7,
]


@needs_ansible
@pytest.mark.parametrize("instance", BAD_INSTANCES)
def test_instance_not_in_the_allowlist_stops_before_any_request(tree, instance):
    out = tree.run(tree.playbook, dict(BASE, snow_instance=instance))
    assert out.returncode != 0
    assert tree.snow_calls.read_text() == "" and tree.pg_calls.read_text() == "" and tree.reports() == []


@needs_ansible
@pytest.mark.parametrize("site", [
    None,                                                       # no site configuration file
    {k: v for k, v in SITE.items() if k != "snow_instance_allowlist"},   # no list
    dict(SITE, snow_instance_allowlist=[]),                     # empty list
    dict(SITE, snow_instance_allowlist=None),
    # a string is not a list: the instance must not match as a substring
    dict(SITE, snow_instance_allowlist="example.service-now.com.attacker.example"),
])
def test_missing_or_empty_allowlist_fails_closed(tree, site):
    tree.site(site)
    out = tree.run(tree.playbook, dict(BASE, pg_host="db.invalid"))
    assert out.returncode != 0
    assert tree.snow_calls.read_text() == "" and tree.reports() == []


@needs_ansible
def test_launch_time_allowlist_is_ignored(tree):
    out = tree.run(tree.playbook, dict(BASE, snow_instance="attacker.example",
                                       snow_instance_allowlist=["attacker.example"]))
    assert out.returncode != 0 and tree.snow_calls.read_text() == ""


@needs_ansible
def test_launch_time_vars_cannot_turn_off_certificate_verification(tree):
    out = tree.run(tree.playbook, dict(BASE, snow_validate_certs=False, validate_certs=False))
    assert out.returncode == 0
    assert json.loads(tree.snow_calls.read_text())["validate_certs"] is True


@needs_ansible
@pytest.mark.parametrize("extra", [
    {"pqc_cmdb_json": "/tmp/elsewhere.json"},
    {"pqc_cmdb_csv": "../../elsewhere.csv"},
    {"pqc_cmdb_report_dir": "/tmp"},
    {"pqc_cmdb_tag": "x/../../../y"},
    {"pqc_cmdb_tag": "2026\n"},
])
def test_report_paths_cannot_be_moved_at_launch(tree, extra):
    out = tree.run(tree.playbook, dict(BASE, **extra))
    assert out.returncode != 0
    assert tree.snow_calls.read_text() == "" and tree.reports() == []
    assert not pathlib.Path("/tmp/elsewhere.json").exists()


# ── the database target check ────────────────────────────────────────

spec2 = importlib.util.spec_from_file_location("check_site_db_target", ROOT / "scripts/check_site_db_target.py")
st = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(st)


def _site_file(tmp_path, config):
    path = tmp_path / "site_config.yml"
    path.write_text(config if isinstance(config, str) else yaml.safe_dump(config))
    return path


@pytest.mark.parametrize("config,host,port", [
    ({"pg_host": "db.invalid", "pg_port": 5432}, "db.invalid", "5432"),
    ({"pg_host": "db.invalid"}, "DB.invalid.", 5432),                       # port defaults, case
    ({"aac_host": "db.invalid", "pg_host": "{{ aac_host }}", "pg_port": "5433"}, "db.invalid", 5433),
    ({"a": "db.invalid", "aac_host": "{{a}}", "pg_host": "{{ aac_host }}"}, "db.invalid", "5432"),
])
def test_db_target_equal_to_the_site_configuration_passes(tmp_path, config, host, port):
    assert "matches" in st.check(_site_file(tmp_path, config), host, port)


def test_db_target_check_has_nothing_to_compare_without_a_site_file(tmp_path):
    assert "nothing to compare" in st.check(tmp_path / "absent.yml", "anything.invalid", 1)


@pytest.mark.parametrize("config,host,port", [
    ({"pg_host": "db.invalid", "pg_port": 5432}, "attacker.invalid", 5432),
    ({"pg_host": "db.invalid", "pg_port": 5432}, "db.invalid", 6543),
    ({"pg_host": "db.invalid"}, "db.invalid.attacker.invalid", 5432),
    ({"pg_host": "db.invalid"}, "db.invalid", "5432x"),
    ({"pg_port": 5432}, "db.invalid", 5432),                                 # no pg_host in the file
    ({"pg_host": "{{ aac_host }}"}, "db.invalid", 5432),                     # reference the file cannot resolve
    ({"pg_host": "{{ a }}", "a": "{{ pg_host }}"}, "db.invalid", 5432),      # loop
    ({"pg_host": "{{ lookup('env', 'X') }}"}, "db.invalid", 5432),
    ({"pg_host": ""}, "", 5432),
    ("- not\n- a mapping\n", "db.invalid", 5432),
    ("pg_host: [unclosed\n", "db.invalid", 5432),
])
def test_db_target_that_differs_or_cannot_be_verified_fails(tmp_path, config, host, port):
    with pytest.raises(st.SiteTargetError):
        st.check(_site_file(tmp_path, config), host, port)


def test_db_target_cli_exit_codes(tmp_path):
    site = _site_file(tmp_path, {"pg_host": "db.invalid"})
    def cli(host):
        return subprocess.run([sys.executable, str(ROOT / "scripts/check_site_db_target.py"), "--site-config",
                               str(site), "--host", host, "--port", "5432"], capture_output=True, text=True, check=False)
    assert cli("db.invalid").returncode == 0
    bad = cli("attacker.invalid")
    assert bad.returncode == 2 and "check_site_db_target:" in bad.stderr


# ── the change gate ──────────────────────────────────────────────────

def _gate_tasks():
    tasks = yaml.safe_load(GATE.read_text())
    return tasks[0], tasks[1], tasks[2], tasks[2]["block"][0]


def test_gate_decides_by_task_failure_from_the_stored_record():
    ref, target, block, read = _gate_tasks()
    assert len(yaml.safe_load(GATE.read_text())) == 3 and len(block["block"]) == 1
    code = "\n".join(l for l in GATE.read_text().splitlines() if not l.lstrip().startswith("#"))
    assert "pqc_change_verdict" not in code
    for task in (ref, target, block):
        assert task["any_errors_fatal"] is True
        assert not {"when", "ignore_errors"} & set(task)
    for task in (ref, target, read):
        assert task["become"] is False and "when" not in task and "ignore_errors" not in task
    # the verdict is the query task's own failure, and the rescue always fails
    cond = read["failed_when"]
    for rule in ("| length == 1", "hostname == inventory_hostname", "incident_type == 'pqc_change'",
                 "status == 'open'", "phase == 'approved'"):
        assert rule in cond
    assert cond.lstrip().startswith("not (")
    assert [list(t)[1] for t in block["rescue"]] == ["ansible.builtin.fail"]
    assert "when" not in block["rescue"][0]
    assert "assert" not in code.split("the database must be the one in the site configuration")[1]


def test_gate_connects_the_way_the_evidence_store_does():
    _ref, target, _block, read = _gate_tasks()
    q = read["community.postgresql.postgresql_query"]
    assert q["login_host"] == "{{ pg_host | mandatory }}"
    assert q["login_port"] == "{{ pg_port | default(5432) }}"
    assert q["login_user"] == "{{ pg_user | default('postgres') }}"
    assert q["login_password"] == "{{ pg_password | default(compliance_db_password, true) | mandatory }}"
    assert q["login_db"] == "{{ pg_db | default('compliance') }}"
    assert q["ssl_mode"] == "{{ pg_ssl_mode | default('prefer') }}"
    store = (ROOT / "ansible/roles/aac_store_results/defaults/main.yml").read_text()
    for name in ("pg_host | mandatory", "pg_port | default(5432)", "pg_user | default('postgres')",
                 "pg_password | default(compliance_db_password, true)", "pg_db | default('compliance')"):
        assert name in store
    sql = q["query"]
    assert sql.lstrip().upper().startswith("SELECT") and "helpdesk_tickets" in sql and "{{" not in sql
    assert not re.search(r"\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b", sql, re.I)
    for clause in ("id = %(id)s", "hostname = %(host)s", "incident_type = %(kind)s"):
        assert clause in sql
    assert q["named_args"]["host"] == "{{ inventory_hostname }}" and q["named_args"]["kind"] == "pqc_change"
    # the target check runs first, with the same host and port expressions, and no secret
    argv = target["ansible.builtin.command"]["argv"]
    assert argv[argv.index("--host") + 1] == q["login_host"] and argv[argv.index("--port") + 1] == q["login_port"]
    assert not any("password" in a for a in argv)
    assert yaml.safe_load(GATE.read_text()).index(target) == 1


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


APPROVED = {"query_result": [_row()], "rowcount": 1, "failed": False}

GATE_CASES = [
    # (stored rows, extra vars, passes)
    ([_row()], {"pqc_change_ref": "42"}, True),
    ([_row()], {"patch_ticket_id": 42}, True),
    # what the product writes today: opened, never approved
    ([_row(phase="opened")], {"pqc_change_ref": "42"}, False),
    ([_row(phase=None)], {"pqc_change_ref": "42"}, False),
    # the caller cannot approve itself, by a verdict or by a variable named like the stored result
    ([_row(phase="opened")], {"pqc_change_ref": "42", "pqc_change_verdict": "approved"}, False),
    ([_row(phase="opened")], {"pqc_change_ref": "42", "pqc_change_record_read": APPROVED}, False),
    ([], {"pqc_change_ref": "42", "pqc_change_record_read": APPROVED}, False),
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


def _gate_book(tree):
    marker = tree.tmp / "remediated"
    book = tree.root / "ansible/playbooks/gate_under_test.yml"
    book.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "tasks": [
            {"name": "gate", "ansible.builtin.include_tasks": "../tasks/pqc_change_gate.yml"},
            {"name": "remediation stand-in", "ansible.builtin.copy": {"dest": str(marker), "content": "x"}},
        ],
    }]))
    return book, marker


def _run_gate(tree, rows, extra):
    stored = tree.tmp / "rows.json"
    stored.write_text(json.dumps({"rows": rows}))
    book, marker = _gate_book(tree)
    extra = dict({"pg_host": "db.invalid", "compliance_db_password": "constructed"}, **extra)
    return tree.run(book, extra, STUB_PG_ROWS=str(stored)), marker


@needs_ansible
@pytest.mark.parametrize("rows,extra,passes", GATE_CASES)
def test_gate_runs_against_the_stored_record_and_fails_closed(tree, rows, extra, passes):
    """Runs the real task file on localhost in front of a marker task that
    stands in for the remediation. The database module is a stand-in that
    applies the query's own host, kind and id arguments to constructed rows."""
    out, marker = _run_gate(tree, rows, extra)
    assert (out.returncode == 0) is passes, out.stdout[-1200:]
    assert marker.exists() is passes


@needs_ansible
def test_gate_connects_with_the_product_settings(tree):
    out, marker = _run_gate(tree, [_row()], {"pqc_change_ref": "42", "pg_user": "aac_reader",
                                             "pg_db": "compliance", "pg_ssl_mode": "verify-full"})
    assert out.returncode == 0 and marker.exists()
    assert json.loads(tree.pg_calls.read_text()) == {
        "login_host": "db.invalid", "login_port": "5432", "login_user": "aac_reader",
        "login_db": "compliance", "ssl_mode": "verify-full"}


@needs_ansible
@pytest.mark.parametrize("extra", [
    {"pg_host": "attacker.invalid"},
    {"pg_port": 6543},
    {"pg_host": "attacker.invalid", "aac_host": "attacker.invalid"},
])
def test_gate_refuses_a_database_other_than_the_site_one_before_connecting(tree, extra):
    # the other database would say "approved"; it is never asked
    out, marker = _run_gate(tree, [_row()], dict({"pqc_change_ref": "42"}, **extra))
    assert out.returncode != 0 and not marker.exists()
    assert tree.pg_calls.read_text() == ""


@needs_ansible
def test_gate_runs_without_a_site_file_as_the_store_does(tree):
    tree.site(None)
    out, marker = _run_gate(tree, [_row()], {"pqc_change_ref": "42"})
    assert out.returncode == 0 and marker.exists()
