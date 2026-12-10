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
call = {k: m.params[k] for k in ('login_host', 'login_port', 'login_user', 'login_db', 'ssl_mode')}
if os.environ.get('STUB_PG_LOG_SQL'):
    call = {'verb': m.params['query'].split()[0], 'named_args': m.params['named_args']}
open(os.environ['STUB_PG_CALLS'], 'a').write(json.dumps(call) + '\\n')
rows = json.load(open(os.environ['STUB_PG_ROWS']))['rows']
args = m.params['named_args'] or {}
everything = rows
cols = {'id': 'id', 'host': 'hostname', 'kind': 'incident_type', 'wf': 'workflow_job_id'}
verb = m.params['query'].split()[0]
for arg, col in cols.items():
    if arg in args and verb != 'INSERT':
        rows = [r for r in rows if str(r.get(col)) == str(args[arg])]
if verb == 'UPDATE' and 'ids' in args:
    # stands in for the statement's own conditions: open, unapproved, and the
    # approval not already recorded on any ticket
    ids = set(int(i) for i in str(args['ids']).split(',') if i)
    rows = [r for r in rows if r.get('status') == 'open' and r.get('phase') == 'opened']
    if any(ids & set(r.get('approval_ids') or []) for r in everything):
        rows = []
    jobs = set(int(i) for i in str(args.get('jobs', '')).split(',') if i)
    rows = [r for r in rows if r.get('opened_by_job_id') in jobs]
m.exit_json(changed=False, query_result=rows, rowcount=len(rows))
"""

STUB_PG_SCRIPT = """
from ansible.module_utils.basic import AnsibleModule
m = AnsibleModule(argument_spec=dict(login_host=dict(), login_port=dict(), login_user=dict(),
    login_password=dict(no_log=True), login_db=dict(), path=dict()))
m.exit_json(changed=False)
"""

needs_ansible = pytest.mark.skipif(shutil.which("ansible-playbook") is None, reason="ansible-playbook not installed")

SITE = {"aac_host": "db.invalid", "pg_host": "{{ aac_host }}", "pg_port": 5432,
        "snow_instance_allowlist": ["example.service-now.com"]}
SHIPPED = ("ansible/playbooks/pqc_cmdb_join_report.yml", "ansible/tasks/pqc_change_gate.yml",
           "ansible/playbooks/patch_change_record.yml", "ansible/files/patch_change_schema.sql",
           "ansible/vars/empty_fallback.yml", "scripts/workflow_approval.py",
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
        (self.root / "ansible/vars").mkdir(parents=True, exist_ok=True)
        for coll, name, body in (("servicenow/itsm", "configuration_item_info", STUB_SNOW),
                                 ("community/postgresql", "postgresql_query", STUB_PG),
                                 ("community/postgresql", "postgresql_script", STUB_PG_SCRIPT)):
            base = tmp_path / "collections/ansible_collections" / coll
            (base / "plugins/modules").mkdir(parents=True, exist_ok=True)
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
    assert "matches" in st.check(_site_file(tmp_path, config), host, port, "compliance", "postgres")


def test_db_target_check_has_nothing_to_compare_without_a_site_file(tmp_path):
    message = st.check(tmp_path / "absent.yml", "anything.invalid", 1, "x", "y")
    assert "nothing to compare" in message and "must not prompt for variables on launch" in message
    assert "AAP credential or the inventory" in message


@pytest.mark.parametrize("config,db,user", [
    ({"pg_host": "db.invalid"}, "other", "postgres"),                      # defaults: compliance / postgres
    ({"pg_host": "db.invalid"}, "compliance", "someone"),
    ({"pg_host": "db.invalid", "pg_db": "compliance", "pg_user": "aac_reader"}, "compliance", "postgres"),
    ({"pg_host": "db.invalid", "pg_db": "evidence"}, "compliance", "postgres"),
    ({"pg_host": "db.invalid", "pg_user": "{{ nowhere }}"}, "compliance", "postgres"),
])
def test_db_name_and_user_are_compared_too(tmp_path, config, db, user):
    with pytest.raises(st.SiteTargetError):
        st.check(_site_file(tmp_path, config), "db.invalid", 5432, db, user)
    assert "matches" in st.check(_site_file(tmp_path, {"pg_host": "db.invalid", "pg_db": "evidence", "pg_user": "aac_reader"}),
                                 "db.invalid", 5432, "evidence", "aac_reader")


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
        st.check(_site_file(tmp_path, config), host, port, "compliance", "postgres")


def test_db_target_cli_exit_codes(tmp_path):
    site = _site_file(tmp_path, {"pg_host": "db.invalid"})
    def cli(host):
        return subprocess.run([sys.executable, str(ROOT / "scripts/check_site_db_target.py"), "--site-config",
                               str(site), "--host", host, "--port", "5432", "--db", "compliance", "--user", "postgres"],
                              capture_output=True, text=True, check=False)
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
    assert sql.lstrip().upper().startswith("SELECT") and "FROM public.helpdesk_tickets" in sql and "{{" not in sql
    assert not re.search(r"\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b", sql, re.I)
    for clause in ("id = %(id)s::text::bigint", "hostname = %(host)s", "incident_type = %(kind)s"):
        assert clause in sql
    assert q["named_args"]["host"] == "{{ inventory_hostname }}" and q["named_args"]["kind"] == "pqc_change"
    # the target check runs first, with the same expressions for every field
    # that selects the data source, and no secret
    argv = target["ansible.builtin.command"]["argv"]
    for flag, param in (("--host", "login_host"), ("--port", "login_port"), ("--db", "login_db"), ("--user", "login_user")):
        assert argv[argv.index(flag) + 1] == q[param]
    assert not any("password" in a for a in argv)
    assert yaml.safe_load(GATE.read_text()).index(target) == 1


def test_change_record_playbook_accepts_the_pqc_kind_and_defaults_to_patch():
    play = yaml.safe_load(CHANGE.read_text())[0]
    assert play["vars"]["change_kind"] == "{{ kind | default('patch_change') }}"
    validate = next(t for t in play["tasks"] if t["name"] == "Validate inputs")
    assert "change_kind in ['patch_change', 'pqc_change']" in validate["ansible.builtin.assert"]["that"]
    text = CHANGE.read_text()
    assert "'patch_change', %(sev)s" not in text and "incident_type = 'patch_change'" not in text
    assert text.count("%(kind)s") == 3   # open, approve, close
    # the ServiceNow and Jira providers are still refused, not silently accepted
    refuse = next(t for t in play["tasks"] if t["name"] == "Refuse unimplemented providers")
    assert refuse["when"] == "change_provider not in ['native']"


def test_the_only_writer_of_the_approval_marker_reads_it_from_the_controller():
    """The gate needs phase = 'approved' on the record. Exactly one place may
    write it: the approve phase of patch_change_record.yml, which reads the
    workflow approval from the controller API."""
    files = list((ROOT / "ansible").rglob("*.yml")) + list((ROOT / "ansible").rglob("*.sql")) \
        + list((ROOT / "extensions").rglob("*.yml")) + list((ROOT / "scripts").rglob("*.py"))
    def code(path):
        return "\n".join(l for l in path.read_text(errors="ignore").splitlines()
                         if not l.lstrip().startswith(("#", "--")))
    writers = [p for p in files if re.search(r"phase\s*=\s*'approved'", code(p))]
    assert writers == [CHANGE]
    block = _approve_block()
    write = block[-2]
    assert write["name"] == "Record the approval on the change record this workflow opened"
    sql = write["community.postgresql.postgresql_query"]["query"]
    assert sql.count("phase           = 'approved'") == 1 and "approval_source = 'aap_workflow'" in sql
    args = write["community.postgresql.postgresql_query"]["named_args"]
    # who and when come from the verdict computed from the controller's records
    for key in ("by", "at", "ref", "wf", "jobs", "ids"):
        assert args[key].startswith("{{ (_chg_verdict.stdout | from_json).")
    assert "(_chg_verdict.stdout | from_json).approval_ids" in args["ids"]
    # bound to the ticket the workflow opened, and one approval on one ticket
    assert args["id"] == "{{ patch_ticket_id | int }}"
    for clause in ("WHERE id = %(id)s::text::bigint", "AND hostname = %(host)s", "AND incident_type = %(kind)s",
                   "AND status = 'open'", "AND phase = 'opened'", "AND workflow_job_id = %(wf)s::text::bigint",
                   "AND opened_by_job_id = ANY (string_to_array(%(jobs)s::text, ',')::bigint[])",
                   "AND NOT EXISTS", "used.approval_ids && string_to_array(%(ids)s::text, ',')::bigint[]"):
        assert clause in sql
    assert "ORDER BY" not in sql and "LIMIT" not in sql
    assert write["failed_when"] == "(_chg_approved.query_result | default([])) | length != 1"
    schema = (ROOT / "ansible/files/patch_change_schema.sql").read_text()
    assert re.search(r"CREATE UNIQUE INDEX IF NOT EXISTS uq_tickets_approval_ref\s+ON helpdesk_tickets \(approval_source, approval_ref\)", schema)
    names = [t["name"] for t in block]
    assert names.index("Read this job's own record from the controller (GET)") \
        < names.index("Establish this job's workflow from the controller's record") \
        < names.index("Read the nodes of this workflow job (GET)") \
        < names.index("Read the workflow approval record(s) (GET)") \
        < names.index("Establish who approved and when") < names.index(write["name"])
    assert not any(v in sql + json.dumps(args) for v in ("approved_by_user", "approver }}", "authorized_by"))


def _approve_block():
    play = yaml.safe_load(CHANGE.read_text())[0]
    outer = next(t for t in play["tasks"] if t["name"] == "Record the approval from the AAP workflow approval record")
    assert outer["when"] == "change_action == 'approve'"
    return outer["block"]


def test_approve_phase_token_and_controller_handling():
    block = _approve_block()
    uris = [t for t in block if "ansible.builtin.uri" in t]
    assert len(uris) == 3
    for task in uris:
        call = task["ansible.builtin.uri"]
        assert task["no_log"] is True
        assert call["method"] == "GET" and "body" not in call
        assert call["url"].startswith("{{ _chg_controller }}/api/controller/v2/")
        assert call["headers"] == {"Authorization": "Bearer {{ aap_token }}"}
        assert call["validate_certs"] == "{{ _chg_verify | bool }}"
        assert call["follow_redirects"] == "none" and call["use_proxy"] is False
    assert "/jobs/{{ lookup('env', 'JOB_ID') | int }}/" in uris[0]["ansible.builtin.uri"]["url"]
    assert "/workflow_jobs/{{ (_chg_identity.stdout | from_json).workflow_job_id | int }}/workflow_nodes/" \
        in uris[1]["ansible.builtin.uri"]["url"]
    assert "/workflow_approvals/{{ item | int }}/" in uris[2]["ansible.builtin.uri"]["url"]
    # the awx_* variables are only ever passed as claims to be checked, never used for identity
    code = "\n".join(l for l in CHANGE.read_text().splitlines() if not l.lstrip().startswith("#"))
    approve_code = code.split("Record the approval from the AAP workflow approval record")[1].split("CHANGE RECORD APPROVED")[0]
    assert re.findall(r"awx_(?:workflow_)?job_id[^\n]*", approve_code) == [
        "awx_job_id | default(none),", "awx_workflow_job_id | default(none)} | to_json }}"]
    # the token is never on a command line or in a command's stdin
    for task in block:
        cmd = task.get("ansible.builtin.command")
        if cmd:
            assert "aap_token" not in json.dumps(cmd)
    # nothing in the phase writes to the controller
    text = CHANGE.read_text()
    assert not re.search(r"method:\s*(POST|PATCH|PUT|DELETE)", text)
    assert "/approve/" not in text and "/deny/" not in text
    # reserved names are refused before anything is read, for open and approve;
    # https is required before the first request
    names = [t["name"] for t in block]
    tasks = yaml.safe_load(CHANGE.read_text())[0]["tasks"]
    top = [t["name"] for t in tasks]
    guard_task = tasks[top.index("Refuse launch variables that would stand in for what is read from the controller")]
    resolve = tasks[top.index("Resolve the controller address")]
    assert guard_task["when"] == resolve["when"] == "change_action in ['open', 'approve']"
    assert top.index(guard_task["name"]) < top.index(resolve["name"]) \
        < top.index("Read the opening job's own record from the controller (GET)") \
        < top.index("Record the approval from the AAP workflow approval record")
    guard = guard_task["ansible.builtin.assert"]["that"]
    registered = {t["register"] for t in block + tasks if t.get("register", "").startswith("_chg")} \
        | set(resolve["ansible.builtin.set_fact"])
    assert registered == {g.split(" ")[0] for g in guard}
    https = next(t for t in block if t["name"] == "Require an HTTPS controller address")
    assert any("^https://" in rule for rule in https["ansible.builtin.assert"]["that"])
    assert names.index(https["name"]) < names.index("Read the nodes of this workflow job (GET)")
    # verification can only be turned off in the site configuration file
    verify = resolve["ansible.builtin.set_fact"]["_chg_verify"]
    assert "site_config.yml" in verify and "default(true)" in verify and "aap_validate_certs" not in verify


def test_orchestrator_source_is_declared_and_refused():
    play = yaml.safe_load(CHANGE.read_text())[0]
    refuse = next(t for t in play["tasks"] if t["name"] == "Refuse unimplemented approval sources")
    assert refuse["when"] == ["change_action == 'approve'", "change_approval_source not in ['aap_workflow']"]
    assert "orchestrator  — CONTRACT DEFINED, NOT IMPLEMENTED" in CHANGE.read_text()


def test_open_and_close_are_unchanged_by_the_approve_phase():
    """Every approve task is conditional on the action; open and close keep
    the SQL they had."""
    play = yaml.safe_load(CHANGE.read_text())[0]
    for task in play["tasks"]:
        if "approv" in task["name"].lower():
            when = task["when"] if isinstance(task["when"], list) else [task["when"]]
            assert "change_action == 'approve'" in when
    text = CHANGE.read_text()
    assert "'open', NULLIF(%(cve)s, ''), %(prov)s, NULL, 'opened'," in text
    assert "NULLIF(%(wf)s::text, '')::bigint, NULLIF(%(ojob)s::text, '')::bigint)" in text
    # open stores only what the controller's record says, never the claimed variable
    play_tasks = yaml.safe_load(CHANGE.read_text())[0]["tasks"]
    insert = next(t for t in play_tasks if t["name"] == "Open the change record")
    named = insert["community.postgresql.postgresql_query"]["named_args"]
    for key in ("wf", "ojob"):
        assert "_chg_opener.stdout" in named[key] and "awx_" not in named[key]
    read = next(t for t in play_tasks if t["name"] == "Read the opening job's own record from the controller (GET)")
    assert read["no_log"] is True and read["failed_when"] is False
    assert read["ansible.builtin.uri"]["method"] == "GET"
    assert "(aap_token | default('', true)) | length > 0" in read["when"]
    assert "WHERE hostname = %(host)s AND status = 'open'\n                    AND incident_type = %(kind)s\n" in text
    schema = (ROOT / "ansible/files/patch_change_schema.sql").read_text()
    for column in ("approved_by", "approved_at", "approval_source", "approval_ref", "approval_ids", "workflow_job_id",
                   "opened_by_job_id"):
        assert re.search(r"ADD COLUMN IF NOT EXISTS %s\s" % column, schema)


# ── the approve phase, run against a stand-in controller ─────────────

def _wf_node(node_id, job, kind="job", status="successful", success=()):
    return {"id": node_id, "job": job, "do_not_run": False, "success_nodes": list(success),
            "failure_nodes": [], "always_nodes": [],
            "summary_fields": {"job": {"id": job, "status": status, "type": kind}}}


class Controller:
    """A constructed controller API on 127.0.0.1 over HTTPS (self-signed).
    Serves one workflow job's nodes and one approval, GET only, and records
    every request."""

    def __init__(self, tmp_path, approval, job_status="running", job_workflow=900, job_id=103):
        import http.server
        import ssl
        import threading
        cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        nodes = {"count": 3, "next": None, "results": [
            _wf_node(1, 101, success=[2]),
            _wf_node(2, 102, kind="workflow_approval", status=approval["status"], success=[3]),
            _wf_node(3, 103, status="running")]}
        job = {"id": job_id, "status": job_status, "summary_fields": {}}
        if job_workflow:
            job["summary_fields"]["source_workflow_job"] = {"id": job_workflow}
        routes = {"/api/controller/v2/jobs/%d/" % job_id: job,
                  "/api/controller/v2/workflow_jobs/%s/workflow_nodes/?page_size=200" % job_workflow: nodes,
                  "/api/controller/v2/workflow_approvals/102/": approval}
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                seen.append((self.command, self.path, self.headers.get("Authorization")))
                body = routes.get(self.path) if self.command == "GET" else None
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body or {}).encode())
            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _answer

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = "https://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


def _approval_record(status="successful", timed_out=False, user="approver.one"):
    record = {"id": 102, "status": status, "timed_out": timed_out, "finished": "2026-12-07T10:00:00Z",
              "summary_fields": {}}
    if user:
        record["summary_fields"]["approved_or_denied_by"] = {"id": 5, "username": user}
    return record


APPROVE = {"action": "approve", "kind": "pqc_change", "target_hostname": "h1.invalid",
           "patch_ticket_id": 42, "aap_token": "constructed-token", "compliance_db_password": "constructed"}


def _ticket(**over):
    return dict({"id": 42, "hostname": "h1.invalid", "incident_type": "pqc_change", "status": "open",
                 "phase": "opened", "workflow_job_id": 900, "opened_by_job_id": 101, "approval_ids": None,
                 "approved_by": "from-db", "approved_at": "t", "approval_ref": "r"}, **over)
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


def _run_approve(tree, extra, controller_url=None, site=None, tickets=None, job_id="103"):
    tree.site(dict(SITE, aac_validate_certs=False) if site is None else site)
    stored = tree.tmp / "tickets.json"
    stored.write_text(json.dumps({"rows": [_ticket()] if tickets is None else tickets}))
    env = {"STUB_PG_ROWS": str(stored), "STUB_PG_LOG_SQL": "1", "CONTROLLER_HOST": controller_url or "", "AWX_HOST": "",
           "JOB_ID": job_id}
    out = tree.run(tree.root / "ansible/playbooks/patch_change_record.yml", extra, **env)
    writes = [json.loads(l) for l in tree.pg_calls.read_text().splitlines() if json.loads(l)["verb"] == "UPDATE"]
    tree.pg_calls.write_text("")
    return out, writes


def _text(named_args):
    return {key: str(value) for key, value in named_args.items()}


def _recorded(out, writes):
    """An UPDATE that matched a row: the task did not fail."""
    return out.returncode == 0 and len(writes) == 1


@needs_ansible
@needs_openssl
def test_approve_phase_records_the_controllers_approval(tree):
    controller = Controller(tree.tmp, _approval_record())
    try:
        out, writes = _run_approve(tree, APPROVE, controller.url)
    finally:
        controller.close()
    assert out.returncode == 0, out.stdout[-1500:]
    # ansible-core before 2.19 hands templated numbers to the module as text,
    # 2.19 and later as integers; the statement casts both to bigint
    assert [_text(w["named_args"]) for w in writes] == [{
        "id": "42", "host": "h1.invalid", "kind": "pqc_change", "wf": "900", "by": "approver.one",
        "at": "2026-12-07T10:00:00Z", "ref": "workflow_job 900; workflow_approval 102", "ids": "102",
        "jobs": "101,102,103"}]
    assert [(m, a) for m, _p, a in controller.seen] == [("GET", "Bearer constructed-token")] * 3
    assert [p for _m, p, _a in controller.seen][0] == "/api/controller/v2/jobs/103/"
    assert "constructed-token" not in out.stdout and "constructed-token" not in out.stderr


@needs_ansible
@needs_openssl
@pytest.mark.parametrize("record", [
    _approval_record(status="failed"),
    _approval_record(status="failed", timed_out=True, user=None),
    _approval_record(status="pending", user=None),
    _approval_record(status="canceled", user=None),
])
def test_approve_phase_records_nothing_unless_approved(tree, record):
    controller = Controller(tree.tmp, record)
    try:
        out, writes = _run_approve(tree, APPROVE, controller.url)
    finally:
        controller.close()
    assert out.returncode != 0 and writes == []


@needs_ansible
@needs_openssl
def test_approve_phase_cannot_be_told_who_approved(tree):
    """Launch variables naming an approver, or standing in for what is read
    from the controller, change nothing or stop the job."""
    controller = Controller(tree.tmp, _approval_record(status="failed"))
    try:
        out, writes = _run_approve(tree, dict(APPROVE, approved_by="me", approver="me", pqc_change_verdict="approved"),
                                   controller.url)
        assert out.returncode != 0 and writes == []
        tree.pg_calls.write_text("")
        spoof = {"stdout": json.dumps({"approved_by": "me", "approved_at": "2026-12-07T10:00:00Z", "approval_ref": "x"})}
        out, writes = _run_approve(tree, dict(APPROVE, _chg_verdict=spoof), controller.url)
        assert out.returncode != 0 and writes == [] and controller.seen[3:] == []
    finally:
        controller.close()


@needs_ansible
@needs_openssl
def test_approve_phase_verifies_the_certificate_unless_the_site_file_says_otherwise(tree):
    controller = Controller(tree.tmp, _approval_record())
    try:
        # self-signed controller, verification on (the default): no approval is read
        out, writes = _run_approve(tree, dict(APPROVE, aac_validate_certs=False, aap_validate_certs=False,
                                              validate_certs=False), controller.url, site=SITE)
    finally:
        controller.close()
    assert out.returncode != 0 and writes == []
    assert controller.seen == []


@needs_ansible
@pytest.mark.parametrize("extra,controller_url,site", [
    # no ticket id, or not a number
    ({k: v for k, v in APPROVE.items() if k != "patch_ticket_id"}, "https://controller.invalid", None),
    (dict(APPROVE, patch_ticket_id="42 OR 1=1"), "https://controller.invalid", None),
    ({k: v for k, v in APPROVE.items() if k != "aap_token"}, "https://controller.invalid", None),
    # plain http, or a URL with a path or user
    (APPROVE, "http://controller.invalid", None),
    (APPROVE, "https://user@controller.invalid", None),
    (APPROVE, "https://controller.invalid/x", None),
    # no job environment and a launch-time aap_url the site file does not have
    (dict(APPROVE, aap_url="https://attacker.invalid"), None, None),
    (dict(APPROVE, aap_url="https://attacker.invalid"), None, dict(SITE, aap_url="https://controller.invalid")),
    # the unimplemented source
    (dict(APPROVE, approval_source="orchestrator"), "https://controller.invalid", None),
    (dict(APPROVE, approval_source="self"), "https://controller.invalid", None),
])
def test_approve_phase_stops_before_any_request(tree, extra, controller_url, site):
    out, writes = _run_approve(tree, extra, controller_url, site)
    assert out.returncode != 0 and writes == []
    assert "attacker.invalid" not in out.stdout or "No usable controller address" in out.stdout


@needs_ansible
def test_approve_phase_needs_the_job_environment(tree):
    for job_id in ("", "103; x"):
        out, writes = _run_approve(tree, dict(APPROVE, awx_job_id=103, awx_workflow_job_id=900),
                                   "https://controller.invalid", job_id=job_id)
        assert out.returncode != 0 and writes == []


BINDING_CASES = [
    # (controller kwargs, launch variables, stored tickets, why)
    ({"job_workflow": 901}, {}, [_ticket()], "approval read from workflow 901; the ticket was opened by 900"),
    ({}, {}, [_ticket(workflow_job_id=901)], "ticket opened by a different workflow"),
    ({}, {}, [_ticket(workflow_job_id=None)], "ticket opened outside a workflow"),
    ({}, {}, [_ticket(opened_by_job_id=555)], "the ticket's opening job is not a node of the approving workflow"),
    ({}, {}, [_ticket(opened_by_job_id=None)], "ticket opened without a token: no opening job on record"),
    ({}, {}, [_ticket(), _ticket(id=7, hostname="h2.invalid", phase="approved", approval_ids=[102])],
     "the same approval is already recorded on another ticket"),
    ({}, {"awx_workflow_job_id": 901}, [_ticket()], "variable disagrees with the API"),
    ({}, {"awx_job_id": 555}, [_ticket()], "variable disagrees with the API"),
    ({"job_workflow": 901}, {"awx_workflow_job_id": 900}, [_ticket()], "variable disagrees with the API"),
    ({"job_status": "successful"}, {}, [_ticket()], "job is not running"),
    ({"job_status": "pending"}, {}, [_ticket()], "job is not running"),
    ({"job_workflow": None}, {}, [_ticket()], "job is not in a workflow"),
    ({}, {"patch_ticket_id": 7}, [_ticket(), _ticket(id=7, hostname="h2.invalid")], "another host's ticket"),
    ({}, {"patch_ticket_id": 7}, [_ticket(), _ticket(id=7, incident_type="patch_change")], "another kind's ticket"),
    ({}, {}, [_ticket(status="closed")], "ticket is not open"),
    ({}, {}, [_ticket(phase="approved")], "ticket is already approved"),
    ({}, {}, [], "no such ticket"),
]


@needs_ansible
@needs_openssl
@pytest.mark.parametrize("ctl,extra,tickets,why", BINDING_CASES)
def test_approval_is_bound_to_this_job_workflow_and_ticket(tree, ctl, extra, tickets, why):
    controller = Controller(tree.tmp, _approval_record(), **ctl)
    try:
        out, writes = _run_approve(tree, dict(APPROVE, **extra), controller.url, tickets=tickets)
    finally:
        controller.close()
    assert out.returncode != 0, why
    assert not _recorded(out, writes), why


@needs_ansible
@needs_openssl
def test_agreeing_awx_variables_are_accepted(tree):
    controller = Controller(tree.tmp, _approval_record())
    try:
        out, writes = _run_approve(tree, dict(APPROVE, awx_job_id=103, awx_workflow_job_id=900), controller.url)
    finally:
        controller.close()
    assert _recorded(out, writes)


OPEN = {"action": "open", "kind": "pqc_change", "target_hostname": "h1.invalid", "compliance_db_password": "constructed"}


def _run_open(tree, extra, controller_url="", job_id="101"):
    tree.site(dict(SITE, aac_validate_certs=False))
    stored = tree.tmp / "t.json"
    stored.write_text(json.dumps({"rows": [_ticket()]}))
    tree.pg_calls.write_text("")
    out = tree.run(tree.root / "ansible/playbooks/patch_change_record.yml", dict(OPEN, **extra),
                   STUB_PG_ROWS=str(stored), STUB_PG_LOG_SQL="1", CONTROLLER_HOST=controller_url, AWX_HOST="",
                   JOB_ID=job_id)
    inserts = [json.loads(l)["named_args"] for l in tree.pg_calls.read_text().splitlines()
               if json.loads(l)["verb"] == "INSERT"]
    return out, inserts


@needs_ansible
@needs_openssl
def test_open_stores_the_workflow_and_opening_job_from_the_controller(tree):
    controller = Controller(tree.tmp, _approval_record(), job_id=101)
    try:
        # the platform value is stored, with or without an agreeing claim
        for extra in ({"aap_token": "constructed-token"},
                      {"aap_token": "constructed-token", "awx_workflow_job_id": 900, "awx_job_id": 101}):
            out, inserts = _run_open(tree, extra, controller.url)
            assert out.returncode == 0, out.stdout[-1200:]
            assert len(inserts) == 1 and (str(inserts[0]["wf"]), str(inserts[0]["ojob"])) == ("900", "101")
        assert all(m == "GET" for m, _p, _a in controller.seen)
        assert "constructed-token" not in out.stdout
        # a disagreeing claim is refused and nothing is opened
        for claim in ({"awx_workflow_job_id": 901}, {"awx_job_id": 555}):
            out, inserts = _run_open(tree, dict({"aap_token": "constructed-token"}, **claim), controller.url)
            assert out.returncode != 0 and inserts == []
    finally:
        controller.close()


@needs_ansible
@needs_openssl
def test_open_stores_null_workflow_for_a_job_no_workflow_owns(tree):
    controller = Controller(tree.tmp, _approval_record(), job_id=101, job_workflow=None)
    try:
        out, inserts = _run_open(tree, {"aap_token": "constructed-token"}, controller.url)
    finally:
        controller.close()
    assert out.returncode == 0 and (inserts[0]["wf"], str(inserts[0]["ojob"])) == ("", "101")


@needs_ansible
@pytest.mark.parametrize("extra,controller_url,job_id", [
    # no token: nothing is read; the claimed value is NOT stored
    ({"awx_workflow_job_id": 900, "awx_job_id": 101}, "https://controller.invalid", "101"),
    ({}, "", ""),                                                           # as the existing patch workflow runs today
    # token but no job environment, or no usable controller address
    ({"aap_token": "constructed-token", "awx_workflow_job_id": 900}, "https://controller.invalid", ""),
    ({"aap_token": "constructed-token", "awx_workflow_job_id": 900}, "http://controller.invalid", "101"),
    ({"aap_token": "constructed-token", "awx_workflow_job_id": 900}, "", "101"),
    # token and address, controller unreachable: open still works, nothing is stored
    ({"aap_token": "constructed-token", "awx_workflow_job_id": 900}, "https://127.0.0.1:1", "101"),
])
def test_open_without_a_platform_read_works_as_before_and_stores_null(tree, extra, controller_url, job_id):
    out, inserts = _run_open(tree, extra, controller_url, job_id)
    assert out.returncode == 0, out.stdout[-1200:]
    assert len(inserts) == 1 and (inserts[0]["wf"], inserts[0]["ojob"]) == ("", "")
    assert inserts[0]["kind"] == "pqc_change" and inserts[0]["host"] == "h1.invalid"


@needs_ansible
def test_open_refuses_reserved_names(tree):
    spoof = {"stdout": json.dumps({"job_id": 101, "workflow_job_id": 900})}
    out, inserts = _run_open(tree, {"_chg_opener": spoof})
    assert out.returncode != 0 and inserts == []


@needs_ansible
def test_open_still_works_and_writes_no_approval(tree):
    out, writes = _run_approve(tree, {"action": "open", "kind": "pqc_change", "target_hostname": "h1.invalid",
                                      "summary": "constructed", "compliance_db_password": "constructed"})
    assert out.returncode == 0, out.stdout[-1500:]
    assert writes == []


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
    tree.site(dict(SITE, pg_user="aac_reader"))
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
    {"pg_db": "other"},
    {"pg_user": "someone"},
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
