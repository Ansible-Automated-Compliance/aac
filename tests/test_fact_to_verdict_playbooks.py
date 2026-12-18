"""Fail-closed behaviour of the stored-facts path and the assessment playbooks.

Each expression under test is taken from the playbook itself and rendered with
Ansible's templating engine; the remediation_status statement is the playbook's
own SQL, run on SQLite after its PostgreSQL casts are removed. No playbook run,
no hosts, no OPA, no PostgreSQL.

* evaluate_stored_facts.yml — target_policy keeps the operating-system match;
  a combination that was not evaluated and stored fails the job; a remediation
  item is resolved only by a complete assessment.
* collect_all_facts.yml / aac_gather_facts.yml — stored facts are keyed on the
  inventory name, never the host-reported one.
* resolve_evidence_provenance.yml — the policy fingerprint is taken on the controller.
* the assessment playbooks — the OPA input and report files are private.
"""
import ast
import glob
import pathlib
import re
import sqlite3
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from _ansible_render import render_set_fact, template, truthy, when_true  # noqa: E402

PLAYBOOKS = ROOT / "ansible" / "playbooks"
ESF = PLAYBOOKS / "evaluate_stored_facts.yml"


def _play(path, index=0):
    return yaml.safe_load(path.read_text())[index]


def _task(play, name):
    return next(t for t in play["tasks"] if t.get("name") == name)


# ── evaluate_stored_facts: the matrix ────────────────────────────────────────

HOSTS = [
    {"hostname": "rhel9.example.com", "os_distribution": "RedHat", "os_version": "9.4", "facts_id": 1, "facts_data": {}},
    {"hostname": "ubuntu.example.com", "os_distribution": "Ubuntu", "os_version": "22.04", "facts_id": 2, "facts_data": {}},
    {"hostname": "win.example.com", "os_distribution": "Windows", "os_version": "2022", "facts_id": 3, "facts_data": {}},
]


def _matrix(**extra):
    play = _play(ESF)
    registry = {k: dict(v, opa_url="http://opa.example.com/x") for k, v in play["vars"]["opa_policy_registry"].items()}
    ctx = {"hosts_query": {"query_result": HOSTS}, "opa_policy_registry": registry, **extra}
    task = _task(play, "Build evaluation matrix (host × policy)")
    matrix = render_set_fact(task, ctx)["eval_matrix"]
    if isinstance(matrix, str):  # ansible-core 2.19+ hands this template's output back as text
        matrix = ast.literal_eval(matrix)
    return [(m["hostname"], m["policy_name"]) for m in matrix], play


def test_a_named_policy_is_evaluated_only_for_hosts_of_its_operating_system():
    pairs, _ = _matrix(target_policy="CIS RHEL 9")
    assert pairs == [("rhel9.example.com", "CIS RHEL 9")], "target_policy widened the policy to other operating systems"


def test_all_policies_still_match_each_host_to_its_own():
    pairs, _ = _matrix()
    assert ("rhel9.example.com", "CIS RHEL 9") in pairs and ("ubuntu.example.com", "CIS Ubuntu 22.04") in pairs
    assert all(not (h.startswith("ubuntu") and p == "CIS RHEL 9") for h, p in pairs)


def test_a_run_that_matches_nothing_fails():
    play = _play(ESF)
    task = _task(play, "Fail when no stored host matches the selected policy")
    assert "ansible.builtin.fail" in task
    assert when_true(task, {"eval_matrix": []}) and not when_true(task, {"eval_matrix": [{"hostname": "h"}]})


# ── evaluate_stored_facts: every combination is stored, or the job fails ────

def _entry(host, policy):
    return {"m": {"hostname": host, "policy_name": policy}, "input": {}}


def _insert(host, policy, stored):
    opa_item = {"item": _entry(host, policy), "status": 200 if stored else 500}
    return dict({"item": opa_item}, **({"query_result": [{"id": 7}]} if stored else {"skipped": True}))


@pytest.mark.parametrize("stored, fails", [([True, True], False), ([True, False], True), ([False, False], True)])
def test_the_job_fails_when_a_combination_was_not_evaluated_and_stored(stored, fails):
    play = _play(ESF)
    task = play["tasks"][-1]
    assert task["name"] == "Fail when any host+policy combination was not evaluated and stored", "must be the last task"
    assert "ansible.builtin.fail" in task and "ignore_errors" not in task and "failed_when" not in task
    combos = [("a.example.com", "CIS RHEL 9"), ("b.example.com", "CIS RHEL 9")]
    ctx = {"eval_matrix": [_entry(h, p)["m"] for h, p in combos],
           "result_inserts": {"results": [_insert(h, p, s) for (h, p), s in zip(combos, stored)]}}
    assert when_true(task, ctx) is fails


def test_the_job_fails_when_the_mapper_built_no_input_for_a_combination():
    play = _play(ESF)
    task = play["tasks"][-1]
    assert "ansible.builtin.fail" in task
    ctx = {"eval_matrix": [_entry("a.example.com", "CIS RHEL 9")["m"], _entry("b.example.com", "CIS RHEL 9")["m"]],
           "result_inserts": {"results": [_insert("a.example.com", "CIS RHEL 9", True)]}}
    assert when_true(task, ctx)


# ── evaluate_stored_facts: remediation status ───────────────────────────────

CLEAN = {"compliant": True, "violations": [], "failed_controls": 0, "passed_controls": 10, "total_controls": 10,
         "assessment_coverage_percentage": 100, "sections_not_assessed": []}


def _upsert_args(report):
    play = _play(ESF)
    task = _task(play, "Upsert remediation_status for each result")
    item = {"query_result": [{"id": 1}],
            "item": {"json": {"result": report},
                     "item": {"m": {"hostname": "h.example.com", "policy_name": "CIS RHEL 9",
                                    "policy_cfg": {"policy_version": "v1"}}}}}
    module = task["community.postgresql.postgresql_query"]
    args = [template(a, {"item": item}) for a in module["positional_args"]]
    return module["query"], args


def _run_upsert(db, report):
    query, args = _upsert_args(report)
    assert query.count("%s") == len(args)
    sql = (query.replace("%s::integer", "?").replace("%s::boolean", "?").replace("%s", "?")
           .replace("now()", "datetime('now')").replace("IS DISTINCT FROM", "IS NOT"))
    # what the PostgreSQL casts do: the 6th argument is the boolean `complete`, the counts are integers
    params = [int(truthy(a)) if i == 5 else (int(a) if str(a).isdigit() else a) for i, a in enumerate(args)]
    db.execute(sql, params)
    return db.execute("SELECT status, violation_count, resolved_at FROM remediation_status").fetchone()


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.execute("""CREATE TABLE remediation_status (
        id INTEGER PRIMARY KEY, hostname TEXT NOT NULL, policy_name TEXT NOT NULL, policy_version TEXT,
        latest_result_id INTEGER, status TEXT NOT NULL DEFAULT 'open', violation_count INTEGER NOT NULL DEFAULT 0,
        first_detected TEXT, last_assessed TEXT, resolved_at TEXT, updated_at TEXT,
        UNIQUE (hostname, policy_name))""")
    return conn


INCOMPLETE = [
    dict(CLEAN, assessment_coverage_percentage=83, sections_not_assessed=["section_5_2_ssh"], compliant=False,
         failed_controls=12),                                      # sections not assessed
    dict(CLEAN, assessment_coverage_percentage=83),                # coverage below 100
    dict(CLEAN, sections_not_assessed=["section_5_2_ssh"]),
    dict(CLEAN, failed_controls=3),                                # failed controls without a finding
    dict(CLEAN, compliant=False),                                  # the policy's verdict
    {k: v for k, v in CLEAN.items() if k != "compliant"},          # no verdict stated
    {k: v for k, v in CLEAN.items() if k != "failed_controls"},
    dict(CLEAN, assessment_coverage_percentage=None),
]


def test_a_complete_clean_assessment_resolves(db):
    status, count, resolved_at = _run_upsert(db, CLEAN)
    assert (status, count) == ("resolved", 0) and resolved_at is None  # resolved_at is set on the transition
    db.execute("UPDATE remediation_status SET status='open'")
    status, _, resolved_at = _run_upsert(db, CLEAN)
    assert status == "resolved" and resolved_at is not None


def test_a_report_without_coverage_keys_can_still_resolve_on_its_own_verdict(db):
    report = {k: v for k, v in CLEAN.items() if k not in ("assessment_coverage_percentage", "sections_not_assessed")}
    assert _run_upsert(db, report)[0] == "resolved"


@pytest.mark.parametrize("report", INCOMPLETE)
def test_no_violation_from_an_incomplete_assessment_resolves_nothing(db, report):
    assert _run_upsert(db, report)[0] == "needs_reassessment"       # new item
    for before in ("open", "resolved", "needs_reassessment"):
        db.execute("UPDATE remediation_status SET status=?, resolved_at='2026-01-01'", (before,))
        status, _, resolved_at = _run_upsert(db, report)
        assert status == "needs_reassessment" and resolved_at is None, before


@pytest.mark.parametrize("report", INCOMPLETE[:2])
def test_human_decisions_stay(db, report):
    _run_upsert(db, report)
    for before in ("accepted_risk", "in_progress"):
        db.execute("UPDATE remediation_status SET status=?", (before,))
        assert _run_upsert(db, report)[0] == before


def test_violations_open_and_reopen(db):
    dirty = dict(CLEAN, compliant=False, violations=["5.2.1: x"], failed_controls=1)
    assert _run_upsert(db, dirty)[:2] == ("open", 1)
    _run_upsert(db, CLEAN)
    status, _, resolved_at = _run_upsert(db, dirty)
    assert status == "open" and resolved_at is None


# ── stored facts are keyed on the inventory name ────────────────────────────

@pytest.mark.parametrize("playbook, task_name", [
    ("collect_all_facts.yml", "Store facts for each managed host"),
    ("aac_gather_facts.yml", "Also store to legacy compliance_facts table (backward compatibility)"),
])
def test_stored_facts_are_keyed_on_the_inventory_name(playbook, task_name):
    play = _play(PLAYBOOKS / playbook, index=1)
    task = _task(play, task_name)
    module = task["community.postgresql.postgresql_query"]
    assert re.search(r"INSERT INTO compliance_facts\s*\(hostname,", module["query"])
    hostvars = {"web01.example.com": {"ansible_hostname": "ip-192-0-2-10", "combined_facts": {}}}
    key = template(module["positional_args"][0], {"item": "web01.example.com", "hostvars": hostvars})
    assert key == "web01.example.com"


# ── provenance is resolved on the controller ────────────────────────────────

def test_the_policy_fingerprint_is_taken_on_the_controller():
    tasks = yaml.safe_load((ROOT / "ansible/tasks/resolve_evidence_provenance.yml").read_text())
    for name in ("Fingerprint the policy set OPA actually has loaded", "Fall back to a digest of the shipped policy files"):
        task = next(t for t in tasks if t["name"] == name)
        assert task.get("delegate_to") == "localhost", name
        assert task.get("become") is False, name


# ── the OPA input and the report are private files ──────────────────────────

ASSESSMENTS = sorted(glob.glob(str(PLAYBOOKS / "cis_*_assessment.yml"))) + [
    str(PLAYBOOKS / n) for n in ("stig_linux_assessment.yml", "stig_oracle_database_19c_assessment.yml",
                                 "pqc_readiness_assessment.yml")]


def _walk(tasks):
    for task in tasks or []:
        if isinstance(task, dict):
            yield task
            for key in ("block", "rescue", "always"):
                yield from _walk(task.get(key))


@pytest.mark.parametrize("path", ASSESSMENTS, ids=lambda p: pathlib.Path(p).name)
def test_assessment_files_are_private(path):
    seen = 0
    for play in yaml.safe_load(pathlib.Path(path).read_text()):
        for task in _walk((play.get("pre_tasks") or []) + (play.get("tasks") or []) + (play.get("post_tasks") or [])):
            for mod in ("copy", "ansible.builtin.copy"):
                args = task.get(mod)
                if isinstance(args, dict) and "to_nice_json" in str(args.get("content", "")):
                    seen += 1
                    assert args.get("mode") == "0600", f"{task.get('name')}: the full OPA input / report must be 0600"
            for mod in ("file", "ansible.builtin.file"):
                args = task.get(mod)
                if isinstance(args, dict) and args.get("state") == "directory" and "report_dir" in str(args.get("path")):
                    seen += 1
                    assert args.get("mode") == "0700", f"{task.get('name')}: the report directory must be 0700"
    if "to_nice_json" in pathlib.Path(path).read_text():
        assert seen >= 2


# ── the assessment playbooks pass on what the policy stated, or stop ────────

OPA_ASSESSMENTS = ["cis_rhel9_assessment.yml", "cis_ubuntu_22_04_assessment.yml", "cis_amazon_linux_2023_assessment.yml",
                   "stig_linux_assessment.yml", "stig_oracle_database_19c_assessment.yml",
                   "pqc_readiness_assessment.yml"]
GOOD = {"total_controls": 10, "passed_controls": 9, "failed_controls": 1, "compliant": False, "violations": [],
        "assessment_coverage_percentage": 100, "sections_not_assessed": [], "facts_supplied": True,
        "controls_evaluated": 10, "violation_count": 1}


def _gate_holds(playbook, result):
    play = _play(PLAYBOOKS / playbook)
    gate = _task(play, "Refuse to fabricate a result when OPA did not answer")
    ctx = {"opa_response": {"status": 200, "json": {"result": result}}}
    return all(truthy(template("{{ (" + c + ") | bool }}", ctx)) for c in gate["ansible.builtin.assert"]["that"])


@pytest.mark.parametrize("playbook", OPA_ASSESSMENTS)
def test_a_whole_report_is_accepted(playbook):
    assert _gate_holds(playbook, GOOD)


@pytest.mark.parametrize("playbook", OPA_ASSESSMENTS)
@pytest.mark.parametrize("field, bad", [("compliant", "ABSENT"), ("compliant", "yes"), ("compliant", None)])
def test_a_report_without_a_boolean_verdict_is_refused(playbook, field, bad):
    result = {k: v for k, v in GOOD.items() if k != field} if bad == "ABSENT" else dict(GOOD, **{field: bad})
    assert not _gate_holds(playbook, result)


@pytest.mark.parametrize("playbook", OPA_ASSESSMENTS[:-1])  # all but PQC
@pytest.mark.parametrize("field", ["total_controls", "passed_controls", "failed_controls"])
@pytest.mark.parametrize("bad", ["ABSENT", None, "7"])
def test_a_report_without_its_counts_as_numbers_is_refused(playbook, field, bad):
    result = {k: v for k, v in GOOD.items() if k != field} if bad == "ABSENT" else dict(GOOD, **{field: bad})
    assert not _gate_holds(playbook, result)


@pytest.mark.parametrize("playbook", OPA_ASSESSMENTS)
def test_the_playbook_passes_the_verdict_and_requires_the_fingerprint(playbook):
    text = (PLAYBOOKS / playbook).read_text()
    play = _play(PLAYBOOKS / playbook)
    store = next(t for t in play["tasks"] if t.get("include_role", {}).get("name") == "aac_store_results")
    assert store["vars"]["aac_result_compliant"] == "{{ is_compliant | bool }}"
    assert store["vars"]["aac_result_require_policy_sha"] is True
    assert "resolve_evidence_provenance.yml" in text
    # nothing the policy must state is defaulted on the way to the role
    assert not re.search(r"result\.(compliant|passed_controls|failed_controls)\s*\|\s*default\(", text)
