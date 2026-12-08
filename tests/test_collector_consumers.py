"""The stored path keeps the policy's own counts.

The library fixes the meaning of the report counts: total_controls is a property of
the standard, passed + failed + not applicable = total, failed_controls counts
distinct controls, and violations (the findings) can be longer than the control
count. These tests pin the three consumers that store a report so none of them
derives a count from the number of findings again:

* generic_framework_assessment.yml (every framework without its own playbook)
* iec_62443_assessment.yml (queries the report, not the root package)
* evaluate_stored_facts.yml (per-row profile, no Windows row on the Linux mapper,
  a null percentage stays NULL)

The set_fact and fail tasks are rendered with Ansible's own templating engine, the
way tests/stig_mapper does for the mappers: no playbook run, no hosts, no OPA.
"""
import ast
import pathlib
import re

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLAYBOOKS = ROOT / "ansible" / "playbooks"

# IEC 62443 sample at the pinned library: 306 findings over 55 controls
IEC_REPORT = {
    "compliant": False,
    "total_controls": 55,
    "passed_controls": 2,
    "failed_controls": 53,
    "not_applicable_controls": 0,
    "violation_count": 306,
    "violations": [f"finding {i}" for i in range(306)],
}


def _load(name):
    return yaml.safe_load((PLAYBOOKS / name).read_text())


def _tasks(name):
    return _load(name)[0]["tasks"]


def _task(name, task_name):
    return next(t for t in _tasks(name) if t.get("name") == task_name)


try:  # ansible-core 2.19+ only renders strings marked as trusted templates
    from ansible.template import trust_as_template
except ImportError:  # older ansible-core renders every string
    def trust_as_template(value):
        return value


def _trust(obj):
    """Mark the playbook's own expressions as templates (the test context stays as given)."""
    if isinstance(obj, str):
        return trust_as_template(obj)
    if isinstance(obj, dict):
        return {k: _trust(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_trust(v) for v in obj]
    return obj


def _template(expr, ctx):
    return Templar(loader=DataLoader(), variables=ctx).template(_trust(expr))


def _as_data(value):
    """A template that renders a list or dict as text (2.22 does for multi-statement
    templates; 2.15 converted it) is read back the way Ansible's own result conversion does."""
    if isinstance(value, str) and value[:1] in "[{":
        try:
            return ast.literal_eval(value)
        except (ValueError, SyntaxError):
            return value
    return value


def _with_vars(task, ctx):
    ctx = dict(ctx)
    for key, expr in (task.get("vars") or {}).items():
        ctx[key] = _template(expr, ctx)
    return ctx


def _render_facts(task, ctx):
    ctx = _with_vars(task, ctx)
    facts = task.get("set_fact") or task["ansible.builtin.set_fact"]
    return {k: _as_data(_template(v, ctx)) for k, v in facts.items()}


def _is_none(v):
    # Ansible renders none as the empty string; the INSERT's NULLIF turns that into NULL
    return v is None or v in ("", "None")


def _n(v):
    return float(v)


# ── generic_framework_assessment.yml ───────────────────────────────────────

GENERIC = "generic_framework_assessment.yml"
GEN_RESOLVE = "Resolve the stored control counts and percentage from the report"
GEN_FAIL = "Fail when the report does not state its own control counts"


def test_generic_store_does_not_use_the_finding_count():
    store = _task(GENERIC, "Store compliance report in PostgreSQL")
    args = store["community.postgresql.postgresql_query"]["named_args"]
    for field in ("total", "passed", "failed", "pct"):
        assert "violation_count" not in args[field], field
        assert "violations" not in args[field], field
        assert "default(0)" not in args[field].replace(" ", ""), field
    assert args["passed"] == "{{ report_passed_controls }}"
    assert args["failed"] == "{{ report_failed_controls }}"
    assert args["total"] == "{{ report_total_controls }}"
    assert args["pct"] == "{{ report_compliance_percentage }}"


def test_generic_counts_are_the_reports_not_the_findings():
    facts = _render_facts(_task(GENERIC, GEN_RESOLVE), {"compliance_report": IEC_REPORT})
    assert _n(facts["report_total_controls"]) == 55
    assert _n(facts["report_passed_controls"]) == 2
    assert _n(facts["report_failed_controls"]) == 53
    # share of applicable controls the report says passed: 2 / 55, never negative
    assert _n(facts["report_compliance_percentage"]) == pytest.approx(3.64)


def test_generic_percentage_comes_from_the_report_and_null_stays_null():
    given = {**IEC_REPORT, "compliance_percentage": 41.5}
    assert _n(_render_facts(_task(GENERIC, GEN_RESOLVE), {"compliance_report": given})[
        "report_compliance_percentage"]) == 41.5
    null = {**IEC_REPORT, "compliance_percentage": None, "compliance_percentage_reason": "profile not selected"}
    assert _is_none(_render_facts(_task(GENERIC, GEN_RESOLVE), {"compliance_report": null})[
        "report_compliance_percentage"])


def test_generic_no_applicable_controls_has_no_percentage():
    rep = {**IEC_REPORT, "total_controls": 4, "passed_controls": 0, "failed_controls": 0, "not_applicable_controls": 4}
    assert _is_none(_render_facts(_task(GENERIC, GEN_RESOLVE), {"compliance_report": rep})[
        "report_compliance_percentage"])


@pytest.mark.parametrize("missing", ["total_controls", "passed_controls", "failed_controls"])
def test_generic_fails_when_the_report_lacks_a_count(missing):
    rep = {k: v for k, v in IEC_REPORT.items() if k != missing}
    task = _task(GENERIC, GEN_FAIL)
    ctx = _with_vars(task, {"compliance_report": rep, "framework": "fixture_fw",
                            "framework_path": "fixture_fw", "opa_server_url": "http://opa.invalid"})
    assert ctx["_report_counts_missing"] == [missing]
    assert "length > 0" in task["when"]
    msg = _template(task["ansible.builtin.fail"]["msg"], ctx)
    assert "fixture_fw" in msg and missing in msg


def test_generic_a_null_count_is_missing_not_zero():
    rep = {**IEC_REPORT, "passed_controls": None}
    ctx = _with_vars(_task(GENERIC, GEN_FAIL), {"compliance_report": rep})
    assert ctx["_report_counts_missing"] == ["passed_controls"]


def test_generic_complete_report_passes_the_gate():
    ctx = _with_vars(_task(GENERIC, GEN_FAIL), {"compliance_report": IEC_REPORT})
    assert ctx["_report_counts_missing"] == []


def test_generic_resolve_runs_before_the_store():
    names = [t.get("name") for t in _tasks(GENERIC)]
    assert names.index(GEN_FAIL) < names.index(GEN_RESOLVE) < names.index("Store compliance report in PostgreSQL")


# ── iec_62443_assessment.yml ───────────────────────────────────────────────

IEC = "iec_62443_assessment.yml"


def test_iec_queries_the_report_through_the_normal_url_resolution():
    text = (PLAYBOOKS / IEC).read_text()
    post = _task(IEC, "Evaluate IEC 62443 compliance against OPA")["ansible.builtin.uri"]
    assert post["url"].startswith("{{ opa_server_url }}/v1/data/")
    assert post["url"].endswith("/main/compliance_report")
    assert "resolve_opa_url.yml" in text
    assert not re.search(r"/v1/data/iec_62443\"", text)       # the root package holds no report
    assert "opa_ot_url" not in text                           # no per-playbook endpoint
    # the keys the root package never had
    for gone in ("compliance_score | default(0)", "total_requirements", ".result.compliance_score"):
        assert gone not in text


def test_iec_reads_the_real_fields_and_keeps_findings_separate():
    task = _task(IEC, "Extract compliance data")
    facts = _render_facts(task, {"iec_result": {"json": {"result": IEC_REPORT}}})
    assert _n(facts["total_controls"]) == 55
    assert _n(facts["passed_controls"]) == 2
    assert _n(facts["failed_controls"]) == 53
    assert _n(facts["total_violations"]) == 306        # the finding count stays the finding count
    assert str(facts["overall_compliant"]) == "False"
    assert _n(facts["compliance_score"]) == pytest.approx(3.64)


def test_iec_fails_when_total_controls_is_absent():
    task = _task(IEC, "Fail when OPA did not return the IEC 62443 report")
    for result in ({}, {k: v for k, v in IEC_REPORT.items() if k != "total_controls"}):
        ctx = _with_vars(task, {"iec_result": {"json": {"result": result}}})
        assert "total_controls" in ctx["_iec_missing"]
        assert "length > 0" in task["when"]


def test_iec_store_gets_the_reports_counts():
    store = _task(IEC, "Store IEC 62443 results to PostgreSQL")["vars"]
    assert store["aac_result_total_controls"] == "{{ total_controls }}"
    assert store["aac_result_passed_controls"] == "{{ passed_controls }}"
    assert store["aac_result_failed_controls"] == "{{ failed_controls }}"


# ── evaluate_stored_facts.yml ──────────────────────────────────────────────

STORED = "evaluate_stored_facts.yml"


def _registry():
    return _load(STORED)[0]["vars"]["opa_policy_registry"]


def test_stored_windows_row_is_skipped_not_fed_the_linux_mapper():
    reg = _registry()
    assert reg["CIS Windows Server 2022"]["skip_reason"]
    for name, cfg in reg.items():
        if name != "CIS Windows Server 2022":
            assert not cfg.get("skip_reason"), name


def test_stored_linux_rows_have_a_profile_source():
    reg = _registry()
    assert reg["CIS RHEL 9"]["cis_rhel9_selection"] is True
    assert reg["CIS Ubuntu 22.04"]["cis_linux_subdir"] == "ubuntu_22_04"
    assert reg["CIS Amazon Linux 2023"]["cis_linux_subdir"] == "amazon_linux_2023"


def test_stored_matrix_never_includes_a_skipped_policy():
    task = _task(STORED, "Build evaluation matrix (host × policy)")
    rows = [
        {"hostname": "h-win", "os_distribution": "Windows", "os_version": "2022", "facts_id": 1, "facts_data": {}},
        {"hostname": "h-ub", "os_distribution": "Ubuntu", "os_version": "22.04", "facts_id": 2, "facts_data": {}},
    ]
    for target in ("all", "CIS Windows Server 2022"):
        ctx = {"hosts_query": {"query_result": rows}, "opa_policy_registry": _registry(), "target_policy": target,
               "opa_security_url": "http://opa.invalid"}
        matrix = _render_facts(task, ctx)["eval_matrix"]
        assert all(m["policy_name"] != "CIS Windows Server 2022" for m in matrix), target
    ctx = {"hosts_query": {"query_result": rows}, "opa_policy_registry": _registry(), "target_policy": "all",
           "opa_security_url": "http://opa.invalid"}
    assert [(m["hostname"], m["policy_name"]) for m in _render_facts(task, ctx)["eval_matrix"]] == [
        ("h-ub", "CIS Ubuntu 22.04")]


def test_stored_selection_is_built_per_policy_before_rhel9():
    names = [t.get("name") for t in _tasks(STORED)]
    other = "Validate the profile and attestations of the other CIS Linux benchmarks in the matrix"
    assert names.index(other) + 1 == names.index("Validate the CIS RHEL 9 profile and attestations")
    task = _task(STORED, other)
    matrix = [{"policy_name": "CIS Ubuntu 22.04", "policy_cfg": _registry()["CIS Ubuntu 22.04"]},
              {"policy_name": "CIS Ubuntu 22.04", "policy_cfg": _registry()["CIS Ubuntu 22.04"]},
              {"policy_name": "CIS RHEL 9", "policy_cfg": _registry()["CIS RHEL 9"]}]
    assert _template(task["loop"], {"eval_matrix": matrix, "opa_security_url": "x"}) == ["CIS Ubuntu 22.04"]
    mapper = _task(STORED, "Build OPA input for each host+policy combination (shared mapper)")
    sel = mapper["vars"]["cis_selection"]
    ctx = {"m": {"policy_name": "CIS Ubuntu 22.04", "policy_cfg": _registry()["CIS Ubuntu 22.04"]},
           "cis_rhel9_selection": {"profile": "RHEL"},
           "stored_linux_selections": {"CIS Ubuntu 22.04": {"profile": "level1_server"}},
           "opa_security_url": "http://opa.invalid"}
    assert _template(sel, ctx) == {"profile": "level1_server"}
    ctx["m"] = {"policy_name": "CIS RHEL 9", "policy_cfg": _registry()["CIS RHEL 9"]}
    assert _template(sel, ctx) == {"profile": "RHEL"}


def _insert_args():
    store = _task(STORED, "Store evaluation results to compliance_results")
    return store["community.postgresql.postgresql_query"]["positional_args"], store


def _item(result):
    return {"item": {"m": {"hostname": "h", "policy_name": "CIS Ubuntu 22.04", "facts_id": 1, "os_distribution": "Ubuntu",
                           "os_version": "22.04", "policy_cfg": {"policy_version": "v", "opa_url": "u"}},
                     "input": {}},
            "status": 200, "json": {"result": result}}


def test_stored_percentage_is_never_defaulted_to_zero():
    args, _ = _insert_args()
    # the counts and the percentage (positions 4-7): no default to zero, no finding count
    figures = " ".join(args[4:8]).replace(" ", "")
    assert "default(0)" not in figures
    assert "violations" not in figures
    base = {"total_controls": 246, "passed_controls": 0, "failed_controls": 246, "violations": ["x"] * 247}
    null = _template(args[7], {"item": _item({**base, "compliance_percentage": None})})
    assert _is_none(null)
    assert _n(_template(args[7], {"item": _item({**base, "compliance_percentage": 57.0})})) == 57.0
    assert _n(_template(args[6], {"item": _item(base)})) == 246       # failed controls, not 247 findings


def test_stored_row_needs_all_three_counts():
    _, store = _insert_args()
    conds = store["when"]
    assert len(conds) == 4
    for field in ("total_controls", "passed_controls", "failed_controls"):
        assert any(field in c for c in conds), field
