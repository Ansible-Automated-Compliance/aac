"""What aac_store_results stores: the policy's counts, the policy's verdict.

The role's own computation is run here with Ansible's templating engine: every
set_fact task of tasks/main.yml in order, with its `when`. Nothing else runs:
the waiver query to OPA is replaced by the answer a test supplies, and the two
INSERT tasks and the certification include are not executed; their arguments
are rendered and returned, so each test sees exactly what would be written to
compliance_results and passed to aac_store_certification.

Covered: the stored compliant flag (verdict AND no failed control AND no active
violation), the documented aac_result_compliant input, waivers (findings move,
counts do not), and what the Certifiable Audit Artifact is given.
Not covered: the SQL itself, the database, a live OPA.
"""
import json
import pathlib
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from _ansible_render import render_set_fact, template, trust, truthy, when_true  # noqa: E402

ROLE = ROOT / "ansible" / "roles" / "aac_store_results"

V_A = {"control_id": "1.1.1", "severity": "high", "message": "1.1.1: cramfs is loadable"}
V_B = {"control_id": "5.2.1", "severity": "high", "message": "5.2.1: sshd permits root login"}
V_B2 = {"control_id": "5.2.1", "severity": "low", "message": "5.2.1: sshd_config is group-writable"}
WAIVER = {"host": "*", "framework": "*", "control_id": "5.2.1", "reason": "r", "approver": "a", "expires": "2099-01-01"}


class RoleRefused(Exception):
    """An assert task of the role failed: nothing is stored."""


def decision(violations, waived):
    """The shape of data.exceptions.decision for these findings."""
    return {"json": {"result": {
        "active_violations": [v for v in violations if v not in waived],
        "waived": [{"violation": v, "waiver": WAIVER} for v in waived],
        "waived_count": len(waived), "expired_matches": [], "rejected": [], "rejected_count": 0,
        "expiring_soon": []}}}


def run_role(waiver_resp=None, **caller):
    """Returns (row, caa): the compliance_results row and the certification vars."""
    ctx = trust(yaml.safe_load((ROLE / "defaults" / "main.yml").read_text()))
    ctx.update({"inventory_hostname": "host1.example.com", "opa_security_url": "http://opa.example.com:8181",
                "pg_host": "db.example.com", "pg_password": "unused-in-test", "ansible_facts": {},
                "aac_result_policy_name": "Test Policy", "aac_result_policy_version": "v1",
                "aac_result_framework": "test_framework", "aac_caa_enabled": True})
    ctx.update(caller)
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())
    row = caa = None
    for task in tasks:
        name = task.get("name", "")
        if "assert" in task:
            if when_true(task, ctx):
                for cond in task["assert"]["that"]:
                    if not truthy(template("{{ (" + cond + ") | bool }}", ctx)):
                        raise RoleRefused(name)
        elif "set_fact" in task:
            if when_true(task, ctx):
                ctx.update(render_set_fact(task, ctx))
        elif "uri" in task:
            assert name == "Query waiver decision from OPA"
            asked = when_true(task, ctx)
            ctx[task["register"]] = waiver_resp if (asked and waiver_resp is not None) else {"skipped": True}
        elif "community.postgresql.postgresql_query" in task:
            if when_true(task, ctx):
                args = [template(a, ctx) for a in task["community.postgresql.postgresql_query"]["positional_args"]]
                cols = ["hostname", "framework", "policy_name", "policy_version", "total_controls", "passed_controls",
                        "failed_controls", "compliance_percentage", "compliant", "violations", "metadata",
                        "policy_sha", "project_sha"]
                assert len(args) == len(cols), "no facts_id in these tests"
                row = dict(zip(cols, args))
                for col in ("violations", "metadata"):
                    row[col] = json.loads(row[col])
        elif "include_role" in task:
            assert task["include_role"]["name"] == "aac_store_certification"
            if when_true(task, ctx):
                caa = {k: template(v, ctx) for k, v in task["vars"].items()}
    assert row is not None
    return row, caa


def as_bool(value):
    return str(value).strip().lower() == "true"


def report(violations, total=10, failed=None, **extra):
    failed = len({v["control_id"] for v in violations}) if failed is None else failed
    return dict(aac_result_violations=violations, aac_result_total_controls=total,
                aac_result_failed_controls=failed, aac_result_passed_controls=total - failed,
                aac_result_compliance_pct=round((total - failed) * 100.0 / total, 2), **extra)


# ── the verdict ──────────────────────────────────────────────────────────────

def test_a_clean_report_with_a_true_verdict_is_stored_compliant():
    row, caa = run_role(**report([], aac_result_compliant=True))
    assert as_bool(row["compliant"]) and caa["aac_caa_compliance_status"] == "compliant"


def test_the_policy_verdict_wins_over_clean_counts():
    """No failed control and no violation, but the policy said not compliant
    (an unassessed section, missing evidence, a profile not selected)."""
    row, caa = run_role(**report([], aac_result_compliant=False))
    assert not as_bool(row["compliant"])
    assert caa["aac_caa_compliance_status"] == "non_compliant"


@pytest.mark.parametrize("key", ["compliant", "is_compliant"])
def test_a_false_verdict_in_the_metadata_is_read(key):
    row, _ = run_role(**report([], aac_result_metadata={key: False}))
    assert not as_bool(row["compliant"])


def test_the_explicit_input_wins_over_the_metadata():
    row, _ = run_role(**report([], aac_result_compliant=False, aac_result_metadata={"is_compliant": True}))
    assert not as_bool(row["compliant"])


@pytest.mark.parametrize("violations, failed", [([V_A], 1), ([V_A], 0), ([], 1)])
def test_a_true_verdict_cannot_store_true_over_a_failed_control_or_a_violation(violations, failed):
    row, caa = run_role(**report(violations, failed=failed, aac_result_compliant=True))
    assert not as_bool(row["compliant"])
    assert caa["aac_caa_compliance_status"] == "non_compliant"


def test_no_verdict_anywhere_leaves_the_counts_to_decide():
    clean, _ = run_role(**report([]))
    dirty, _ = run_role(**report([V_A]))
    assert as_bool(clean["compliant"]) and not as_bool(dirty["compliant"])


# ── waivers ──────────────────────────────────────────────────────────────────

def test_a_waiver_moves_the_finding_and_leaves_the_counts_and_the_verdict():
    """Two controls failed; the waiver covers every finding of one of them."""
    row, _ = run_role(decision([V_A, V_B], [V_B]), **report([V_A, V_B], aac_result_compliant=False))
    assert row["violations"] == [V_A]
    assert row["metadata"]["waived_count"] == 1
    assert [w["violation"] for w in row["metadata"]["waivers_applied"]] == [V_B]
    assert (int(row["total_controls"]), int(row["passed_controls"]), int(row["failed_controls"])) == (10, 8, 2)
    assert float(row["compliance_percentage"]) == 80.0
    assert not as_bool(row["compliant"])


def test_waived_findings_are_not_subtracted_from_failed_controls():
    """One control, three findings, two of them waived: the control still fails.
    Subtracting findings from controls stored failed 0, 100 % and compliant."""
    v3 = dict(V_B, message="5.2.1: third finding")
    row, caa = run_role(decision([V_B, V_B2, v3], [V_B2, v3]), **report([V_B, V_B2, v3], aac_result_compliant=False))
    assert int(row["failed_controls"]) == 1 and int(row["passed_controls"]) == 9
    assert float(row["compliance_percentage"]) == 90.0
    assert row["violations"] == [V_B] and row["metadata"]["waived_count"] == 2
    assert not as_bool(row["compliant"])
    assert caa["aac_caa_compliance_status"] == "non_compliant"


def test_every_finding_waived_does_not_turn_a_false_verdict_into_compliant():
    row, caa = run_role(decision([V_B, V_B2], [V_B, V_B2]), **report([V_B, V_B2], aac_result_compliant=False))
    assert row["violations"] == [] and row["metadata"]["waived_count"] == 2
    assert int(row["failed_controls"]) == 1
    assert not as_bool(row["compliant"])
    assert caa["aac_caa_compliance_status"] == "non_compliant"


def test_every_finding_waived_with_no_verdict_stated_is_not_compliant_either():
    """A caller that passes no verdict: the failed control it reported still stands."""
    row, _ = run_role(decision([V_B], [V_B]), **report([V_B]))
    assert int(row["failed_controls"]) == 1 and not as_bool(row["compliant"])


def test_an_incomplete_waiver_decision_waives_nothing():
    resp = {"json": {"result": {"waived_count": 1, "waived": [{"violation": V_B, "waiver": WAIVER}]}}}
    row, _ = run_role(resp, **report([V_A, V_B], aac_result_compliant=False))
    assert row["violations"] == [V_A, V_B] and "waived_count" not in row["metadata"]


def test_an_unreachable_policy_engine_waives_nothing():
    row, _ = run_role({"status": -1, "msg": "connection refused"}, **report([V_A], aac_result_compliant=False))
    assert row["violations"] == [V_A] and "waivers_applied" not in row["metadata"]


# ── the Certifiable Audit Artifact ───────────────────────────────────────────

def test_the_artifact_carries_the_waiver_record_and_the_same_status():
    opa_result = {"compliant": False, "violations": [V_A, V_B]}
    row, caa = run_role(decision([V_A, V_B], [V_B]),
                        **report([V_A, V_B], aac_result_compliant=False, aac_result_caa_result=opa_result))
    assert caa["aac_caa_compliance_status"] == ("compliant" if as_bool(row["compliant"]) else "non_compliant")
    waivers = caa["aac_caa_result"]["waivers"]
    assert waivers["applied_count"] == 1
    assert [w["violation"] for w in waivers["applied"]] == [V_B]
    assert waivers["active_violations"] == row["violations"] == [V_A]
    # what the policy decided is kept whole beside it
    assert caa["aac_caa_result"]["violations"] == [V_A, V_B]
    assert caa["aac_caa_violations"] == [V_A, V_B]


def test_no_waiver_no_waiver_block_in_the_artifact():
    _, caa = run_role(decision([V_A], []), **report([V_A], aac_result_compliant=False,
                                                    aac_result_caa_result={"compliant": False}))
    assert "waivers" not in caa["aac_caa_result"]


# ── the policy fingerprint ───────────────────────────────────────────────────

@pytest.mark.parametrize("sha", [None, "", "   "])
def test_a_caller_that_requires_the_fingerprint_stores_nothing_without_it(sha):
    extra = {} if sha is None else {"aac_policy_sha": sha}
    with pytest.raises(RoleRefused, match="policy fingerprint"):
        run_role(**report([], aac_result_compliant=True, aac_result_require_policy_sha=True, **extra))


def test_with_the_fingerprint_the_row_carries_it():
    row, _ = run_role(**report([], aac_result_compliant=True, aac_result_require_policy_sha=True, aac_policy_sha="ab" * 32))
    assert row["policy_sha"] == "ab" * 32


def test_callers_that_do_not_resolve_provenance_are_not_refused():
    row, _ = run_role(**report([], aac_result_compliant=True))
    assert row["policy_sha"] == ""
