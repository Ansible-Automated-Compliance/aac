"""Tests for scripts/workflow_approval.py: which workflow approval gates a job,
and whether it was approved.

The node and approval records are CONSTRUCTED in the shape the controller API
documents (AWX awx/api/serializers.py: WorkflowJobNodeSerializer,
WorkflowApprovalSerializer); none was captured from a controller.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "workflow_approval.py"
spec = importlib.util.spec_from_file_location("workflow_approval", SCRIPT)
wa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wa)

WF = 900
ME = 103


def node(node_id, job, kind="job", status="successful", success=(), failure=(), always=(), do_not_run=False):
    """One entry of GET /workflow_jobs/<id>/workflow_nodes/ results (constructed)."""
    return {
        "id": node_id, "type": "workflow_job_node", "workflow_job": WF, "job": job,
        "unified_job_template": 7, "success_nodes": list(success), "failure_nodes": list(failure),
        "always_nodes": list(always), "all_parents_must_converge": False, "do_not_run": do_not_run,
        "identifier": "node-%d" % node_id,
        "summary_fields": {} if job is None else {
            "job": {"id": job, "name": "constructed", "status": status, "failed": status != "successful",
                    "type": kind, "elapsed": 1.0}},
    }


def approval(job, status="successful", timed_out=False, user="approver.one", finished="2026-12-07T10:00:00.000000Z"):
    """GET /workflow_approvals/<id>/ (constructed)."""
    record = {"id": job, "type": "workflow_approval", "status": status, "timed_out": timed_out,
              "finished": finished, "summary_fields": {}}
    if user:
        record["summary_fields"]["approved_or_denied_by"] = {
            "id": 5, "username": user, "first_name": "", "last_name": ""}
    return record


def linear(approval_status="successful"):
    """open (101) -> approval (102) -> this job (103) -> remediation (not started)."""
    return [
        node(1, 101, success=[2]),
        node(2, 102, kind="workflow_approval", status=approval_status, success=[3]),
        node(3, ME, status="running", success=[4]),
        node(4, None),
    ]


def test_approved():
    nodes = linear()
    assert wa.walk(nodes, ME) == {"approval_job_ids": [102]}
    assert wa.verdict(nodes, ME, WF, [approval(102)]) == {
        "approved_by": "approver.one", "approved_at": "2026-12-07T10:00:00.000000Z",
        "approval_ref": "workflow_job 900; workflow_approval 102",
        "approval_ids": [102], "workflow_job_id": 900, "node_job_ids": [101, 102, 103]}


@pytest.mark.parametrize("record,word", [
    (approval(102, status="failed"), "denied"),
    (approval(102, status="failed", timed_out=True, user=None), "timed out"),
    (approval(102, status="pending", user=None, finished=None), "pending"),
    (approval(102, status="canceled", user=None), "canceled"),
    (approval(102, status="running", user=None, finished=None), "in state"),
    (approval(102, user=None), "does not say who"),
    (approval(102, finished=None), "does not say who"),
    (approval(102, user="  "), "does not say who"),
    # approved by status but flagged timed out: not an approval
    (approval(102, timed_out=True), "timed out"),
])
def test_anything_but_an_approved_record_records_nothing(record, word):
    with pytest.raises(wa.ApprovalError, match=word):
        wa.verdict(linear(), ME, WF, [record])


@pytest.mark.parametrize("records", [[], [approval(999)], [approval(102), approval(102)], "x", [None]])
def test_missing_or_repeated_approval_record_fails(records):
    with pytest.raises(wa.ApprovalError):
        wa.verdict(linear(), ME, WF, records)


def test_no_approval_node_before_the_job():
    nodes = [node(1, 101, success=[3]), node(3, ME, status="running")]
    with pytest.raises(wa.ApprovalError, match="without one"):
        wa.walk(nodes, ME)
    with pytest.raises(wa.ApprovalError):
        wa.walk([node(3, ME, status="running")], ME)


def test_approval_on_a_different_branch_does_not_count():
    # root -> approval -> other job ; root -> this job
    nodes = [
        node(1, 101, success=[2, 3]),
        node(2, 102, kind="workflow_approval", success=[5]),
        node(3, ME, status="running"),
        node(5, 105),
    ]
    with pytest.raises(wa.ApprovalError, match="without one"):
        wa.walk(nodes, ME)
    with pytest.raises(wa.ApprovalError):
        wa.verdict(nodes, ME, WF, [approval(102)])


def test_approval_after_the_job_does_not_count():
    nodes = [node(1, 101, success=[3]), node(3, ME, status="running", success=[2]),
             node(2, 102, kind="workflow_approval")]
    with pytest.raises(wa.ApprovalError):
        wa.walk(nodes, ME)


def test_two_approvals_in_sequence_the_nearest_gates():
    nodes = [
        node(1, 101, kind="workflow_approval", success=[2]),
        node(2, 102, kind="workflow_approval", success=[3]),
        node(3, ME, status="running"),
    ]
    assert wa.walk(nodes, ME) == {"approval_job_ids": [102]}


def test_two_approvals_in_parallel_must_both_be_approved():
    nodes = [
        node(1, 101, success=[2, 6]),
        node(2, 102, kind="workflow_approval", success=[3]),
        node(6, 106, kind="workflow_approval", success=[3]),
        node(3, ME, status="running"),
    ]
    assert wa.walk(nodes, ME) == {"approval_job_ids": [102, 106]}
    both = wa.verdict(nodes, ME, WF, [approval(102, user="b.second", finished="2026-12-07T10:05:00Z"),
                                      approval(106, user="a.first", finished="2026-12-07T10:01:00Z")])
    assert both["approved_by"] == "a.first, b.second"
    assert both["approved_at"] == "2026-12-07T10:05:00Z"
    assert both["approval_ref"] == "workflow_job 900; workflow_approval 102, 106"
    assert both["approval_ids"] == [102, 106]
    with pytest.raises(wa.ApprovalError, match="106 is denied"):
        wa.verdict(nodes, ME, WF, [approval(102), approval(106, status="failed")])
    with pytest.raises(wa.ApprovalError):
        wa.verdict(nodes, ME, WF, [approval(102)])


def test_a_second_path_with_no_approval_fails():
    # the job is reachable through the approval and also straight from the root
    nodes = [
        node(1, 101, success=[2, 3]),
        node(2, 102, kind="workflow_approval", success=[3]),
        node(3, ME, status="running"),
    ]
    with pytest.raises(wa.ApprovalError, match="without one"):
        wa.walk(nodes, ME)


def test_a_parent_that_did_not_run_is_not_a_path():
    nodes = [
        node(1, 101, success=[2]),
        node(2, 102, kind="workflow_approval", success=[3]),
        node(9, None, success=[3], do_not_run=True),
        node(3, ME, status="running"),
    ]
    assert wa.walk(nodes, ME) == {"approval_job_ids": [102]}


def test_approval_that_also_leads_on_when_denied_is_not_a_gate():
    for field in ("failure", "always"):
        nodes = [node(2, 102, kind="workflow_approval", **{field: [3]}), node(3, ME, status="running")]
        with pytest.raises(wa.ApprovalError, match="does not gate"):
            wa.walk(nodes, ME)


def test_approval_reached_through_an_intermediate_job():
    nodes = [
        node(2, 102, kind="workflow_approval", success=[5]),
        node(5, 105, always=[3]),
        node(3, ME, status="running"),
    ]
    assert wa.walk(nodes, ME) == {"approval_job_ids": [102]}
    # the intermediate job failed, so its success edge was not the way here
    nodes = [
        node(2, 102, kind="workflow_approval", success=[5]),
        node(5, 105, status="failed", success=[3]),
        node(3, ME, status="running"),
    ]
    with pytest.raises(wa.ApprovalError):
        wa.walk(nodes, ME)


@pytest.mark.parametrize("nodes,job", [
    ([], ME), (None, ME), ("x", ME), ([1], ME),
    (linear(), 555),                                   # this job is not in the workflow
    (linear(), "abc"), (linear(), True),
    (linear() + [node(8, ME)], ME),                    # two nodes claim the job
    ([node(1, 101, success=[77]), node(3, ME)], ME),   # edge to a node of another workflow
    ([node(1, 101), node(1, ME)], ME),                 # repeated node id
    ([dict(node(3, ME), success_nodes="3")], ME),
])
def test_malformed_or_foreign_node_lists_fail(nodes, job):
    with pytest.raises(wa.ApprovalError):
        wa.walk(nodes, job)


def test_cycle_in_the_node_list_terminates():
    nodes = [node(1, 101, success=[3]), node(3, ME, status="successful", success=[1])]
    with pytest.raises(wa.ApprovalError):
        wa.walk(nodes, ME)


def job_record(job_id=ME, status="running", workflow=WF):
    """GET /jobs/<id>/ (constructed)."""
    record = {"id": job_id, "type": "job", "status": status, "summary_fields": {}}
    if workflow is not None:
        record["summary_fields"]["source_workflow_job"] = {"id": workflow, "name": "constructed", "status": "running"}
    return record


def test_identity_comes_from_the_jobs_own_record():
    assert wa.identity(job_record(), str(ME)) == {"job_id": ME, "workflow_job_id": WF}
    # the awx_* variables may be present when they agree
    assert wa.identity(job_record(), ME, claimed_job_id=str(ME), claimed_workflow_job_id=WF)["workflow_job_id"] == WF


@pytest.mark.parametrize("job,job_id,claimed_job,claimed_wf,word", [
    (job_record(), ME, None, 901, "awx_workflow_job_id"),          # variable names another workflow
    (job_record(), ME, 555, None, "awx_job_id"),
    (job_record(workflow=901), ME, None, WF, "awx_workflow_job_id"),
    (job_record(status="successful"), ME, None, None, "not running"),
    (job_record(status="pending"), ME, None, None, "not running"),
    (job_record(status="failed"), ME, None, None, "not running"),
    (job_record(workflow=None), ME, None, None, "not owned by a workflow"),
    (job_record(workflow="900"), ME, None, None, "not owned by a workflow"),
    (job_record(job_id=104), ME, None, None, "did not return the record"),
    ({}, ME, None, None, "did not return the record"),
    (None, ME, None, None, "did not return the record"),
    (job_record(), "", None, None, "not a number"),
])
def test_identity_fails_on_disagreement_or_a_job_that_is_not_a_running_workflow_node(job, job_id, claimed_job, claimed_wf, word):
    with pytest.raises(wa.ApprovalError, match=word):
        wa.identity(job, job_id, claimed_job, claimed_wf)


def test_opener_stores_only_what_the_controller_says():
    assert wa.opener(job_record(job_id=101), "101") == {
        "job_id": 101, "workflow_job_id": WF, "note": "from the controller's record"}
    assert wa.opener(job_record(job_id=101), 101, claimed_job_id=101, claimed_workflow_job_id=str(WF))["workflow_job_id"] == WF
    # a job no workflow owns: the job is stored, the workflow is not
    alone = wa.opener(job_record(job_id=101, workflow=None), 101)
    assert (alone["job_id"], alone["workflow_job_id"]) == (101, None)


@pytest.mark.parametrize("job,job_id", [
    (None, 101), ({}, 101), (job_record(job_id=999), 101),           # not this job's record
    (job_record(job_id=101, status="successful"), 101),               # not running
    (job_record(job_id=101), ""), (job_record(job_id=101), "x"),      # no job environment
])
def test_opener_stores_nothing_when_the_record_cannot_be_used(job, job_id):
    # even with a claim: a claimed value is never stored
    out = wa.opener(job, job_id, claimed_workflow_job_id=WF)
    assert (out["job_id"], out["workflow_job_id"]) == (None, None)


@pytest.mark.parametrize("job,claimed_job,claimed_wf", [
    (job_record(job_id=101), None, 901),
    (job_record(job_id=101), 555, None),
    (job_record(job_id=101, workflow=None), None, WF),    # claims a workflow the record does not have
])
def test_opener_refuses_a_claim_that_disagrees_with_the_record(job, claimed_job, claimed_wf):
    with pytest.raises(wa.ApprovalError, match="disagrees"):
        wa.opener(job, 101, claimed_job, claimed_wf)


def _cli(mode, payload):
    return subprocess.run([sys.executable, str(SCRIPT), mode], input=json.dumps(payload),
                          capture_output=True, text=True, check=False)


def test_cli_walk_and_verdict():
    out = _cli("walk", {"nodes": linear(), "job_id": ME})
    assert out.returncode == 0 and json.loads(out.stdout) == {"approval_job_ids": [102]}
    out = _cli("verdict", {"nodes": linear(), "job_id": ME, "workflow_job_id": WF, "approvals": [approval(102)]})
    assert out.returncode == 0 and json.loads(out.stdout)["approved_by"] == "approver.one"
    out = _cli("identity", {"job": job_record(), "job_id": "103", "claimed_job_id": None, "claimed_workflow_job_id": None})
    assert out.returncode == 0 and json.loads(out.stdout) == {"job_id": 103, "workflow_job_id": 900}


@pytest.mark.parametrize("mode,payload", [
    ("walk", {"nodes": [node(3, ME)], "job_id": ME}),
    ("verdict", {"nodes": linear(), "job_id": ME, "workflow_job_id": WF, "approvals": [approval(102, status="failed")]}),
    ("verdict", {"nodes": linear(), "job_id": ME, "approvals": [approval(102)]}),
    ("verdict", []),
    ("identity", {"job": job_record(status="successful"), "job_id": 103}),
    ("identity", {"job": job_record(), "job_id": 103, "claimed_workflow_job_id": 901}),
])
def test_cli_exits_2_and_prints_nothing_to_stdout_without_an_approval(mode, payload):
    out = _cli(mode, payload)
    assert out.returncode == 2 and out.stdout == "" and "workflow_approval:" in out.stderr
