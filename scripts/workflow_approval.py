#!/usr/bin/env python3
"""Read an AAP workflow approval for the job that is recording it.

ansible/playbooks/patch_change_record.yml (action: approve) records who
approved a change. The approval is never taken from a launch variable. It is
read from the controller's own records: the nodes of the workflow job this job
runs in, and the workflow approval record(s) that gate this job.

Pure Python, standard library only, no network (tests/test_workflow_approval.py).

    workflow_approval.py identity < {"job": {...}, "job_id": N,
                                     "claimed_job_id": .., "claimed_workflow_job_id": ..}
        -> {"job_id": N, "workflow_job_id": W}   from the job's own record
    workflow_approval.py opener   < same input as identity
        -> {"job_id": N|null, "workflow_job_id": W|null, "note": ...}
           for the step that OPENS a record: nulls when the record cannot be
           used or no workflow owns the job; fails only on a disagreeing claim
    workflow_approval.py walk     < {"nodes": [...], "job_id": N}
        -> {"approval_job_ids": [...]}       the approvals that gate job N
    workflow_approval.py verdict  < {"nodes": [...], "job_id": N,
                                     "workflow_job_id": W, "approvals": [...]}
        -> {"approved_by", "approved_at", "approval_ref", "approval_ids",
            "workflow_job_id", "node_job_ids"}

Exit 2 with the reason on stderr when there is no valid approval. Nothing is
then recorded.

API shapes (AWX source, awx/api/serializers.py and awx/main/models/workflow.py):
  GET /api/controller/v2/jobs/<id>/
      id, status, summary_fields.source_workflow_job.id (UnifiedJobSerializer:
      present when a workflow job owns the job)
  GET /api/controller/v2/workflow_jobs/<id>/workflow_nodes/
      results[]: id, job, do_not_run, success_nodes, failure_nodes,
                 always_nodes, summary_fields.job.{type,status}
  GET /api/controller/v2/workflow_approvals/<id>/
      id, status ('successful' when approved, 'failed' when denied or timed
      out, 'canceled'), timed_out, finished,
      summary_fields.approved_or_denied_by.username

Which approvals gate a job
  Walk back from the job's node through the parents that ran and whose outcome
  led to the child. On each path the first approval node met is a gating
  approval, and it must lead on by its SUCCESS edge (an approval that also
  leads on when denied is not a gate). Every path must meet one: a path that
  reaches the start of the workflow with no approval means the job could have
  run unapproved, and that fails. An approval node on another branch is not on
  any path and does not count. Every gating approval must be approved.
"""
from __future__ import annotations

import argparse
import json
import sys

EDGES = (("success_nodes", "success"), ("failure_nodes", "failure"), ("always_nodes", "always"))


class ApprovalError(ValueError):
    pass


def _job_summary(node):
    summary = node.get("summary_fields")
    job = summary.get("job") if isinstance(summary, dict) else None
    return job if isinstance(job, dict) else {}


def _is_approval(node):
    return _job_summary(node).get("type") == "workflow_approval"


def _ran(node):
    return node.get("job") is not None and not node.get("do_not_run")


def _led_on(node, edge):
    """Did this non-approval parent's outcome follow `edge` to the child?"""
    status = _job_summary(node).get("status")
    if edge == "always":
        return status in ("successful", "failed", "error", "canceled")
    if edge == "success":
        return status == "successful"
    return status in ("failed", "error", "canceled")


def _int(value, what):
    if isinstance(value, bool) or not str(value).strip().isdigit():
        raise ApprovalError("%s is not a number" % what)
    return int(str(value).strip())


def identity(job, job_id, claimed_job_id=None, claimed_workflow_job_id=None):
    """This job and the workflow job that owns it, from the controller's record.

    `job_id` is the JOB_ID of the job environment. The awx_* variables are not
    trusted for identity; when present they must agree with the record.
    """
    job_id = _int(job_id, "the job id of the job environment")
    if not isinstance(job, dict) or isinstance(job.get("id"), bool) or job.get("id") != job_id:
        raise ApprovalError("the controller did not return the record of job %s" % job_id)
    if job.get("status") != "running":
        raise ApprovalError("job %s is %r on the controller, not running" % (job_id, job.get("status")))
    summary = job.get("summary_fields")
    source = summary.get("source_workflow_job") if isinstance(summary, dict) else None
    workflow = source.get("id") if isinstance(source, dict) else None
    if isinstance(workflow, bool) or not isinstance(workflow, int):
        raise ApprovalError("job %s is not owned by a workflow job, so there is no approval to read" % job_id)
    for claimed, actual, what in ((claimed_job_id, job_id, "awx_job_id"),
                                  (claimed_workflow_job_id, workflow, "awx_workflow_job_id")):
        if claimed is not None and str(claimed).strip() != str(actual):
            raise ApprovalError("%s (%s) disagrees with the controller's record (%s)" % (what, claimed, actual))
    return {"job_id": job_id, "workflow_job_id": workflow}


def opener(job, job_id, claimed_job_id=None, claimed_workflow_job_id=None):
    """What the open step may store: this job and its workflow job, or nulls.

    Nothing claimed is ever stored. A claim that disagrees with a usable
    record fails; a record that cannot be used stores nulls.
    """
    nothing = {"job_id": None, "workflow_job_id": None}
    try:
        job_id = _int(job_id, "the job id of the job environment")
    except ApprovalError:
        return dict(nothing, note="no job id in the job environment")
    if not isinstance(job, dict) or isinstance(job.get("id"), bool) or job.get("id") != job_id:
        return dict(nothing, note="the controller did not return the record of job %s" % job_id)
    if job.get("status") != "running":
        return dict(nothing, note="job %s is not running on the controller" % job_id)
    summary = job.get("summary_fields")
    source = summary.get("source_workflow_job") if isinstance(summary, dict) else None
    workflow = source.get("id") if isinstance(source, dict) else None
    if isinstance(workflow, bool) or not isinstance(workflow, int):
        workflow = None
    for claimed, actual, what in ((claimed_job_id, job_id, "awx_job_id"),
                                  (claimed_workflow_job_id, workflow, "awx_workflow_job_id")):
        if claimed is not None and str(claimed).strip() != str(actual):
            raise ApprovalError("%s (%s) disagrees with the controller's record (%s)" % (what, claimed, actual))
    note = "from the controller's record" if workflow is not None else "job %s is not owned by a workflow job" % job_id
    return {"job_id": job_id, "workflow_job_id": workflow, "note": note}


def gating_approvals(nodes, job_id):
    """The workflow nodes whose approval gates the job `job_id`."""
    job_id = _int(job_id, "the job id")
    if not isinstance(nodes, list) or not nodes or not all(isinstance(n, dict) for n in nodes):
        raise ApprovalError("the workflow node list is empty or malformed")
    by_id = {}
    for node in nodes:
        if not isinstance(node.get("id"), int) or node["id"] in by_id:
            raise ApprovalError("the workflow node list has a missing or repeated node id")
        by_id[node["id"]] = node
    mine = [n for n in nodes if n.get("job") == job_id]
    if len(mine) != 1:
        raise ApprovalError("job %s is not exactly one node of this workflow job" % job_id)

    parents = {}
    for node in nodes:
        for field, edge in EDGES:
            children = node.get(field) or []
            if not isinstance(children, list):
                raise ApprovalError("node %s has a malformed %s" % (node["id"], field))
            for child in children:
                if child not in by_id:
                    raise ApprovalError("node %s points at a node outside this workflow job" % node["id"])
                parents.setdefault(child, []).append((node, edge))

    gating, seen, todo = {}, set(), [mine[0]["id"]]
    while todo:
        child = todo.pop()
        if child in seen:
            continue
        seen.add(child)
        leads = 0
        for parent, edge in parents.get(child, []):
            if not _ran(parent):
                continue
            if _is_approval(parent):
                if edge != "success":
                    raise ApprovalError(
                        "approval node %s leads on by its %s edge, so it does not gate the job" % (parent["id"], edge)
                    )
                gating[parent["id"]] = parent
                leads += 1
            elif _led_on(parent, edge):
                todo.append(parent["id"])
                leads += 1
        if leads == 0:
            raise ApprovalError(
                "no approval node precedes this job on every path (node %s is reached without one)" % child
            )
    if not gating:
        raise ApprovalError("no approval node precedes this job")
    return [gating[key] for key in sorted(gating)]


def walk(nodes, job_id):
    return {"approval_job_ids": [_int(n["job"], "an approval job id") for n in gating_approvals(nodes, job_id)]}


def _state(record):
    if record.get("timed_out"):
        return "timed out"
    status = record.get("status")
    if status == "successful":
        return "approved"
    return {"failed": "denied", "pending": "still pending", "canceled": "canceled"}.get(status, "in state %r" % (status,))


def verdict(nodes, job_id, workflow_job_id, approvals):
    """Who approved, and when. Raises unless every gating approval is approved."""
    workflow_job_id = _int(workflow_job_id, "the workflow job id")
    wanted = walk(nodes, job_id)["approval_job_ids"]
    if not isinstance(approvals, list) or not all(isinstance(a, dict) for a in approvals):
        raise ApprovalError("the approval records are malformed")
    by_id = {}
    for record in approvals:
        by_id.setdefault(record.get("id"), []).append(record)
    approvers, finished = [], []
    for approval_id in wanted:
        records = by_id.get(approval_id, [])
        if len(records) != 1:
            raise ApprovalError("approval %s was not read from the controller exactly once" % approval_id)
        record = records[0]
        state = _state(record)
        if state != "approved":
            raise ApprovalError("approval %s is %s" % (approval_id, state))
        summary = record.get("summary_fields")
        who = summary.get("approved_or_denied_by") if isinstance(summary, dict) else None
        name = who.get("username") if isinstance(who, dict) else None
        when = record.get("finished")
        if not isinstance(name, str) or not name.strip() or not isinstance(when, str) or not when.strip():
            raise ApprovalError("approval %s does not say who approved it or when" % approval_id)
        approvers.append(name.strip())
        finished.append(when.strip())
    return {
        "approved_by": ", ".join(sorted(set(approvers))),
        "approved_at": max(finished),
        "approval_ref": "workflow_job %d; workflow_approval %s"
        % (workflow_job_id, ", ".join(str(i) for i in wanted)),
        "approval_ids": wanted,
        "workflow_job_id": workflow_job_id,
        "node_job_ids": sorted(n["job"] for n in nodes if isinstance(n.get("job"), int) and not isinstance(n["job"], bool)),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", choices=("identity", "opener", "walk", "verdict"))
    args = parser.parse_args(argv)
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            raise ApprovalError("input must be a JSON object")
        if args.mode == "identity":
            result = identity(payload.get("job"), payload.get("job_id"), payload.get("claimed_job_id"),
                              payload.get("claimed_workflow_job_id"))
        elif args.mode == "opener":
            result = opener(payload.get("job"), payload.get("job_id"), payload.get("claimed_job_id"),
                            payload.get("claimed_workflow_job_id"))
        elif args.mode == "walk":
            result = walk(payload.get("nodes"), payload.get("job_id"))
        else:
            result = verdict(
                payload.get("nodes"), payload.get("job_id"), payload.get("workflow_job_id"), payload.get("approvals")
            )
    except (ValueError, KeyError, TypeError) as exc:
        print("workflow_approval: %s" % exc, file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
