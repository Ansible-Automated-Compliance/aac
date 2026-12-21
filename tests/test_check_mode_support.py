"""Check mode contract for the playbooks that change managed hosts.

docs/reference/CHECK_MODE.md lists the playbooks that support `--check`.
For those, this pins the two things a preview depends on:

* a read-only command whose output later tasks read (`changed_when: false`
  plus `register`) runs under `--check` (`check_mode: false`); skipped, it
  leaves the later tasks with no data, and the crypto miner scan then
  reported a host with a miner on it as clean;
* no task that changes something opts out of check mode.

Every task the playbook runs is checked, not only its own: the walk follows
include_role / import_role (and a play's roles:) into the role's tasks, and
include_tasks / import_tasks into the files they name. A branch guarded by
`when: not ansible_check_mode` does not run under --check and is not walked.
"""
import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLAYBOOKS = ROOT / "ansible" / "playbooks"
DOC = ROOT / "docs" / "reference" / "CHECK_MODE.md"

SUPPORTED = [
    "apply_remediation.yml",
    "crypto_miner_detection_remediation.yml",
    "pqc_issue_certificate.yml",
    "pqc_remediate_crypto_policy.yml",
    "pqc_remediate_nginx_tls.yml",
    "remediate_ocp_nerc_cip.yml",
    "hardening/windows_server_2022/harden_account_policies.yml",
    "hardening/windows_server_2022/harden_account_policies_fix.yml",
    "hardening/windows_server_2022/harden_audit_policy.yml",
    "hardening/windows_server_2022/harden_endpoint_security.yml",
    "hardening/windows_server_2022/harden_system_services.yml",
]

COMMAND = re.compile(r"(^|\.)(shell|command|raw|script|win_shell|win_command|win_powershell)$")

# Tasks allowed to run for real under --check although they write: each
# touches only a temporary file on the controller, never a managed host.
CONTROLLER_TEMP_FILE = {
    ("apply_remediation.yml", "Write generated tasks to temp file"),
    ("apply_remediation.yml", "Clean up temp task file"),
}


ROLE_DIRS = [ROOT / "ansible" / "roles"]
COLLECTIONS = ROOT / "collections" / "ansible_collections"
INCLUDE_ROLE = re.compile(r"^(ansible\.builtin\.)?(include_role|import_role)$")
INCLUDE_TASKS = re.compile(r"^(ansible\.builtin\.)?(include_tasks|import_tasks|include)$")
TEMPLATED = re.compile(r"\{\{.*?\}\}")


def _role_dir(name):
    """aac.pqc.remediate_nginx_tls -> collections/ansible_collections/aac/pqc/roles/remediate_nginx_tls;
    a bare name -> ansible/roles/<name>."""
    parts = name.split(".")
    if len(parts) == 3:
        return COLLECTIONS / parts[0] / parts[1] / "roles" / parts[2]
    for d in ROLE_DIRS:
        if (d / name).is_dir():
            return d / name
    raise AssertionError(f"role {name} not found under {ROLE_DIRS} or {COLLECTIONS}")


def _skipped_under_check(task):
    """A task or block whose `when` includes `not ansible_check_mode` never runs under --check."""
    conds = task.get("when", [])
    conds = conds if isinstance(conds, list) else [conds]
    return any(isinstance(c, str) and re.search(r"\bnot\s+ansible_check_mode\b", c) for c in conds)


def _files(base, ref):
    """The task files an include names, relative to the including file; a templated part is a glob."""
    ref = str(ref)
    if ref.startswith("/") and TEMPLATED.search(ref):
        # a file the play writes at run time (apply_remediation.yml: /tmp/aac_remediation_tasks_<id>.yml):
        # nothing in the repository to read
        return []
    if TEMPLATED.search(ref):
        found = sorted(base.glob(TEMPLATED.sub("*", ref)))
        assert found, f"no file under {base} matches {ref}"
        return found
    path = base / ref
    assert path.is_file(), f"included file {path} does not exist"
    return [path]


def _walk(items, base, seen):
    """Every task in items, following include_role / import_role into the role's tasks and
    include_tasks / import_tasks into the file they name. A task, block or include guarded by
    `when: not ansible_check_mode` is not followed: it does not run under --check."""
    for task in items or []:
        if not isinstance(task, dict) or _skipped_under_check(task):
            continue
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key), base, seen)
        yield task
        for key, arg in task.items():
            if INCLUDE_ROLE.match(key):
                arg = arg if isinstance(arg, dict) else {"name": arg}
                tasks_dir = _role_dir(arg["name"]) / "tasks"
                yield from _walk_file(tasks_dir / (str(arg.get("tasks_from", "main")).removesuffix(".yml") + ".yml"), seen)
            elif INCLUDE_TASKS.match(key):
                ref = arg.get("file") if isinstance(arg, dict) else arg
                for path in _files(base, ref):
                    yield from _walk_file(path, seen)


def _walk_file(path, seen):
    if path in seen:
        return
    seen.add(path)
    yield from _walk(yaml.safe_load(path.read_text()), path.parent, seen)


def _tasks(path):
    seen = set()
    for play in yaml.safe_load(path.read_text()):
        for role in play.get("roles") or []:
            name = role if isinstance(role, str) else role.get("role") or role.get("name")
            yield from _walk_file(_role_dir(name) / "tasks" / "main.yml", seen)
        for key in ("pre_tasks", "tasks", "post_tasks", "handlers"):
            yield from _walk(play.get(key), path.parent, seen)


def _is_command(task):
    return any(COMMAND.search(key) for key in task)


# Found when the walk started following include_role into the roles (2026-12-18), outside the PQC
# path and not fixed here: strict, so the test fails as soon as the defect is fixed and the entry can go.
KNOWN_DEFECTS = {
    "remediate_ocp_nerc_cip.yml": (
        "stores its result through aac_store_results, which runs aac_store_certification when a site sets "
        "aac_caa_enabled (default false). That role's read-only commands (Resolve policy_library_sha, Compute "
        "deterministic CAA fields, Cosign sign the CAA canonical projection) have no check_mode: false, so under "
        "--check they are skipped and the tasks that parse their output have none to read. Signing is not a "
        "pure read, so the fix needs a maintainer decision rather than a check_mode flag"),
}


def _supported():
    return [pytest.param(n, marks=pytest.mark.xfail(strict=True, reason=KNOWN_DEFECTS[n])) if n in KNOWN_DEFECTS else n
            for n in SUPPORTED]


def test_the_walk_follows_include_role_into_the_role_tasks():
    """The PQC remediation playbooks are one include_role each: the role's own tasks, and the files
    they include, are what the contract applies to. A branch guarded by `not ansible_check_mode`
    does not run under --check and is not walked."""
    names = {n: [t.get("name") for t in _tasks(PLAYBOOKS / n)] for n in
             ("pqc_remediate_crypto_policy.yml", "pqc_remediate_nginx_tls.yml", "pqc_issue_certificate.yml")}
    assert "Read the active crypto-policy" in names["pqc_remediate_crypto_policy.yml"]            # tasks/read_state.yml
    assert "Offer the listener only the post-quantum group" in names["pqc_remediate_nginx_tls.yml"]  # tasks/measure.yml
    assert "Read the installed certificate" in names["pqc_issue_certificate.yml"]                  # tasks/read_current.yml
    guarded = [{"name": "apply", "when": ["not ansible_check_mode"], "block": [{"name": "inner", "command": "x"}]},
               {"name": "kept", "when": "ansible_check_mode or x", "block": [{"name": "inner2", "command": "y"}]}]
    assert [t["name"] for t in _walk(guarded, PLAYBOOKS, set())] == ["inner2", "kept"]


@pytest.mark.parametrize("name", _supported())
def test_read_only_commands_with_consumers_run_in_check_mode(name):
    missing = [
        task.get("name")
        for task in _tasks(PLAYBOOKS / name)
        if _is_command(task)
        and task.get("changed_when") is False
        and "register" in task
        and task.get("check_mode") is not False
    ]
    assert not missing, f"{name}: read-only commands skipped under --check: {missing}"


@pytest.mark.parametrize("name", SUPPORTED)
def test_nothing_that_changes_a_host_opts_out_of_check_mode(name):
    opted_out = [
        task.get("name")
        for task in _tasks(PLAYBOOKS / name)
        if task.get("check_mode") is False
        and not (_is_command(task) and task.get("changed_when") is False)
        and (name, task.get("name")) not in CONTROLLER_TEMP_FILE
    ]
    assert not opted_out, f"{name}: tasks that run for real under --check: {opted_out}"


def test_document_lists_exactly_the_supported_playbooks():
    listed = set(re.findall(r"`ansible/playbooks/([\w/.-]+\.yml)`", DOC.read_text()))
    assert listed == set(SUPPORTED)
