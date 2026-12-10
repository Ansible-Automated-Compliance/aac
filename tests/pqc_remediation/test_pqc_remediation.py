"""aac.pqc remediation roles: remediate_crypto_policy and remediate_nginx_tls.

Three layers, none of which reaches a host:

* unit tests of the controller-side planning filters
  (collections/.../aac/pqc/plugins/filter/pqc_remediation.py);
* static tests of the task files: the safety order (rollback timer armed before
  the change and disarmed only after a new connection; backup before write;
  restore on failure), the read-only default, the check-mode contract, no shell,
  no secret on a command line, no SQL;
* the set_fact expressions rendered with Ansible's own templating engine.

The roles have not run on a host. These tests pin what the task files say.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
COLLECTION = REPO / "collections" / "ansible_collections" / "aac" / "pqc"
ROLES = COLLECTION / "roles"
CP = ROLES / "remediate_crypto_policy"
NX = ROLES / "remediate_nginx_tls"
PLAYBOOKS = REPO / "ansible" / "playbooks"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


plugin = _load("pqc_remediation", COLLECTION / "plugins" / "filter" / "pqc_remediation.py")


# ═════════════════════════════════════════════════════════════ filters: policy

@pytest.mark.parametrize("version", ["9.0", "9.4", "9.6"])
def test_rhel_9_before_9_7_is_blocked_by_platform(version):
    plan = plugin.pqc_crypto_policy_plan("DEFAULT", version, True)
    assert plan["action"] == "blocked" and plan["target"] is None
    assert "9.7" in plan["reason"]


@pytest.mark.parametrize("current,target", [
    ("DEFAULT", "DEFAULT:PQ"),
    ("FIPS", "FIPS:PQ"),
    ("LEGACY:AD-SUPPORT", "LEGACY:AD-SUPPORT:PQ"),
    ("FUTURE", "FUTURE:PQ"),
])
def test_rhel_9_7_applies_the_pq_subpolicy_on_top_of_the_current_policy(current, target):
    plan = plugin.pqc_crypto_policy_plan(current + "\n", "9.7", True)
    assert (plan["action"], plan["target"]) == ("set", target)
    assert plan["current"] == current


def test_rhel_9_7_with_pq_applied_needs_nothing():
    plan = plugin.pqc_crypto_policy_plan("DEFAULT:PQ", "9.8", True)
    assert (plan["action"], plan["target"]) == ("none", "DEFAULT:PQ")


def test_rhel_9_7_without_the_subpolicy_file_is_blocked():
    plan = plugin.pqc_crypto_policy_plan("DEFAULT", "9.7", False)
    assert plan["action"] == "blocked" and "crypto-policies" in plan["reason"]


def test_rhel_10_0_is_blocked_because_it_is_a_technology_preview():
    plan = plugin.pqc_crypto_policy_plan("DEFAULT", "10.0", False)
    assert plan["action"] == "blocked"
    assert "Technology Preview" in plan["reason"] and "TEST-PQ" in plan["reason"]


@pytest.mark.parametrize("version", ["10.1", "10.2", "10.3"])
def test_rhel_10_1_and_later_has_it_by_default(version):
    plan = plugin.pqc_crypto_policy_plan("DEFAULT", version)
    assert (plan["action"], plan["target"]) == ("none", "DEFAULT")


def test_rhel_10_1_removes_no_pq_and_keeps_other_subpolicies():
    plan = plugin.pqc_crypto_policy_plan("DEFAULT:NO-PQ", "10.1")
    assert (plan["action"], plan["target"]) == ("set", "DEFAULT")
    plan = plugin.pqc_crypto_policy_plan("LEGACY:NO-PQ:AD-SUPPORT", "10.2")
    assert (plan["action"], plan["target"]) == ("set", "LEGACY:AD-SUPPORT")


@pytest.mark.parametrize("version", ["9.7", "10.1"])
def test_a_custom_base_policy_needs_review_and_is_not_guessed(version):
    plan = plugin.pqc_crypto_policy_plan("MYPOLICY", version, True)
    assert plan["action"] == "blocked" and "review" in plan["reason"]


@pytest.mark.parametrize("version", ["8.10", "11.0", "", "rawhide"])
def test_other_releases_are_blocked(version):
    assert plugin.pqc_crypto_policy_plan("DEFAULT", version, True)["action"] == "blocked"


@pytest.mark.parametrize("current", ["", "DEFAULT; reboot", "DEFAULT:PQ $(id)", "DEFAULT PQ", ":PQ"])
def test_a_policy_string_that_is_not_a_plain_name_never_reaches_a_command(current):
    plan = plugin.pqc_crypto_policy_plan(current, "9.7", True)
    assert plan["action"] == "blocked" and plan["target"] is None


def test_every_set_target_is_a_plain_policy_name():
    for current in ("DEFAULT", "FIPS:OSPP", "LEGACY:AD-SUPPORT:NO-PQ"):
        for version in ("9.7", "10.1"):
            plan = plugin.pqc_crypto_policy_plan(current, version, True)
            if plan["action"] == "set":
                assert plugin.POLICY_RE.match(plan["target"])


def test_hybrid_names_are_read_from_the_generated_files():
    current_pol = ("group = MLKEM768-X25519 P256-MLKEM768 P384-MLKEM1024 MLKEM1024-X448 X25519 SECP256R1\n"
                   "hash = SHA2-256\n")
    assert plugin.pqc_hybrid_names(current_pol) == [
        "MLKEM768-X25519", "P256-MLKEM768", "P384-MLKEM1024", "MLKEM1024-X448"]
    openssl = "Groups = *X25519MLKEM768:*SecP256r1MLKEM768/X25519:secp256r1\n"
    assert plugin.pqc_hybrid_names(openssl) == ["X25519MLKEM768", "SecP256r1MLKEM768"]
    sshd = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256\n"
    assert plugin.pqc_hybrid_names(sshd) == ["mlkem768x25519-sha256"]
    assert plugin.pqc_hybrid_names("Groups = X25519:secp256r1\n") == []
    assert plugin.pqc_hybrid_names("") == [] and plugin.pqc_hybrid_names(None) == []


# ═════════════════════════════════════════════════════════════ filters: groups

HOST_GROUPS = ("secp256r1:secp384r1:secp521r1:x25519:x448:ffdhe2048:MLKEM768:"
               "SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024\n")
REQUESTED = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]


def test_only_groups_the_host_lists_are_offered_in_the_requested_order():
    plan = plugin.pqc_tls_groups_plan(REQUESTED + ["sm2p256v1"], HOST_GROUPS)
    assert plan["offered"] == ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"]   # the host's spelling
    assert plan["dropped"] == ["sm2p256v1"]
    assert plan["value"] == "X25519MLKEM768:x25519:secp256r1:secp384r1"
    assert plan["post_quantum"] == ["X25519MLKEM768"] and plan["blocked"] is None


def test_an_openssl_without_the_hybrid_is_blocked():
    plan = plugin.pqc_tls_groups_plan(REQUESTED, "secp256r1:secp384r1:x25519")
    assert plan["blocked"] and "X25519MLKEM768" in plan["blocked"]


def test_an_openssl_that_cannot_list_groups_is_blocked():
    plan = plugin.pqc_tls_groups_plan(REQUESTED, "")
    assert plan["blocked"] and "3.5" in plan["blocked"] and plan["offered"] == []


def test_one_classical_group_is_kept_unless_the_variable_says_otherwise():
    plan = plugin.pqc_tls_groups_plan(["X25519MLKEM768"], HOST_GROUPS)
    assert plan["blocked"] and "classical" in plan["blocked"]
    plan = plugin.pqc_tls_groups_plan(["X25519MLKEM768"], HOST_GROUPS, False)
    assert plan["blocked"] is None and plan["value"] == "X25519MLKEM768"
    # a requested classical group the host does not list does not count
    plan = plugin.pqc_tls_groups_plan(["X25519MLKEM768", "brainpoolP256r1"], HOST_GROUPS)
    assert plan["blocked"] and plan["classical"] == []


def test_group_names_that_are_not_plain_names_are_refused():
    plan = plugin.pqc_tls_groups_plan(["X25519MLKEM768; include /etc/shadow", "X25519"], HOST_GROUPS)
    assert plan["blocked"] and "plain" in plan["blocked"]
    assert ";" not in plan["value"]


# ══════════════════════════════════════════════════════════════ filters: nginx

def test_nginx_versions():
    out = plugin.pqc_nginx_versions(
        "nginx version: nginx/1.26.3\nbuilt by gcc 14.2.1\nbuilt with OpenSSL 3.2.2 4 Jun 2024 "
        "(running with OpenSSL 3.5.1 1 Jul 2025)\nTLS SNI support enabled\n")
    assert out == {"nginx": "1.26.3", "openssl_built_with": "3.2.2", "openssl_running_with": "3.5.1"}
    out = plugin.pqc_nginx_versions("nginx version: nginx/1.20.1\nbuilt with OpenSSL 3.5.1 1 Jul 2025\n")
    assert out["openssl_running_with"] == "3.5.1"
    assert plugin.pqc_nginx_versions("")["nginx"] is None


DROPIN = "/etc/nginx/conf.d/00-aac-pqc-tls.conf"
PROTOCOLS = ["TLSv1.2", "TLSv1.3"]
GROUPS = "X25519MLKEM768:x25519:secp256r1"

MAIN_CLEAN = """user nginx;
events { worker_connections 1024; }
http {
    log_format main '$remote_addr - "$request" {$status}';   # braces in a string
    include /etc/nginx/mime.types;
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 443 ssl;
        server_name www.example.com;
        ssl_certificate /etc/pki/tls/certs/www.crt;
        location / { return 200 "ok"; }
    }
}
"""


def _dump(files):
    out = ["nginx: the configuration file /etc/nginx/nginx.conf syntax is ok"]
    for path, text in files:
        out.append("# configuration file %s:" % path)
        out.append(text)
    return "\n".join(out)


def _managed(text):
    """What a stat and a read of the drop-in path say when the role's own file is there."""
    return {"exists": True, "regular": True, "text": text}


def _plan(files, **kw):
    return plugin.pqc_nginx_tls_plan(_dump(files), kw.get("dropin", DROPIN), PROTOCOLS, GROUPS, kw.get("state"))


def test_clean_configuration_gets_both_directives_in_the_dropin():
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/mime.types", "types { text/html html; }")])
    assert plan["blocked"] is None and plan["changes"] and plan["dropin_changed"]
    assert plan["dropin_directives"] == ["ssl_protocols", "ssl_ecdh_curve"]
    assert "ssl_protocols TLSv1.2 TLSv1.3;\n" in plan["dropin_content"]
    assert "ssl_ecdh_curve %s;\n" % GROUPS in plan["dropin_content"]
    assert plan["edits"] == [] and plan["conflicts"] == [] and not plan["dropin_exists"]


def test_second_run_finds_nothing_to_change():
    first = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN)])
    second = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), (DROPIN, first["dropin_content"])],
                   state=_managed(first["dropin_content"]))
    assert second["changes"] is False and second["dropin_changed"] is False and second["edits"] == []
    assert second["dropin_exists"] is True


def test_a_changed_request_rewrites_the_dropin():
    stale = "# Managed by aac.pqc.remediate_nginx_tls.\nssl_protocols TLSv1.3;\nssl_ecdh_curve x25519;\n"
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), (DROPIN, stale)], state=_managed(stale))
    assert plan["dropin_changed"] and plan["changes"] and plan["conflicts"] == []


def test_a_server_level_directive_that_would_override_the_dropin_is_a_conflict():
    site = "server {\n    listen 8443 ssl;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve prime256v1;\n}\n"
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", site)])
    found = {(c["directive"], c["file"], c["line"], c["level"]) for c in plan["conflicts"]}
    assert found == {("ssl_protocols", "/etc/nginx/conf.d/site.conf", 3, "server"),
                     ("ssl_ecdh_curve", "/etc/nginx/conf.d/site.conf", 4, "server")}
    assert plan["dropin_directives"] == ["ssl_protocols", "ssl_ecdh_curve"]
    assert len(plan["edits"]) == 2
    for edit in plan["edits"]:
        new, count = re.subn(edit["regexp"], edit["replace"], site, flags=re.M)
        assert count == 1
        site = new
    assert "    ssl_protocols TLSv1.2 TLSv1.3;" in site and "    ssl_ecdh_curve %s;" % GROUPS in site
    assert "listen 8443 ssl;" in site                       # nothing else on the file changed


def test_an_http_level_directive_is_edited_in_place_and_left_out_of_the_dropin():
    main = MAIN_CLEAN.replace("    include /etc/nginx/mime.types;",
                              "    ssl_protocols TLSv1.2;\n    include /etc/nginx/mime.types;")
    plan = _plan([("/etc/nginx/nginx.conf", main)])
    assert plan["dropin_directives"] == ["ssl_ecdh_curve"]          # a duplicate would not load
    assert "ssl_protocols" not in plan["dropin_content"]
    assert [(c["directive"], c["level"]) for c in plan["conflicts"]] == [("ssl_protocols", "http")]


def test_an_operator_value_that_already_matches_is_not_a_conflict():
    main = MAIN_CLEAN.replace("    include /etc/nginx/mime.types;",
                              "    ssl_protocols TLSv1.3 TLSv1.2;\n    ssl_ecdh_curve %s;" % GROUPS)
    plan = _plan([("/etc/nginx/nginx.conf", main)])
    assert plan["conflicts"] == [] and plan["edits"] == []
    assert plan["dropin_wanted"] is False and plan["changes"] is False


def test_ssl_conf_command_groups_overrides_ssl_ecdh_curve_and_is_a_conflict():
    site = "server {\n    listen 443 ssl;\n    ssl_conf_command Groups X25519:prime256v1;\n" \
           "    ssl_conf_command Options PrioritizeChaCha;\n}\n"
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", site)])
    assert [(c["directive"], c["line"]) for c in plan["conflicts"]] == [("ssl_conf_command_groups", 3)]
    new, count = re.subn(plan["edits"][0]["regexp"], plan["edits"][0]["replace"], site, flags=re.M)
    assert count == 1 and "ssl_conf_command Groups %s;" % GROUPS in new
    assert "ssl_conf_command Options PrioritizeChaCha;" in new


def test_stream_and_mail_blocks_are_reported_and_left_alone():
    main = MAIN_CLEAN + "stream {\n    server { listen 9443 ssl; ssl_protocols TLSv1.2; }\n}\n"
    plan = _plan([("/etc/nginx/nginx.conf", main)])
    assert plan["conflicts"] == [] and plan["edits"] == []
    assert [o["context"] for o in plan["outside_http"]] == [["stream", "server"]]


def test_commented_directives_and_quoted_text_are_not_directives():
    main = MAIN_CLEAN.replace("    include /etc/nginx/mime.types;",
                              "    # ssl_protocols TLSv1;\n    add_header X-Note \"ssl_protocols TLSv1;\";")
    plan = _plan([("/etc/nginx/nginx.conf", main)])
    assert plan["conflicts"] == [] and plan["dropin_directives"] == ["ssl_protocols", "ssl_ecdh_curve"]


def test_a_dropin_the_http_block_does_not_include_is_blocked():
    main = MAIN_CLEAN.replace("    include /etc/nginx/conf.d/*.conf;\n", "")
    plan = _plan([("/etc/nginx/nginx.conf", main)])
    assert plan["blocked"] and "include" in plan["blocked"]
    # an include at server level is not the http context either
    main = MAIN_CLEAN.replace("    include /etc/nginx/conf.d/*.conf;\n", "").replace(
        "        server_name www.example.com;", "        include /etc/nginx/conf.d/*.conf;")
    assert _plan([("/etc/nginx/nginx.conf", main)])["blocked"]


def test_relative_includes_resolve_against_the_main_file_directory():
    main = MAIN_CLEAN.replace("include /etc/nginx/conf.d/*.conf;", "include conf.d/*.conf;")
    site = "server { listen 8443 ssl;\n ssl_protocols TLSv1.2; }\n"
    plan = _plan([("/etc/nginx/nginx.conf", main), ("/etc/nginx/conf.d/site.conf", site)])
    assert plan["blocked"] is None
    assert [(c["file"], c["line"]) for c in plan["conflicts"]] == [("/etc/nginx/conf.d/site.conf", 2)]


def test_lines_outside_the_configuration_root_are_not_edited():
    main = MAIN_CLEAN.replace("    include /etc/nginx/mime.types;", "    include /opt/site/tls.conf;")
    plan = _plan([("/etc/nginx/nginx.conf", main), ("/opt/site/tls.conf", "ssl_protocols TLSv1.2;\n")])
    assert plan["blocked"] and "/opt/site/tls.conf" in plan["blocked"]


def test_an_empty_dump_is_blocked_not_planned():
    plan = plugin.pqc_nginx_tls_plan("", DROPIN, PROTOCOLS, GROUPS)
    assert plan["blocked"] and plan["changes"] is False


def test_negotiated_group_is_read_from_s_client_output():
    new = "CONNECTED(00000003)\n---\nNegotiated TLS1.3 group: X25519MLKEM768\n---\n"
    assert plugin.pqc_tls_negotiated_group(new) == "X25519MLKEM768"
    assert plugin.pqc_tls_negotiated_group("Server Temp Key: X25519, 253 bits\n") == "X25519"
    assert plugin.pqc_tls_negotiated_group("Peer Temp Key: ECDH, prime256v1, 256 bits\n") == "prime256v1"
    failed = "CONNECTED(00000003)\n40E7:error:0A000410:SSL routines::ssl/tls alert handshake failure\n"
    assert plugin.pqc_tls_negotiated_group(failed) == ""
    assert plugin.pqc_tls_negotiated_group("") == ""


# ════════════════════════════════════════════════════════════ static: task files

COMMAND = re.compile(r"(^|\.)(shell|command|raw|script)$")
READ_ONLY_MODULES = {
    "ansible.builtin.setup", "ansible.builtin.assert", "ansible.builtin.set_fact", "ansible.builtin.stat",
    "ansible.builtin.slurp", "ansible.builtin.debug", "ansible.builtin.fail", "ansible.builtin.include_tasks",
    "ansible.builtin.set_stats", "ansible.builtin.command", "block",
}
KEYWORDS = {"name", "when", "register", "changed_when", "failed_when", "check_mode", "loop", "loop_control",
            "vars", "no_log", "ignore_unreachable", "rescue", "always"}


def _tasks(path):
    return yaml.safe_load(path.read_text())


def _walk(tasks):
    for task in tasks or []:
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key))
        yield task


def _module(task):
    names = [k for k in task if k not in KEYWORDS]
    assert len(names) == 1, task
    return names[0]


def _is_command(task):
    return any(COMMAND.search(k) for k in task)


def _argv(task):
    return task["ansible.builtin.command"]["argv"]


def _names(tasks):
    return [t["name"] for t in tasks]


def _all_task_files():
    return sorted(CP.glob("tasks/*.yml")) + sorted(NX.glob("tasks/*.yml"))


def _apply_block(role):
    (wrapper,) = _tasks(role / "tasks" / "apply.yml")
    assert "when" not in wrapper                     # the condition is on the include, see below
    return wrapper["block"], wrapper["rescue"]


@pytest.mark.parametrize("role", [CP, NX], ids=["crypto_policy", "nginx_tls"])
def test_roles_are_read_only_until_asked(role):
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text())
    assert defaults["pqc_remediation_apply"] is False
    main = _tasks(role / "tasks" / "main.yml")
    includes = [t for t in _walk(main) if t.get("ansible.builtin.include_tasks") == "apply.yml"]
    assert len(includes) == 1
    conditions = " ".join(includes[0]["when"])
    assert "pqc_remediation_apply | bool" in conditions
    assert "not ansible_check_mode" in conditions


@pytest.mark.parametrize("role", [CP, NX], ids=["crypto_policy", "nginx_tls"])
def test_everything_outside_apply_is_read_only(role):
    """main, the readers and publish use only modules that cannot change a host,
    and every command there is declared read-only."""
    for path in sorted(role.glob("tasks/*.yml")):
        if path.name == "apply.yml":
            continue
        for task in _walk(_tasks(path)):
            assert _module(task) in READ_ONLY_MODULES, f"{path.name}: {task['name']}"
            if _is_command(task):
                assert task.get("changed_when") is False, f"{path.name}: {task['name']}"


@pytest.mark.parametrize("path", _all_task_files(), ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_check_mode_contract(path):
    """The two rules tests/test_check_mode_support.py applies to playbooks, on the role files."""
    tasks = list(_walk(_tasks(path)))
    skipped = [t["name"] for t in tasks if _is_command(t) and t.get("changed_when") is False
               and "register" in t and t.get("check_mode") is not False]
    assert not skipped, f"read-only commands skipped under --check: {skipped}"
    opted_out = [t["name"] for t in tasks if t.get("check_mode") is False
                 and not (_is_command(t) and t.get("changed_when") is False)]
    assert not opted_out, f"tasks that run for real under --check: {opted_out}"


@pytest.mark.parametrize("path", _all_task_files(), ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_no_shell_no_secret_on_a_command_line_no_sql(path):
    text = path.read_text()
    for task in _walk(_tasks(path)):
        module = _module(task)
        assert not re.search(r"(shell|raw|script)$", module), task["name"]
        assert "postgresql" not in module and "mysql" not in module
        if module == "ansible.builtin.command":
            body = task[module]
            assert set(body) <= {"argv", "stdin"}, f"{task['name']}: commands are argv lists"
            flat = " ".join(body["argv"]) if isinstance(body["argv"], list) else body["argv"]
            assert not re.search(r"pass(word|phrase)?|secret|token|-passin|-passout|api[_-]?key", flat, re.I), \
                task["name"]
    assert not re.search(r"\b(INSERT INTO|UPDATE \w+ SET|SELECT .* FROM)\b", text)
    assert "lookup(" not in text


@pytest.mark.parametrize("role", [CP, NX], ids=["crypto_policy", "nginx_tls"])
def test_rhel_gate_comes_before_anything_reads_or_changes_the_host(role):
    main = _tasks(role / "tasks" / "main.yml")
    assert _module(main[0]) == "ansible.builtin.setup"
    gate = main[1]["ansible.builtin.assert"]
    assert "ansible_distribution == 'RedHat'" in gate["that"]
    assert "ansible_distribution_major_version in ['9', '10']" in gate["that"]
    assert "Nothing was changed" in gate["fail_msg"]
    assert _module(main[2]) == "ansible.builtin.assert"          # plain-value check, before any command


def test_no_environment_values_in_the_roles_or_playbooks():
    files = _all_task_files() + sorted(ROLES.glob("*/defaults/*.yml")) + sorted(ROLES.glob("*/meta/*.yml")) \
        + [PLAYBOOKS / "pqc_remediate_crypto_policy.yml", PLAYBOOKS / "pqc_remediate_nginx_tls.yml"]
    for path in files:
        addresses = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", path.read_text()))
        assert addresses <= {"127.0.0.1"}, f"{path}: {addresses}"


# ───────────────────────────────────────────────────────────────── crypto-policy

def test_crypto_policy_rollback_timer_is_armed_before_the_change_and_disarmed_after_a_new_connection():
    block, _ = _apply_block(CP)
    names = _names(block)
    order = [
        "Arm the rollback timer on the host",
        "Set the system-wide crypto-policy",
        "Restart the services that must be proven under the new policy",
        "Drop the existing connection so the next task negotiates again",
        "Reach the host over a new connection",
        "Read the policy again",
        "Require the measured result, not the intended one",
        "Disarm the rollback timer",
    ]
    positions = [names.index(n) for n in order]
    assert positions == sorted(positions)
    assert names[0] == order[0], "nothing may change the host before the timer is armed"
    assert names[-1] == order[-1], "disarming is the last thing the block does"
    assert names.count("Disarm the rollback timer") == 1

    by_name = {t["name"]: t for t in block}
    assert by_name[order[3]] == {"name": order[3], "ansible.builtin.meta": "reset_connection"}
    assert "ansible.builtin.wait_for_connection" in by_name[order[4]]
    # nothing between the change and the disarm may be allowed to fail quietly
    for task in block:
        assert "failed_when" not in task and "ignore_errors" not in task, task["name"]


def test_crypto_policy_timer_restores_the_policy_read_before_the_change():
    block, _ = _apply_block(CP)
    arm = _argv(block[0])
    assert arm[0] == "systemd-run"
    assert arm[1] == "--unit={{ pqc_crypto_policy_rollback_unit }}"
    assert arm[2] == "--on-active={{ pqc_crypto_policy_rollback_seconds | int }}"
    assert arm[3:6] == ["--collect", "/bin/sh", "-c"]
    assert arm[6].startswith("update-crypto-policies --set {{ _pqc_cp_before.policy }}")
    assert "systemctl try-restart -- " in arm[6], "unit names follow `--`, never read as options"
    assert _argv(block[1]) == ["update-crypto-policies", "--set", "{{ _pqc_cp_plan.target }}"]
    disarm = _argv(block[-1])
    assert disarm == ["systemctl", "stop", "--", "{{ pqc_crypto_policy_rollback_unit }}.timer"]


def test_crypto_policy_verification_requires_the_policy_and_the_back_ends():
    block, _ = _apply_block(CP)
    that = next(t for t in block if t["name"].startswith("Require the measured"))["ansible.builtin.assert"]["that"]
    assert "_pqc_cp_after.policy == _pqc_cp_plan.target" in that
    assert "_pqc_cp_after.openssl_hybrid | length > 0" in that
    assert "_pqc_cp_after.state_hybrid | length > 0" in that
    assert any("openssh_hybrid" in t and "pqc_crypto_policy_require_openssh_hybrid" in t for t in that)
    read = _tasks(CP / "tasks" / "read_state.yml")
    assert _argv(read[0]) == ["update-crypto-policies", "--show"]
    assert read[1]["loop"] == ["/etc/crypto-policies/state/CURRENT.pol",
                               "/etc/crypto-policies/back-ends/opensslcnf.config",
                               "/etc/crypto-policies/back-ends/opensshserver.config"]


def test_crypto_policy_failure_restores_the_previous_policy_and_fails_the_job():
    _, rescue = _apply_block(CP)
    names = _names(rescue)
    restore = next(t for t in rescue if t["name"] == "Restore the previous crypto-policy")
    assert _argv(restore) == ["update-crypto-policies", "--set", "{{ _pqc_cp_before.policy }}"]
    # an unreachable host must still end in a published result and a failed job
    assert restore["ignore_unreachable"] is True
    assert names.index("Restore the previous crypto-policy") < names.index("Publish the rolled-back result")
    assert _module(rescue[-1]) == "ansible.builtin.fail"
    publish = next(t for t in rescue if t["name"] == "Publish the rolled-back result")
    assert publish["vars"]["_pqc_cp_outcome"] == "rolled_back"
    assert set(publish["vars"]["_pqc_cp_restored"]) == {"policy", "by_controller", "timer_left_armed",
                                                        "host_timer_seconds"}


def test_crypto_policy_blocked_release_fails_before_apply_is_reached():
    main = _tasks(CP / "tasks" / "main.yml")
    names = _names(main)
    blocked = main[names.index("Stop when the platform cannot do it")]
    assert blocked["when"] == "_pqc_cp_plan.action == 'blocked'"
    assert _module(blocked["block"][-1]) == "ansible.builtin.fail"
    assert "Blocked by platform" in blocked["block"][-1]["ansible.builtin.fail"]["msg"]
    assert "Nothing was changed" in blocked["block"][-1]["ansible.builtin.fail"]["msg"]
    assert names.index("Stop when the platform cannot do it") < names.index("Apply the policy")
    apply = main[names.index("Apply the policy")]
    assert "_pqc_cp_plan.action == 'set'" in apply["when"]


def test_crypto_policy_values_that_reach_a_command_are_checked_first():
    main = _tasks(CP / "tasks" / "main.yml")
    that = main[2]["ansible.builtin.assert"]["that"]
    joined = " ".join(that)
    for variable in ("pqc_crypto_policy_rollback_unit", "pqc_crypto_policy_rollback_seconds",
                     "pqc_crypto_policy_restart_services"):
        assert variable in joined
    defaults = yaml.safe_load((CP / "defaults" / "main.yml").read_text())
    assert 120 <= defaults["pqc_crypto_policy_rollback_seconds"] <= 3600
    block, _ = _apply_block(CP)
    wait = next(t for t in block if "ansible.builtin.wait_for_connection" in t)
    assert wait["ansible.builtin.wait_for_connection"]["timeout"] < 120, "the wait must end before the timer can fire"


# ───────────────────────────────────────────────────────────────────────── nginx

def test_nginx_backup_comes_before_any_write_and_the_listener_is_read_last():
    block, _ = _apply_block(NX)
    names = _names(block)
    order = [
        "Create the backup directory",
        "Read the ownership and mode of each file that will be touched",
        "Back up each file that will be touched",
        "Note that the backup exists",
        "Write the drop-in",
        "Remove the drop-in when the operator's http block sets both directives",
        "Change the directive lines that set another value, in place",
        "Validate the nginx configuration",
        "Reload nginx",
        "Read the configuration back",
        "Require that nothing is left to change",
        "Read the listener over the network",
        "Require the measured result, not the intended one",
    ]
    positions = [names.index(n) for n in order]
    assert positions == sorted(positions)
    writers = [i for i, t in enumerate(block)
               if _module(t) in ("ansible.builtin.copy", "ansible.builtin.replace", "ansible.builtin.file",
                                 "ansible.builtin.systemd_service")
               and t["name"] not in order[:3]]
    assert min(writers) > names.index("Note that the backup exists")
    assert _argv(block[names.index("Validate the nginx configuration")]) == ["nginx", "-t"]
    assert block[names.index("Reload nginx")]["ansible.builtin.systemd_service"]["state"] == "reloaded"
    for task in block:
        assert "failed_when" not in task and "ignore_errors" not in task, task["name"]


def test_nginx_writes_only_the_dropin_and_single_directive_lines():
    block, _ = _apply_block(NX)
    copies = [t["ansible.builtin.copy"] for t in block if "ansible.builtin.copy" in t]
    assert [c["dest"] for c in copies] == ["{{ _pqc_nx_backup_dir }}/{{ idx }}.bak", "{{ pqc_nginx_tls_dropin }}"]
    assert copies[1]["content"] == "{{ _pqc_nx_plan_before.dropin_content }}"
    assert not any(k.endswith("template") or k.endswith("lineinfile") or k.endswith("blockinfile")
                   for t in block for k in t)
    replace = next(t for t in block if "ansible.builtin.replace" in t)
    assert replace["loop"] == "{{ _pqc_nx_plan_before.edits }}"
    # in-place edits exist only with the operator's say-so: without it the role stops first
    main = (NX / "tasks" / "main.yml").read_text()
    assert "_pqc_nx_plan.conflicts | length > 0 and not (pqc_nginx_tls_override_existing | bool)" in main
    assert yaml.safe_load((NX / "defaults" / "main.yml").read_text())["pqc_nginx_tls_override_existing"] is False


def test_nginx_failure_restores_the_backup_reloads_and_fails_the_job():
    _, rescue = _apply_block(NX)
    names = _names(rescue)
    restore = rescue[names.index("Restore each file from the backup")]
    assert restore["ansible.builtin.copy"]["src"] == "{{ _pqc_nx_backup_dir }}/{{ idx }}.bak"
    assert restore["ansible.builtin.copy"]["dest"] == "{{ item }}"
    assert restore["when"] == "_pqc_nx_backed_up | default(false)"
    assert "failed_when" not in restore, "a failed restore must be loud"
    remove = rescue[names.index("Remove the drop-in when there was none before")]
    assert "not _pqc_nx_plan_before.dropin_exists" in remove["when"]
    order = ["Restore each file from the backup", "Remove the drop-in when there was none before",
             "Validate the restored configuration", "Reload nginx with the restored configuration",
             "Publish the rolled-back result", "Fail after the restore"]
    positions = [names.index(n) for n in order]
    assert positions == sorted(positions)
    assert _module(rescue[-1]) == "ansible.builtin.fail"
    reload_task = rescue[names.index("Reload nginx with the restored configuration")]
    assert "_pqc_nx_restore_test.rc" in reload_task["when"], "a configuration that does not load is not reloaded"


def test_nginx_reads_are_argv_and_the_configuration_dump_is_not_logged():
    read = _tasks(NX / "tasks" / "read_config.yml")
    assert _argv(read[0]) == ["nginx", "-T"] and read[0]["no_log"] is True
    main = _tasks(NX / "tasks" / "main.yml")
    argvs = [_argv(t) for t in main if "ansible.builtin.command" in t]
    assert ["openssl", "list", "-tls1_3", "-tls-groups"] in argvs
    assert ["nginx", "-V"] in argvs
    measure = _tasks(NX / "tasks" / "measure.yml")
    probes = [t for t in measure if "ansible.builtin.command" in t]
    assert len(probes) == 2
    for probe in probes:
        assert probe["ansible.builtin.command"]["stdin"] == ""       # s_client must not wait for input
        assert "'-groups'" in probe["ansible.builtin.command"]["argv"]


def test_nginx_stops_before_the_listener_is_touched_when_blocked():
    main = _tasks(NX / "tasks" / "main.yml")
    names = _names(main)
    stop = main[names.index("Stop when the change cannot be made")]
    assert _module(stop["block"][-1]) == "ansible.builtin.fail"
    assert "Nothing was changed" in stop["block"][-1]["ansible.builtin.fail"]["msg"]
    assert names.index("Stop when the change cannot be made") < names.index("Read the listener as it is now") \
        < names.index("Apply the change")


# ────────────────────────────────────────────────────────────────────── playbooks

@pytest.mark.parametrize("playbook,role", [
    ("pqc_remediate_crypto_policy.yml", "aac.pqc.remediate_crypto_policy"),
    ("pqc_remediate_nginx_tls.yml", "aac.pqc.remediate_nginx_tls"),
])
def test_playbooks_are_thin_entry_points(playbook, role):
    (play,) = yaml.safe_load((PLAYBOOKS / playbook).read_text())
    assert play["hosts"] == "{{ target_hostname | default('pqc_remediation_no_target') }}"   # never localhost
    assert play["become"] is True and play["gather_facts"] is False
    assert play["tasks"] == [{"name": play["tasks"][0]["name"],
                              "ansible.builtin.include_role": {"name": role}}]
    assert "vars" not in play, "the role defaults are the only defaults"


def test_playbooks_are_listed_for_check_mode():
    listed = (REPO / "tests" / "test_check_mode_support.py").read_text()
    doc = (REPO / "docs" / "reference" / "CHECK_MODE.md").read_text()
    for playbook in ("pqc_remediate_crypto_policy.yml", "pqc_remediate_nginx_tls.yml"):
        assert f'"{playbook}"' in listed
        assert f"`ansible/playbooks/{playbook}`" in doc


def test_argument_specs_cover_every_default():
    for role in (CP, NX):
        defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text())
        spec = yaml.safe_load((role / "meta" / "argument_specs.yml").read_text())["argument_specs"]["main"]["options"]
        assert set(spec) == set(defaults)
        for name, option in spec.items():
            assert option["default"] == defaults[name], name


# ══════════════════════════════════════ the set_fact expressions, through Ansible

def _render(path, task, variables):
    """Render one set_fact task with Ansible's templating engine, in its own interpreter
    (a full `python -m pytest` run leaves `import ansible` unusable inside the pytest process)."""
    with tempfile.TemporaryDirectory() as tmp:
        request = Path(tmp) / "request.json"
        request.write_text(json.dumps({"file": str(path), "task": task, "vars": variables}))
        env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(REPO / "collections"))
        res = subprocess.run([sys.executable, str(HERE / "render_role_facts.py"), str(request)],
                             capture_output=True, text=True, cwd=tmp, env=env)
        assert res.returncode == 0, res.stderr[-3000:]
        return json.loads(res.stdout)


def _b64(text):
    import base64
    return base64.b64encode(text.encode()).decode()


FACTS = {"inventory_hostname": "host-a", "ansible_distribution": "RedHat", "ansible_distribution_version": "9.7",
         "ansible_distribution_major_version": "9", "ansible_check_mode": False,
         "ansible_date_time": {"iso8601": "2026-01-01T00:00:00Z", "iso8601_basic_short": "20260101T000000"}}


def test_rendered_crypto_policy_state_plan_and_result():
    state = _render(CP / "tasks" / "read_state.yml", "Note the policy and the ML-KEM names each file lists", {
        "_pqc_cp_show": {"stdout": "DEFAULT\n"},
        "_pqc_cp_files": {"results": [
            {"content": _b64("group = X25519 SECP256R1\n")},
            {"content": _b64("Groups = X25519:secp256r1\n")},
            {"msg": "file not found: /etc/crypto-policies/back-ends/opensshserver.config"},   # unreadable = lists nothing
        ]}})["_pqc_cp_state"]
    assert state == {"policy": "DEFAULT", "state_hybrid": [], "openssl_hybrid": [], "openssh_hybrid": []}

    module = {"results": [{"stat": {"exists": True}}, {"stat": {"exists": False}}]}
    plan = _render(CP / "tasks" / "main.yml", "Work out what this release needs",
                   dict(FACTS, _pqc_cp_before=state, _pqc_cp_module=module))["_pqc_cp_plan"]
    assert (plan["action"], plan["target"]) == ("set", "DEFAULT:PQ")
    absent = {"results": [{"stat": {"exists": False}}, {"stat": {"exists": False}}]}
    plan_absent = _render(CP / "tasks" / "main.yml", "Work out what this release needs",
                          dict(FACTS, _pqc_cp_before=state, _pqc_cp_module=absent))["_pqc_cp_plan"]
    assert plan_absent["action"] == "blocked"

    after = dict(state, policy="DEFAULT:PQ", state_hybrid=["MLKEM768-X25519"], openssl_hybrid=["X25519MLKEM768"])
    result = _render(CP / "tasks" / "publish.yml", "Record the result as a host fact",
                     dict(FACTS, _pqc_cp_outcome="applied", _pqc_cp_plan=plan, _pqc_cp_before=state,
                          _pqc_cp_after=after))["pqc_remediation_result"]
    assert result["outcome"] == "applied" and result["changed"] is True and result["reboot_required"] is True
    assert result["before"]["policy"] == "DEFAULT" and result["after"]["policy"] == "DEFAULT:PQ"
    assert result["requested"] == {"policy": "DEFAULT:PQ"} and result["restored"] == {}
    assert result["host"] == "host-a" and result["platform"] == "RedHat 9.7"

    planned = _render(CP / "tasks" / "publish.yml", "Record the result as a host fact",
                      dict(FACTS, _pqc_cp_outcome="planned", _pqc_cp_plan=plan,
                           _pqc_cp_before=state))["pqc_remediation_result"]
    assert planned["changed"] is False and planned["reboot_required"] is False
    assert planned["after"] == planned["before"], "a plan changes nothing, so after is before"


def test_rendered_crypto_policy_outcome_follows_check_mode_and_the_apply_variable():
    cases = [("none", True, False, "already_applied"), ("set", True, False, "applied"),
             ("set", True, True, "planned"), ("set", False, False, "planned")]
    for action, apply, check, expected in cases:
        out = _render(CP / "tasks" / "main.yml", "Publish the result",
                      {"_pqc_cp_plan": {"action": action}, "pqc_remediation_apply": apply,
                       "ansible_check_mode": check})
        assert out["_pqc_cp_outcome"].strip() == expected, (action, apply, check)


NX_DEFAULTS = yaml.safe_load((NX / "defaults" / "main.yml").read_text())


def _nx_host(files, groups=HOST_GROUPS, nginx_v="nginx version: nginx/1.26.3\nbuilt with OpenSSL 3.5.1 1 Jul 2025\n",
             openssl="OpenSSL 3.5.1 1 Jul 2025 (Library: OpenSSL 3.5.1 1 Jul 2025)", active="active", **over):
    variables = dict(FACTS, **NX_DEFAULTS)
    variables.update(over)
    variables.update({
        "_pqc_nx_v": {"rc": 0, "stderr": nginx_v, "stdout": ""},
        "_pqc_nx_openssl": {"rc": 0, "stdout": openssl},
        "_pqc_nx_tls_groups": {"rc": 0 if groups else 1, "stdout": groups},
        "_pqc_nx_active": {"rc": 0, "stdout": active + "\n"},
        "_pqc_nx_dump": {"rc": 0, "stdout": _dump(files)},
    })
    dropin_text = over.get("dropin_text")
    variables["_pqc_nx_dropin_stat"] = {"stat": {"exists": True, "isreg": True, "islnk": False}
                                        if dropin_text is not None else {"exists": False}}
    variables["_pqc_nx_dropin_text"] = {"content": _b64(dropin_text)} if dropin_text is not None else {"skipped": True}
    variables.update(_render(NX / "tasks" / "main.yml", "Keep only the requested groups the host lists", variables))
    variables.update(_render(NX / "tasks" / "read_config.yml", "Work out what has to change", variables))
    plan = variables["_pqc_nx_plan"]
    missing = over.get("missing_on_host", [])
    symlinks = over.get("symlinks", {})
    variables["_pqc_nx_file_stat"] = {"results": [
        {"item": f, "stat": {"exists": f not in missing, "isreg": f not in symlinks, "islnk": f in symlinks}}
        for f in plan["files"]]}
    variables["_pqc_nx_realpath"] = {"results": [
        {"item": f, "rc": 0, "stdout": symlinks.get(f, f) + "\n"} for f in sorted({e["file"] for e in plan["edits"]})]}
    variables.update(_render(NX / "tasks" / "main.yml", "Note the files that must not be touched", variables))
    blocked = _render(NX / "tasks" / "main.yml", "List what stops the change, if anything", variables)
    variables.update(blocked)
    return variables


def test_rendered_nginx_plan_on_a_clean_host():
    host = _nx_host([("/etc/nginx/nginx.conf", MAIN_CLEAN)])
    assert host["_pqc_nx_blocked"] == []
    assert host["_pqc_nx_groups"]["value"] == "X25519MLKEM768:x25519:secp256r1:secp384r1"
    assert host["_pqc_nx_versions"]["nginx"] == "1.26.3" and host["_pqc_nx_openssl_version"] == "3.5.1"
    assert host["_pqc_nx_stamp"] == "20260101T000000"
    assert host["_pqc_nx_s_client"] == ["timeout", "15", "openssl", "s_client", "-connect", "127.0.0.1:443", "-tls1_3"]
    assert host["_pqc_nx_plan"]["changes"] is True and host["_pqc_nx_dump_ok"] is True
    named = _nx_host([("/etc/nginx/nginx.conf", MAIN_CLEAN)], pqc_nginx_tls_verify_servername="www.example.com",
                     pqc_nginx_tls_verify_port=8443)
    assert named["_pqc_nx_s_client"][-4:] == ["127.0.0.1:8443", "-tls1_3", "-servername", "www.example.com"]


def test_rendered_nginx_blocked_reasons():
    site = "server {\n    listen 8443 ssl;\n    ssl_protocols TLSv1.2;\n}\n"
    files = [("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", site)]
    (reason,) = _nx_host(files)["_pqc_nx_blocked"]
    assert "/etc/nginx/conf.d/site.conf:3" in reason and "pqc_nginx_tls_override_existing" in reason
    assert _nx_host(files, pqc_nginx_tls_override_existing=True)["_pqc_nx_blocked"] == []

    clean = [("/etc/nginx/nginx.conf", MAIN_CLEAN)]
    (reason,) = _nx_host(clean, groups="")["_pqc_nx_blocked"]
    assert "3.5" in reason
    (reason,) = _nx_host(clean, groups="secp256r1:x25519")["_pqc_nx_blocked"]
    assert "X25519MLKEM768" in reason
    (reason,) = _nx_host(clean, active="inactive")["_pqc_nx_blocked"]
    assert "not active" in reason
    (reason,) = _nx_host(clean, pqc_nginx_tls_protocols=["TLSv1.2"])["_pqc_nx_blocked"]
    assert "TLS 1.3 only" in reason
    (reason,) = _nx_host(clean, nginx_v="nginx version: nginx/1.26.3\nbuilt with OpenSSL 3.2.2 4 Jun 2024\n")["_pqc_nx_blocked"]
    assert "3.2.2" in reason and "3.5.1" in reason and "review" in reason


def test_rendered_nginx_measure_and_result():
    host = _nx_host([("/etc/nginx/nginx.conf", MAIN_CLEAN)])
    probes = {
        "_pqc_nx_probe_pq": {"stdout": "CONNECTED\nNegotiated TLS1.3 group: X25519MLKEM768\n", "stderr": ""},
        "_pqc_nx_probe_classical": {"stdout": "CONNECTED\nNegotiated TLS1.3 group: x25519\n", "stderr": ""},
    }
    host.update(probes)
    host.update(_render(NX / "tasks" / "measure.yml", "Note what the listener negotiated", host))
    assert host["_pqc_nx_measure"]["post_quantum_negotiated"].strip() == "X25519MLKEM768"
    ok = _render(NX / "tasks" / "measure.yml", "Note whether the listener does what was asked", host)
    assert ok["_pqc_nx_measure_ok"] is True

    refused = dict(host, _pqc_nx_probe_pq={"stdout": "CONNECTED\n", "stderr": "alert handshake failure\n"})
    refused.update(_render(NX / "tasks" / "measure.yml", "Note what the listener negotiated", refused))
    assert _render(NX / "tasks" / "measure.yml", "Note whether the listener does what was asked",
                   refused)["_pqc_nx_measure_ok"] is False

    before = dict(host["_pqc_nx_measure"], post_quantum_negotiated="")
    result = _render(NX / "tasks" / "publish.yml", "Record the result as a host fact",
                     dict(host, _pqc_nx_outcome="applied", _pqc_nx_plan_before=host["_pqc_nx_plan"],
                          _pqc_nx_before=before, _pqc_nx_after=host["_pqc_nx_measure"],
                          _pqc_nx_backup_dir="/var/lib/aac-pqc/nginx-tls-20260101T000000"))["pqc_remediation_result"]
    assert result["outcome"] == "applied" and result["changed"] is True
    assert result["after"]["dropin"] == "/etc/nginx/conf.d/00-aac-pqc-tls.conf"
    assert result["after"]["listener"]["post_quantum_negotiated"].strip() == "X25519MLKEM768"
    assert result["before"]["listener"]["post_quantum_negotiated"] == ""
    assert result["backup"] == "/var/lib/aac-pqc/nginx-tls-20260101T000000"
    assert result["requested"]["groups_written"] == ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"]
    assert result["software"] == {"nginx": "1.26.3", "nginx_openssl": "3.5.1", "openssl": "3.5.1"}

    planned = _render(NX / "tasks" / "publish.yml", "Record the result as a host fact",
                      dict(host, _pqc_nx_outcome="planned", _pqc_nx_plan_before=host["_pqc_nx_plan"],
                           _pqc_nx_before=before,
                           _pqc_nx_backup_dir="/var/lib/aac-pqc/nginx-tls-20260101T000000"))["pqc_remediation_result"]
    assert planned["changed"] is False and planned["backup"] == "" and planned["after"]["dropin"] == ""
    assert planned["after"]["listener"] == planned["before"]["listener"]


# ═══════════════════════════════════════════════════ security review of PR #124

def _holds(path, task, variables):
    """Each condition of an assert task and whether it holds, evaluated by Ansible."""
    return _render(path, task, variables)


def _refused(path, task, variables):
    return sorted(c for c, ok in _holds(path, task, variables).items() if ok is not True)


# ── 1. the drop-in path ──────────────────────────────────────────────────────

HTTP_SETS_BOTH = MAIN_CLEAN.replace(
    "    include /etc/nginx/mime.types;",
    "    ssl_protocols TLSv1.3 TLSv1.2;\n    ssl_ecdh_curve %s;" % GROUPS)


def test_dropin_existence_comes_from_the_stat_not_from_the_nginx_output():
    content = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN)])["dropin_content"]
    # the output claims a drop-in; the host says there is none
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), (DROPIN, content)])
    assert plan["dropin_exists"] is False and plan["dropin_managed"] is False
    assert plan["dropin_changed"] is True                        # it still has to be written
    # the output shows none; the host has the role's file
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN)], state=_managed(content))
    assert plan["dropin_exists"] is True and plan["dropin_managed"] is True and plan["changes"] is False


@pytest.mark.parametrize("main", [MAIN_CLEAN, HTTP_SETS_BOTH], ids=["would_overwrite", "would_remove"])
def test_a_file_the_role_did_not_write_is_never_overwritten_or_removed(main):
    foreign = {"exists": True, "regular": True, "text": "ssl_session_cache shared:SSL:10m;\n"}
    plan = _plan([("/etc/nginx/nginx.conf", main)], state=foreign)
    assert plan["blocked"] and "was not written by this role" in plan["blocked"]
    assert plan["changes"] is False and plan["dropin_changed"] is False and plan["dropin_managed"] is False
    assert plan["dropin_wanted"] is False and plan["edits"] == []


@pytest.mark.parametrize("main", [MAIN_CLEAN, HTTP_SETS_BOTH], ids=["would_overwrite", "would_remove"])
def test_a_symlink_or_directory_at_the_dropin_path_is_blocked(main):
    plan = _plan([("/etc/nginx/nginx.conf", main)], state={"exists": True, "regular": False, "text": ""})
    assert plan["blocked"] and "not a regular file" in plan["blocked"] and plan["changes"] is False


def test_only_the_roles_own_file_is_planned_for_removal():
    own = plugin.MANAGED_HEADER + " Do not edit: the role rewrites this file.\nssl_protocols TLSv1.3;\n"
    plan = _plan([("/etc/nginx/nginx.conf", HTTP_SETS_BOTH)], state=_managed(own))
    assert plan["blocked"] is None and plan["dropin_wanted"] is False
    assert plan["dropin_managed"] is True and plan["dropin_changed"] is True and plan["changes"] is True


def test_the_include_match_is_required_even_when_the_dropin_would_carry_nothing():
    """Before the fix the http-include check ran only when the drop-in had directives,
    so a caller-chosen path with no directives to write went on to be removed."""
    main = HTTP_SETS_BOTH.replace("    include /etc/nginx/conf.d/*.conf;\n", "")
    own = plugin.MANAGED_HEADER + "\n"
    for state in (None, _managed(own)):
        plan = _plan([("/etc/nginx/nginx.conf", main)], state=state)
        assert plan["blocked"] and "include" in plan["blocked"] and plan["changes"] is False


@pytest.mark.parametrize("dropin", [
    "/etc/nginx/conf.d/../../shadow.conf",
    "/etc/nginx/conf.d/../../../root/.ssh/x.conf",
    "/etc/nginx/./conf.d/x.conf",
    "/etc/nginx//conf.d/x.conf",
    "/etc/nginxevil/conf.d/x.conf",
    "/etc/cron.d/x.conf",
    "/etc/nginx/conf.d/x.conf\n",
    "/etc/nginx/conf.d/x",
    "conf.d/x.conf",
    "",
])
def test_a_dropin_path_that_is_not_a_normalised_conf_file_below_etc_nginx_is_blocked(dropin):
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN.replace("/etc/nginx/conf.d/*.conf", "/etc/*/*.conf"))],
                 dropin=dropin, state=_managed(plugin.MANAGED_HEADER + "\n"))
    assert plan["blocked"] and plan["changes"] is False and plan["dropin_wanted"] is False


def test_the_configuration_root_is_fixed_not_a_variable():
    for path in sorted(NX.rglob("*.yml")):
        assert "config_root" not in path.read_text(), path
    assert plugin.NGINX_ROOT == "/etc/nginx"
    read = _tasks(NX / "tasks" / "read_config.yml")
    plan_call = read[-1]["ansible.builtin.set_fact"]["_pqc_nx_plan"]
    assert plan_call.count(",") >= 4 and "/etc" not in plan_call        # the root is the filter's default


def test_the_dropin_is_read_with_a_stat_that_does_not_follow_links():
    read = _tasks(NX / "tasks" / "read_config.yml")
    stat = next(t for t in read if t["name"] == "Read what is at the drop-in path")
    assert stat["ansible.builtin.stat"] == {"path": "{{ pqc_nginx_tls_dropin }}", "follow": False}
    slurp = next(t for t in read if t["name"] == "Read the drop-in when it is a regular file")
    assert any("islnk" in c for c in slurp["when"]) and any("isreg" in c for c in slurp["when"])


def test_the_dropin_is_removed_only_when_it_is_the_roles_file_and_already_backed_up():
    block, _ = _apply_block(NX)
    names = _names(block)
    remove = block[names.index("Remove the drop-in when the operator's http block sets both directives")]
    assert remove["when"] == [
        "not _pqc_nx_plan_before.dropin_wanted",
        "_pqc_nx_plan_before.dropin_managed",
        "pqc_nginx_tls_dropin in _pqc_nx_backup_files",
        "_pqc_nx_backed_up | default(false)",
    ]
    assert names.index("Back up each file that will be touched") < names.index(remove["name"])
    # the backup list takes the drop-in whenever it is the role's file, wanted or not
    main = (NX / "tasks" / "main.yml").read_text()
    assert "([pqc_nginx_tls_dropin] if _pqc_nx_plan.dropin_managed | default(false) else [])" in main


@pytest.mark.parametrize("variable,value", [
    ("pqc_nginx_tls_dropin", "/etc/nginx/conf.d/../../shadow.conf"),
    ("pqc_nginx_tls_dropin", "/etc/nginx/conf.d/.hidden.conf"),
    ("pqc_nginx_tls_dropin", "/etc/nginx//x.conf"),
    ("pqc_nginx_tls_dropin", "/etc/passwd.conf"),
    ("pqc_nginx_tls_dropin", "/etc/nginx/conf.d/x.conf\n"),
    ("pqc_nginx_tls_backup_root", "/var/lib/../../etc"),
    ("pqc_nginx_tls_backup_root", "/var/lib/aac-pqc\n"),
    ("pqc_nginx_tls_service", "--now"),
    ("pqc_nginx_tls_service", "-H"),
    ("pqc_nginx_tls_service", "nginx\n"),
    ("pqc_nginx_tls_verify_host", "-proxy"),
    ("pqc_nginx_tls_verify_servername", "-keylogfile"),
    ("pqc_nginx_tls_groups", ["-CAfile", "X25519"]),
    ("pqc_nginx_tls_groups", ["X25519MLKEM768\n"]),
    ("pqc_nginx_tls_verify_port", "443 -x"),
])
def test_nginx_role_refuses_values_that_could_leave_the_root_or_be_read_as_options(variable, value):
    variables = dict(NX_DEFAULTS)
    assert _refused(NX / "tasks" / "main.yml", "Refuse values that are not plain names", variables) == []
    variables[variable] = value
    assert _refused(NX / "tasks" / "main.yml", "Refuse values that are not plain names", variables), (variable, value)


# ── 2. edit targets and the nginx -T output ──────────────────────────────────

CONFLICT = "server {\n    listen 8443 ssl;\n    ssl_protocols TLSv1.2;\n}\n"


@pytest.mark.parametrize("path,pattern,expected", [
    ("/etc/nginx/conf.d/site.conf", "/etc/nginx/conf.d/*.conf", True),
    ("/etc/nginx/conf.d/sub/site.conf", "/etc/nginx/conf.d/*.conf", False),      # `*` does not cross `/`
    ("/etc/nginx/conf.d/../../ssh/sshd.conf", "/etc/nginx/conf.d/*.conf", False),
    ("/etc/nginx/sites/a/tls.conf", "/etc/nginx/sites/*/tls.conf", True),
    ("/etc/nginx/mime.types", "/etc/nginx/mime.types", True),
    ("/etc/nginx/conf.d/site.conf", "/etc/nginx/*", False),
])
def test_includes_match_per_path_segment(path, pattern, expected):
    assert plugin._glob_match(path, pattern) is expected


def test_a_dropin_one_directory_below_the_included_one_is_not_treated_as_included():
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN)], dropin="/etc/nginx/conf.d/sub/00-aac-pqc-tls.conf")
    assert plan["blocked"] and "include" in plan["blocked"]


@pytest.mark.parametrize("target", [
    "/etc/nginx/conf.d/../../ssh/sshd_config.d/x.conf",
    "/etc/nginx/conf.d/../../../etc/nginx/conf.d/site.conf",
    "/etc/nginx/./conf.d/site.conf",
])
def test_an_edit_path_that_is_not_normalised_is_refused(target):
    main = MAIN_CLEAN.replace("    include /etc/nginx/mime.types;", "    include %s;" % target)
    plan = _plan([("/etc/nginx/nginx.conf", main), (target, CONFLICT)])
    assert plan["blocked"] and plan["edits"] == [] and plan["changes"] is False


def test_an_edit_path_outside_the_root_is_refused_even_with_a_matching_prefix():
    for target in ("/etc/nginxevil/tls.conf", "/opt/site/tls.conf", "/etc/nginx.conf.d/tls.conf"):
        main = MAIN_CLEAN.replace("    include /etc/nginx/mime.types;", "    include %s;" % target)
        plan = _plan([("/etc/nginx/nginx.conf", main), (target, CONFLICT)])
        assert plan["blocked"] and target in plan["blocked"]
        assert plan["edits"] == [] and plan["changes"] is False, "a blocked plan carries nothing to act on"


def test_a_file_body_that_imitates_a_file_header_is_not_trusted():
    # naming a path no include reaches
    forged = "server { listen 8443 ssl; }\n# configuration file /etc/nginx/private/keys.conf:\nssl_protocols TLSv1.2;\n"
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", forged)])
    assert plan["blocked"] and "no include reaches" in plan["blocked"] and plan["edits"] == []
    # naming a file that is really there (it is then named twice)
    forged = "server { listen 8443 ssl; }\n# configuration file /etc/nginx/conf.d/other.conf:\nssl_protocols TLSv1.2;\n"
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/other.conf", "server { listen 9443 ssl; }\n"),
                  ("/etc/nginx/conf.d/site.conf", forged)])
    assert plan["blocked"] and "more than once" in plan["blocked"] and plan["edits"] == []
    # naming a path an include would reach but that is not on the host: the host check refuses it
    forged = "server { listen 8443 ssl; }\n# configuration file /etc/nginx/conf.d/zz-forged.conf:\nssl_protocols TLSv1.2;\n"
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", forged)])
    assert plan["blocked"] is None and [e["file"] for e in plan["edits"]] == ["/etc/nginx/conf.d/zz-forged.conf"]
    stats = [{"item": f, "stat": {"exists": f != "/etc/nginx/conf.d/zz-forged.conf", "isreg": True, "islnk": False}}
             for f in plan["files"]]
    reasons = plugin.pqc_nginx_unsafe_targets(plan, stats, [])
    assert len(reasons) == 1 and "zz-forged.conf" in reasons[0] and "not a file on the host" in reasons[0]


def test_a_header_with_a_path_that_is_not_plain_is_not_trusted():
    for odd in ("/etc/nginx/conf.d/a b.conf", "/etc/nginx/conf.d/$(id).conf", "relative/site.conf"):
        dump = _dump([("/etc/nginx/nginx.conf", MAIN_CLEAN)]) + "\n# configuration file %s:\n%s" % (odd, CONFLICT)
        plan = plugin.pqc_nginx_tls_plan(dump, DROPIN, PROTOCOLS, GROUPS)
        assert plan["blocked"] and plan["edits"] == []


def _edit_plan():
    plan = _plan([("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", CONFLICT)])
    assert [e["file"] for e in plan["edits"]] == ["/etc/nginx/conf.d/site.conf"]
    return plan


def _stats(plan, **override):
    return [{"item": f, "stat": dict({"exists": True, "isreg": True, "islnk": False},
                                     **(override if f.endswith("site.conf") else {}))} for f in plan["files"]]


def test_edit_targets_are_verified_on_the_host():
    plan = _edit_plan()
    site = "/etc/nginx/conf.d/site.conf"
    real = [{"item": site, "rc": 0, "stdout": site + "\n"}]
    assert plugin.pqc_nginx_unsafe_targets(plan, _stats(plan), real) == []

    (reason,) = plugin.pqc_nginx_unsafe_targets(plan, _stats(plan, isreg=False, islnk=True), real)
    assert "not a regular file" in reason
    (reason,) = plugin.pqc_nginx_unsafe_targets(plan, _stats(plan, isreg=False), real)      # a directory, a device
    assert "not a regular file" in reason
    # a symlinked directory above the file: the file itself looks regular
    elsewhere = [{"item": site, "rc": 0, "stdout": "/etc/ssh/sshd_config.d/site.conf\n"}]
    (reason,) = plugin.pqc_nginx_unsafe_targets(plan, _stats(plan), elsewhere)
    assert "resolves to /etc/ssh/sshd_config.d/site.conf" in reason
    (reason,) = plugin.pqc_nginx_unsafe_targets(plan, _stats(plan), [{"item": site, "rc": 1, "stdout": ""}])
    assert "could not be read" in reason
    # no answer is not a yes
    (reason,) = plugin.pqc_nginx_unsafe_targets(plan, _stats(plan), [])
    assert "could not be read" in reason
    assert len(plugin.pqc_nginx_unsafe_targets(plan, [], real)) == len(plan["files"])
    (reason,) = plugin.pqc_nginx_unsafe_targets(plan, _stats(plan, exists=False), real)
    assert "not a file on the host" in reason


def test_the_host_is_asked_before_the_plan_is_kept_or_anything_is_backed_up():
    main = _tasks(NX / "tasks" / "main.yml")
    names = _names(main)
    stat = main[names.index("Read what each file the configuration names is on the host")]
    assert stat["ansible.builtin.stat"] == {"path": "{{ item }}", "follow": False}
    assert stat["loop"] == "{{ _pqc_nx_plan.files }}"
    real = main[names.index("Read the real path of each file that would be edited")]
    assert _argv(real) == ["realpath", "-e", "--", "{{ item }}"]
    order = [stat["name"], real["name"], "Note the files that must not be touched",
             "Keep the plan made before any change", "List what stops the change, if anything",
             "Stop when the change cannot be made", "Apply the change"]
    positions = [names.index(n) for n in order]
    assert positions == sorted(positions)
    blocked = main[names.index("List what stops the change, if anything")]["ansible.builtin.set_fact"]["_pqc_nx_blocked"]
    assert "_pqc_nx_unsafe | join('; ')" in blocked


def test_rendered_unsafe_edit_target_stops_the_role_even_with_override():
    files = [("/etc/nginx/nginx.conf", MAIN_CLEAN), ("/etc/nginx/conf.d/site.conf", CONFLICT)]
    site = "/etc/nginx/conf.d/site.conf"
    assert _nx_host(files, pqc_nginx_tls_override_existing=True)["_pqc_nx_blocked"] == []
    (reason,) = _nx_host(files, pqc_nginx_tls_override_existing=True,
                         symlinks={site: "/etc/ssh/sshd_config.d/site.conf"})["_pqc_nx_blocked"]
    assert "not a regular file" in reason
    (reason,) = _nx_host(files, pqc_nginx_tls_override_existing=True, missing_on_host=[site])["_pqc_nx_blocked"]
    assert "not a file on the host" in reason
    # a foreign file at the drop-in path, through the role's own expressions
    (reason,) = _nx_host([("/etc/nginx/nginx.conf", MAIN_CLEAN)], dropin_text="keepalive_timeout 5;\n")["_pqc_nx_blocked"]
    assert "was not written by this role" in reason


# ── 3. the rollback timer is disarmed only on a proven restore ───────────────

def test_crypto_policy_rescue_disarms_only_after_the_restore_is_read_back():
    _, rescue = _apply_block(CP)
    names = _names(rescue)
    order = ["Restore the previous crypto-policy", "Read the policy after the restore",
             "Note whether the previous policy is proven to be back", "Disarm the rollback timer",
             "Publish the rolled-back result", "Fail after the rollback"]
    positions = [names.index(n) for n in order]
    assert positions == sorted(positions)
    disarm = rescue[names.index("Disarm the rollback timer")]
    assert disarm["when"] == "_pqc_cp_restore_ok | bool"
    assert names.count("Disarm the rollback timer") == 1
    show = rescue[names.index("Read the policy after the restore")]
    assert _argv(show) == ["update-crypto-policies", "--show"] and show["ignore_unreachable"] is True
    message = rescue[-1]["ansible.builtin.fail"]["msg"]
    assert "LEFT ARMED" in message and "_pqc_cp_restore_ok" in message
    publish = rescue[names.index("Publish the rolled-back result")]
    assert publish["vars"]["_pqc_cp_restored"]["timer_left_armed"] == "{{ not (_pqc_cp_restore_ok | bool) }}"


@pytest.mark.parametrize("restore,show,expected", [
    ({"rc": 0}, {"rc": 0, "stdout": "DEFAULT\n"}, True),
    ({"rc": 1}, {"rc": 0, "stdout": "DEFAULT\n"}, False),              # the restore command failed
    ({"rc": 0}, {"rc": 0, "stdout": "DEFAULT:PQ\n"}, False),           # it "succeeded" but the policy is not back
    ({"rc": 0}, {"rc": 1, "stdout": ""}, False),                       # the policy could not be read
    ({"unreachable": True}, {"unreachable": True}, False),             # the host cannot be reached
    ({"rc": 0}, {"unreachable": True}, False),
    ({"rc": 0}, {"rc": 0, "stdout": ""}, False),
], ids=["restored", "restore_failed", "policy_not_back", "show_failed", "unreachable", "show_unreachable", "empty"])
def test_rendered_restore_is_proven_only_by_a_successful_restore_and_a_matching_read(restore, show, expected):
    out = _render(CP / "tasks" / "apply.yml", "Note whether the previous policy is proven to be back",
                  {"_pqc_cp_restore": restore, "_pqc_cp_restore_show": show, "_pqc_cp_before": {"policy": "DEFAULT"}})
    assert out["_pqc_cp_restore_ok"] is expected


# ── 4. names that reach a root command ───────────────────────────────────────

CP_DEFAULTS = yaml.safe_load((CP / "defaults" / "main.yml").read_text())


@pytest.mark.parametrize("variable,value", [
    ("pqc_crypto_policy_restart_services", ["-M", "sshd"]),
    ("pqc_crypto_policy_restart_services", ["--now"]),
    ("pqc_crypto_policy_restart_services", ["--host=attacker.example", "sshd"]),
    ("pqc_crypto_policy_restart_services", ["sshd\n"]),
    ("pqc_crypto_policy_restart_services", ["sshd; reboot"]),
    ("pqc_crypto_policy_restart_services", [".sshd"]),
    ("pqc_crypto_policy_rollback_unit", "-x"),
    ("pqc_crypto_policy_rollback_unit", "--property=ExecStart=/bin/sh"),
    ("pqc_crypto_policy_rollback_unit", "unit\n"),
    ("pqc_crypto_policy_rollback_unit", "a b"),
    ("pqc_crypto_policy_rollback_seconds", "300 --on-boot=1"),
    ("pqc_crypto_policy_rollback_seconds", "300\n"),
])
def test_crypto_policy_role_refuses_names_that_could_be_read_as_options(variable, value):
    variables = dict(CP_DEFAULTS)
    assert _refused(CP / "tasks" / "main.yml", "Refuse values that are not plain names", variables) == []
    variables[variable] = value
    assert _refused(CP / "tasks" / "main.yml", "Refuse values that are not plain names", variables), (variable, value)


def test_crypto_policy_accepts_ordinary_unit_names():
    variables = dict(CP_DEFAULTS, pqc_crypto_policy_restart_services=["sshd", "nginx.service", "getty@tty1", "php8-fpm"])
    assert _refused(CP / "tasks" / "main.yml", "Refuse values that are not plain names", variables) == []


def test_every_systemctl_command_ends_its_options_before_a_name():
    for path in _all_task_files():
        for task in _walk(_tasks(path)):
            if "ansible.builtin.command" not in task:
                continue
            argv = _argv(task)
            flat = " ".join(argv)
            if isinstance(argv, list) and argv[0] == "systemctl":
                assert argv[2] == "--", f"{path.name}: {task['name']}"
            for inner in re.findall(r"systemctl [a-z-]+ (\S+)", flat if argv[0] != "systemctl" else ""):
                assert inner == "--", f"{path.name}: {task['name']}"
            if isinstance(argv, list) and argv[0] == "realpath":
                assert "--" in argv


def test_group_and_policy_names_cannot_start_with_a_dash_or_end_with_a_newline():
    assert plugin.pqc_tls_groups_plan(["-CAfile", "X25519"], HOST_GROUPS)["blocked"]
    assert plugin.pqc_tls_groups_plan(["X25519MLKEM768\n", "X25519"], HOST_GROUPS)["blocked"]
    assert "-evil" not in plugin.pqc_tls_groups_plan(REQUESTED, "-evil:" + HOST_GROUPS)["offered"]
    assert plugin.pqc_crypto_policy_plan("-DEFAULT", "9.7", True)["action"] == "blocked"
    assert not plugin.POLICY_RE.match("DEFAULT\n") and not plugin.GROUP_RE.match("X25519\n")
