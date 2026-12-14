"""Types and sources the STIG mappers send to the Rego library.

The library compares numeric limits as JSON numbers, so a digit-only value the
host printed as text must reach OPA as a number, and only that: text stays text,
nothing is dropped or turned into 0. Renders the mapper tasks with Ansible's own
templating (the same harness as render_stig_mapper.py), no hosts, no OPA.
"""
import copy
import importlib.util
import json
import pathlib
import re

import pytest
import yaml
from ansible.utils.unsafe_proxy import wrap_var

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
TASKS = ROOT / "ansible" / "tasks"

_spec = importlib.util.spec_from_file_location("render_stig_mapper", HERE / "render_stig_mapper.py")
_h = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_h)

BASE = {"opa_hostname": "fixture-host", "inventory_hostname": "fixture-host"}


def _build(name):
    tasks = yaml.safe_load((TASKS / name).read_text())
    return next(t for t in tasks if "set_fact" in t and "opa_input" in t["set_fact"])


def _linux(mutate=None):
    data = json.loads((HERE / "fixture_linux_min.json").read_text())
    if mutate:
        mutate(data["custom_facts"])
    return _h.render(_build("stig_linux_build_opa_input.yml"), {**BASE, "facts_data": wrap_var(data)})


def _oracle(mutate=None):
    data = json.loads((HERE / "fixture_oracle19c_raw.json").read_text())
    if mutate:
        mutate(data)
    return _h.render(_build("oracle_db_build_opa_input.yml"), {**BASE, "oracle_raw": wrap_var(data)})


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def test_linux_digit_only_values_are_numbers():
    out = _linux()
    assert out["ssh_config"]["ClientAliveInterval"] == 600 and _is_number(out["ssh_config"]["ClientAliveInterval"])
    assert out["ssh_config"]["ClientAliveCountMax"] == 1 and _is_number(out["ssh_config"]["ClientAliveCountMax"])
    assert out["auditd_config"]["freq"] == 100 and _is_number(out["auditd_config"]["freq"])
    assert out["auditd_config"]["num_logs"] == 5 and _is_number(out["auditd_config"]["num_logs"])


def test_linux_text_stays_text_and_keys_are_kept():
    def mut(cf):
        cf["sshd_config_raw"] = "clientaliveinterval 600s\nclientalivecountmax many\nbanner 123\npermitrootlogin no\n"
        cf["auditd_conf_raw"] = "freq = 1x0\nlog_file = /var/log/audit/audit.log\nspace_left = 25%\nadmin_space_left = 5\n"

    out = _linux(mut)
    assert out["ssh_config"]["ClientAliveInterval"] == "600s"
    assert out["ssh_config"]["ClientAliveCountMax"] == "many"
    assert out["auditd_config"]["freq"] == "1x0"
    assert out["auditd_config"]["space_left"] == "25%"
    # the library types space_left / admin_space_left as text (the "%" matters): never a number
    assert out["auditd_config"]["admin_space_left"] == "5"
    assert out["auditd_config"]["log_file"] == "/var/log/audit/audit.log"


def test_linux_banner_text_is_never_converted():
    def mut(cf):
        cf["stig_raw"]["ssh_banner_raw"] = "banner_read:yes\nbanner:123"

    assert _linux(mut)["ssh_config"]["banner_text"] == "123"


def test_linux_audit_rules_come_from_the_two_sources():
    out = _linux()
    assert out["audit_rules"] == [
        "-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k execpriv",
        "-w /etc/passwd -p wa -k identity",
    ]
    # comments and blank lines carry no rule; both files' lines, in order
    assert out["audit_rules_d"] == ["-D", "-b 8192", "-w /etc/passwd -p wa -k identity"]


def test_linux_audit_rules_never_fall_back_to_the_legacy_text():
    def mut(cf):
        del cf["auditd_active_rules_raw"]
        del cf["auditd_ondisk_rules_raw"]

    out = _linux(mut)
    # auditd_rules_raw is `auditctl -l || cat rules.d/*`: its source is unknowable
    assert "audit_rules" not in out and "audit_rules_d" not in out


@pytest.mark.parametrize("raw", [
    "r|-w /etc/passwd -p wa\nstatus|enabled|1",                        # no end:ok
    "missing_cmd|auditctl\nend:ok",                                    # command absent
    "unreadable|auditctl -l|rc=1\nend:ok",
    "r|-w /etc/passwd -p wa\nend:ok\nend:ok",
    "r|-w /etc/passwd -p wa\nnorules\nend:ok",                         # rules and "no rules"
    "something else\nend:ok",
])
def test_linux_incomplete_active_block_sends_no_audit_rules(raw):
    def mut(cf):
        cf["auditd_active_rules_raw"] = raw

    assert "audit_rules" not in _linux(mut)


def test_linux_no_rules_is_a_collected_empty_list():
    def mut(cf):
        cf["auditd_active_rules_raw"] = "norules\nstatus|enabled|1\nend:ok"
        cf["auditd_ondisk_rules_raw"] = "nodir|/etc/audit/rules.d\nend:ok"

    out = _linux(mut)
    assert out["audit_rules"] == [] and out["audit_rules_d"] == []


@pytest.mark.parametrize("raw", [
    "file|a.rules\nl|-D",                                             # no end:ok
    "file|a.rules\nunreadable|/etc/audit/rules.d/b.rules\nend:ok",
    "l|-D\nend:ok",                                                   # a rule line outside a file
    "nodir|/etc/audit/rules.d\nfile|a.rules\nend:ok",
])
def test_linux_incomplete_ondisk_block_sends_no_audit_rules_d(raw):
    def mut(cf):
        cf["auditd_ondisk_rules_raw"] = raw

    assert "audit_rules_d" not in _linux(mut)


def test_oracle_limits_are_numbers_and_words_stay_words():
    out = _oracle()["oracle"]
    prof = out["profiles"]["ORA_STIG_PROFILE"]
    assert prof["SESSIONS_PER_USER"] == 10 and _is_number(prof["SESSIONS_PER_USER"])
    assert prof["FAILED_LOGIN_ATTEMPTS"] == 3 and _is_number(prof["FAILED_LOGIN_ATTEMPTS"])
    assert prof["PASSWORD_LOCK_TIME"] == "UNLIMITED"
    assert prof["PASSWORD_VERIFY_FUNCTION"] == "ORA12C_STIG_VERIFY_FUNCTION"
    assert out["parameters"]["max_idle_time"] == 15 and _is_number(out["parameters"]["max_idle_time"])
    # string-typed parameters are not touched
    assert out["parameters"]["audit_trail"] == "DB"


def test_oracle_edge_values():
    def mut(raw):
        profile = {"P": {"A": "UNLIMITED", "B": "DEFAULT", "C": "0.5", "D": "1/24", "E": "", "F": "007"}}
        # a fact may wrap over several lines: replace the whole logical fact
        raw["sql_raw"] = re.sub(r"@@profiles@@.*?(?=\n@@|\Z)", lambda m: "@@profiles@@" + json.dumps(profile),
                                raw["sql_raw"], flags=re.S)
        raw["sql_raw"] = re.sub(r"@@parameters@@.*?(?=\n@@|\Z)",
                                lambda m: '@@parameters@@{"max_idle_time": "UNLIMITED", "audit_trail": "7"}',
                                raw["sql_raw"], flags=re.S)

    out = _oracle(mut)["oracle"]
    assert out["profiles"]["P"]["A"] == "UNLIMITED"
    assert out["profiles"]["P"]["B"] == "DEFAULT"
    assert out["profiles"]["P"]["C"] == 0.5
    assert out["profiles"]["P"]["D"] == "1/24"
    assert out["profiles"]["P"]["E"] == ""
    assert out["parameters"]["max_idle_time"] == "UNLIMITED"
    assert out["parameters"]["audit_trail"] == "7"
