"""A partial cryptographic inventory is never evaluated as a complete one.

The collector ends in end:ok even when part of the host was not read (the
certificate cap was hit, a command is absent, `sshd -T` printed nothing, a TLS
listener's group could not be read, a host key could not be parsed). The
policy reads one flat list of rows and cannot be told that a class is missing,
so `pqc_build_opa_input.yml` must mark such a collection incomplete
(collector_ok false, the reasons in collector_incomplete) and send no rows; the
playbook's assertion then refuses the host.

Renders the mapper with Ansible's own templating: no hosts, no OPA.
"""
import json
import pathlib
import re
import sys

import pytest
import yaml
from ansible.utils.unsafe_proxy import wrap_var

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
from _ansible_render import render_set_fact, template  # noqa: E402

TASKS = ROOT / "ansible" / "tasks"
PLAYBOOK = ROOT / "ansible" / "playbooks" / "pqc_readiness_assessment.yml"


def _render(mutate=None, **extra):
    data = json.loads((HERE / "fixture_pqc_raw.json").read_text())
    data.update(extra)
    lines = data["pqc_raw"]["stdout_lines"]
    if mutate:
        mutate(lines)
    tasks = yaml.safe_load((TASKS / "pqc_build_opa_input.yml").read_text())
    build = next(t for t in tasks if "set_fact" in t and "opa_input" in t["set_fact"])
    ctx = {k: (wrap_var(v) if k == "pqc_raw" else v) for k, v in data.items()}
    return render_set_fact(build, ctx)["opa_input"]


def _playbook_accepts(opa_input):
    """The playbook's own gate, evaluated on the mapper's output."""
    tasks = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]
    gate = next(t for t in tasks if t.get("name") == "Refuse to evaluate when the cryptographic inventory is not complete")
    ctx = {"opa_input": opa_input}
    return all(str(template("{{ (" + c + ") | bool }}", ctx)).lower() == "true" for c in gate["ansible.builtin.assert"]["that"])


def _before_end(lines, *new):
    for line in new:
        lines.insert(lines.index("end:ok"), line)


def test_the_complete_fixture_is_complete():
    out = _render()
    si = out["system_info"]
    assert si["collector_ok"] is True and si["collector_incomplete"] == []
    assert len(out["pqc"]["crypto_inventory"]) == 17
    # an unparsable certificate file stays a note: a .pem that is not a certificate is not an asset
    assert "unparsable|cert|/etc/pki/tls/certs/broken.pem" in si["collector_notes"]
    assert _playbook_accepts(out)


@pytest.mark.parametrize("line, reason", [
    ("truncated|cert", "truncated|cert"),                      # more than 200 certificates
    ("missing_cmd|find", "missing_cmd|find"),                  # certificates not read
    ("missing_cmd|ssh-keygen", "missing_cmd|ssh-keygen"),      # SSH host keys not read
    ("missing_cmd|sshd", "missing_cmd|sshd"),                  # key exchange not read
    ("missing_cmd|ss", "missing_cmd|ss"),                      # TLS listeners not read
    ("sshd_t_unavailable|", "sshd_t_unavailable|"),
    ("tls_unprobed|9443|unknown", "tls_unprobed|9443|unknown"),
    ("tls|9443|unknown|unknown", "tls_unprobed|9443"),         # the collector's older spelling
    ("tls|9443||TLSv1.3", "tls_unprobed|9443"),
    ("sshkey|/etc/ssh/ssh_host_dsa_key.pub|unparsable|", "unparsable|sshkey|/etc/ssh/ssh_host_dsa_key.pub"),
])
def test_a_partial_collection_is_not_collected(line, reason):
    out = _render(lambda lines: _before_end(lines, line))
    si = out["system_info"]
    assert si["collector_ended"] is True, "the script did run to the end"
    assert si["collector_ok"] is False
    assert si["collector_incomplete"] == [reason]
    # no row at all: the policy reports evidence missing instead of judging the classes that were read
    assert out["pqc"]["crypto_inventory"] == []
    assert not _playbook_accepts(out)


def test_end_ok_must_come_once_and_last():
    for mut in (lambda lines: lines.append("end:ok"), lambda lines: lines.append("kex|curve25519-sha256")):
        out = _render(mut)
        assert out["system_info"]["collector_ended"] is False and out["pqc"]["crypto_inventory"] == []
        assert not _playbook_accepts(out)


def test_the_linux_default_requires_all_four_sections():
    assert _render()["system_info"]["required_sections"] == ["certificates", "ssh_host_keys", "ssh_kex", "tls_listeners"]


def test_a_platform_states_the_sections_it_must_deliver():
    """A platform with no SSH server: its collector does not require those sections,
    so their absence is a note and the rows that were read are judged."""
    required = ["certificates", "tls_listeners"]
    out = _render(lambda lines: _before_end(lines, "missing_cmd|sshd", "missing_cmd|ssh-keygen"),
                  pqc_required_sections=required)
    si = out["system_info"]
    assert si["collector_ok"] is True and si["collector_incomplete"] == []
    assert "missing_cmd|sshd" in si["collector_notes"] and len(out["pqc"]["crypto_inventory"]) == 17
    # a required section of that platform is still required, and truncation is always incomplete
    for line in ("missing_cmd|find", "missing_cmd|ss", "tls_unprobed|9443|unknown", "truncated|cert", "truncated|sshkey"):
        out = _render(lambda lines, line=line: _before_end(lines, line), pqc_required_sections=required)
        assert out["system_info"]["collector_ok"] is False, line


def test_a_command_no_map_knows_is_treated_as_required():
    out = _render(lambda lines: _before_end(lines, "missing_cmd|show-crypto"))
    assert out["system_info"]["collector_incomplete"] == ["missing_cmd|show-crypto"]
    mapped = _render(lambda lines: _before_end(lines, "missing_cmd|show-crypto"),
                     pqc_required_sections=["certificates"], pqc_section_of_command={"show-crypto": ["ipsec"]})
    assert mapped["system_info"]["collector_ok"] is True


def test_an_unreadable_tls_group_is_never_a_row_even_when_the_section_is_not_required():
    out = _render(lambda lines: _before_end(lines, "tls|9443|unknown|unknown"),
                  pqc_required_sections=["certificates", "ssh_host_keys", "ssh_kex"])
    assert out["system_info"]["collector_ok"] is True
    assert "unknown" not in json.dumps(out["pqc"]["crypto_inventory"])
    assert "tls_unprobed|9443" in out["system_info"]["collector_notes"]


def test_no_row_ever_carries_a_made_up_algorithm():
    out = _render(lambda lines: _before_end(lines, "tls|9443|unknown|unknown"))
    assert "unknown" not in json.dumps(out["pqc"]["crypto_inventory"])


def test_without_end_ok_nothing_is_collected():
    out = _render(lambda lines: lines.remove("end:ok"))
    si = out["system_info"]
    assert si["collector_ended"] is False and si["collector_ok"] is False
    assert out["pqc"]["crypto_inventory"] == []
    assert not _playbook_accepts(out)


def test_an_empty_or_timed_out_collector_is_not_collected():
    def mut(lines):
        del lines[:]

    out = _render(mut)
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    assert not _playbook_accepts(out)


def test_the_collector_reports_an_unreadable_tls_group_as_unprobed():
    """Static: the probe no longer prints a tls row with the group "unknown"."""
    tasks = yaml.safe_load((TASKS / "collect_pqc_crypto_facts.yml").read_text())
    shell = tasks[0]["shell"]
    assert 'echo "tls_unprobed|$p|' in shell
    assert not re.search(r'echo "tls\|\$p\|\$\(nm "\$\{grp:-', shell), "a missing group must not get a default value"
