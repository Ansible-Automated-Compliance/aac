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


# ── where the fail-closed rule meets the collectors added after it ──
# (Linux discovery and the fifth tls field, the authorised keys, the other platforms)

def _plugin():
    import importlib.util
    path = ROOT / "collections" / "ansible_collections" / "aac" / "pqc" / "plugins" / "filter" / "pqc_collector_lines.py"
    spec = importlib.util.spec_from_file_location("pqc_collector_lines_partial", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


INCOMPLETENESS_MARKERS = ["missing_cmd|ss", "truncated|cert", "sshd_t_unavailable|", "tls_unprobed|9443|unknown",
                          "tls_unprobed|8443|TLSv1.3", "sshkey|/etc/ssh/ssh_host_dsa_key.pub|unparsable|"]


@pytest.mark.parametrize("platform", ["linux", "endpoint"])
def test_the_line_parser_passes_every_incompleteness_marker_through_unchanged(platform):
    raw = INCOMPLETENESS_MARKERS + ["end:ok"]
    assert list(_plugin().pqc_collector_lines(raw, platform)) == raw


def test_the_line_parser_still_notes_a_malformed_sshcfg_or_tlssuite_line():
    out = list(_plugin().pqc_collector_lines(["sshcfg|ciphers|", "tlssuite|443|TLSv1.3|", "tls_unprobed|443|TLSv1.3", "end:ok"], "linux"))
    assert out == ["malformed|sshcfg", "malformed|tlssuite", "tls_unprobed|443|TLSv1.3", "end:ok"]


def test_an_unprobed_listener_keeps_the_lines_that_were_read_and_is_still_incomplete():
    """The probe prints tls_unprobed and then the suite, TLS 1.3 and certificate lines it could
    read; none of them turns the listener into a row, and the collection stays incomplete."""
    lines = list(_plugin().pqc_collector_lines(
        ["tls_unprobed|9443|unknown", "tls13|tls:9443|unknown", "end:ok"], "linux"))
    out = _render(lambda fixture: _before_end(fixture, *lines[:-1]))
    assert out["system_info"]["collector_incomplete"] == ["tls_unprobed|9443|unknown"]
    assert out["pqc"]["crypto_inventory"] == [] and not _playbook_accepts(out)


def test_a_tls_row_keeps_the_second_probe_result():
    out = _render(lambda lines: _before_end(lines, "tls|9443|X25519MLKEM768|TLSv1.3|negotiated", "tls|9444|X25519|TLSv1.3|refused"))
    rows = {r["asset"]: r for r in out["pqc"]["crypto_inventory"] if ":tls:944" in r["asset"]}
    assert rows["fixture-host.example.net:tls:9443"]["client_offered_pqc"] is True
    assert rows["fixture-host.example.net:tls:9444"]["client_offered_pqc"] is True
    assert out["system_info"]["collector_ok"] is True


def test_the_probe_prints_nothing_for_a_discovered_port_that_does_not_answer_tls():
    """Static: the found-port return comes before any line the probe prints, and a listed port
    (cfg) falls through to tls or tls_unprobed. Same function in the endpoint reader."""
    for name in ("collect_pqc_crypto_facts.yml", "collect_pqc_endpoint_facts.yml"):
        text = (TASKS / name).read_text()
        body = text[text.index("probe() {"):]
        body = body[:body.index("\n      seen=") if "\n      seen=" in body else body.index("# ── TLS and STARTTLS endpoints")]
        ret = body.index('if [ "$3" = found ] && [ -z "$ver" ]; then return 0; fi')
        assert ret < body.index("echo "), name
        assert 'echo "tls_unprobed|$p|' in body and 'echo "tlssuite|$p|' in body and 'echo "tls13|tls:$p|' in body
        assert not re.search(r'echo "tls\|\$p\|\$\(nm "\$\{grp:-', body), name


def test_an_authorized_keys_file_with_no_readable_key_is_a_note_and_a_host_key_is_not():
    out = _render(lambda lines: _before_end(lines, "sshkey|/home/bob/.ssh/authorized_keys|unparsable|"))
    assert out["system_info"]["collector_ok"] is True
    assert "unparsable|sshkey|/home/bob/.ssh/authorized_keys" in out["system_info"]["collector_notes"]
    out = _render(lambda lines: _before_end(lines, "sshkey|/etc/ssh/ssh_host_rsa_key.pub|unparsable|"))
    assert out["system_info"]["collector_incomplete"] == ["unparsable|sshkey|/etc/ssh/ssh_host_rsa_key.pub"]
    out = _render(lambda lines: _before_end(lines, r"sshkey|C:\ProgramData\ssh\ssh_host_rsa_key.pub|unparsable|"))
    assert out["system_info"]["collector_ok"] is False


# ── a missing command decides on every platform (each test runs that platform's real parser) ──

def _collectors():
    import test_pqc_collectors as base
    return base


def _cbom_module():
    base = _collectors()
    return base._load("pqc_cbom_partial", ROOT / "collections" / "ansible_collections" / "aac" / "pqc"
                      / "plugins" / "filter" / "pqc_cbom.py")


def _ssh_client():
    """What `ssh -G` printed in an execution environment (captured), for the control-plane reader."""
    return (HERE / "captured" / "ssh_client_openssh_10.txt").read_text().splitlines()


def _render_lines(lines, platform, **extra):
    """The mapper on exactly these collector lines, with the fixture's site declarations."""
    def replace(fixture_lines):
        fixture_lines[:] = list(lines)
    return _render(replace, pqc_platform_resolved=platform, **extra)


def _refused(out, reason):
    si = out["system_info"]
    assert si["collector_ended"] is True, "the collector ran to end:ok: only the missing class makes it incomplete"
    assert si["collector_ok"] is False and reason in si["collector_incomplete"], si["collector_incomplete"]
    assert out["pqc"]["crypto_inventory"] == [], "no row is sent from a partial collection"
    assert not _playbook_accepts(out)


def _whole(out):
    si = out["system_info"]
    assert si["collector_ok"] is True and si["collector_incomplete"] == [], si["collector_incomplete"]
    assert out["pqc"]["crypto_inventory"] and _playbook_accepts(out)


@pytest.mark.parametrize("reply", [None, "Command authorization failed.\n", "% Authorization failed.\n",
                                   "show crypto pki certificates verbose\n   ^\n% Invalid input detected at '^' marker.\n"])
def test_ios_a_refused_show_command_makes_the_collection_incomplete(reply):
    base = _collectors()
    raw = base._ios_raw("ios_legacy")
    _whole(_render_lines(base.lines_for(raw, "ios"), "ios"))
    raw["show crypto pki certificates verbose"] = reply
    _refused(_render_lines(base.lines_for(raw, "ios"), "ios"), "missing_cmd|show crypto pki certificates verbose")


def test_ios_a_site_names_a_command_its_images_do_not_have():
    """pqc_optional_commands, per platform: a switch image without IPsec. Only the named command
    is silenced; any other refusal on the same device still decides."""
    base = _collectors()
    raw = base._ios_raw("ios_legacy")
    raw["show crypto ikev2 proposal"] = "show crypto ikev2 proposal\n   ^\n% Invalid input detected at '^' marker.\n"
    lines = base.lines_for(raw, "ios")
    _refused(_render_lines(lines, "ios"), "missing_cmd|show crypto ikev2 proposal")
    site = {"ios": ["show crypto ikev2 proposal"]}
    out = _render_lines(lines, "ios", pqc_optional_commands=site)
    _whole(out)
    assert "missing_cmd|show crypto ikev2 proposal" in out["system_info"]["collector_notes"]
    raw["show ip ssh"] = "Command authorization failed.\n"
    _refused(_render_lines(base.lines_for(raw, "ios"), "ios", pqc_optional_commands=site), "missing_cmd|show ip ssh")
    # a list for another platform silences nothing here
    _refused(_render_lines(lines, "ios", pqc_optional_commands={"windows": ["show crypto ikev2 proposal"]}),
             "missing_cmd|show crypto ikev2 proposal")


@pytest.mark.parametrize("cmdlet", ["Get-TlsEccCurve", "ssh-keygen"])
def test_windows_a_missing_cmdlet_makes_the_collection_incomplete(cmdlet):
    """What collect_pqc_windows_facts.yml prints without the cmdlet: missing_cmd|<name>, none of
    that cmdlet's lines, and still end:ok (only Get-TlsCipherSuite and a store that threw end it
    in end:partial)."""
    base = _collectors()
    raw = base._windows_raw("windows_legacy")
    _whole(_render_lines(base.lines_for(raw, "windows"), "windows"))
    drop = "curve|" if cmdlet == "Get-TlsEccCurve" else "sshkey|"
    raw = [l for l in raw if not l.startswith(drop)]
    raw.insert(raw.index("end:ok"), "missing_cmd|" + cmdlet)
    _refused(_render_lines(base.lines_for(raw, "windows"), "windows"), "missing_cmd|" + cmdlet)


def test_windows_without_openssh_is_complete_because_the_collector_checked():
    """Absent is said with its own line from a positive check (no sshd.exe registered or in the
    system directory), never by a missing command."""
    base = _collectors()
    raw = [l for l in base._windows_raw("windows_legacy") if not l.startswith(("kex|", "sshcfg|", "sshkey|"))]
    raw.insert(raw.index("end:ok"), "info|openssh_server|not installed")
    _whole(_render_lines(base.lines_for(raw, "windows"), "windows"))


def _bigip_results(raw, refused=(), status=401):
    """What the uri loop of collect_pqc_bigip_facts.yml registers: one result per endpoint."""
    return [{"item": {"name": ep}, "status": status if ep in refused else 200, "json": reply if ep not in refused else
             {"code": status, "message": "Authorization failed"}} for ep, reply in raw.items()]


@pytest.mark.parametrize("status", [401, 403, 404, 503])
def test_bigip_an_endpoint_the_account_may_not_read_makes_the_collection_incomplete(status):
    base = _collectors()
    raw = base._bigip_raw("bigip_legacy")
    whole = base.plugin.pqc_api_replies(_bigip_results(raw), "json")
    _whole(_render_lines(base.lines_for(whole, "bigip"), "bigip"))
    replies = base.plugin.pqc_api_replies(_bigip_results(raw, refused=("sys/file/ssl-cert",), status=status), "json")
    lines = base.lines_for(replies, "bigip")
    assert lines[-1] == "end:ok"
    _refused(_render_lines(lines, "bigip"), "missing_cmd|GET /mgmt/tm/sys/file/ssl-cert")


def test_panos_the_version_read_is_optional_by_default_and_the_site_can_make_it_decisive():
    """`show system info` gives collector_info only; every row comes from `show config running`."""
    base = _collectors()
    raw = base._panos_raw("panos_legacy")
    _whole(_render_lines(base.lines_for(raw, "panos"), "panos"))
    raw["show system info"] = None
    lines = base.lines_for(raw, "panos")
    out = _render_lines(lines, "panos")
    _whole(out)
    assert "missing_cmd|show system info" in out["system_info"]["collector_notes"]
    _refused(_render_lines(lines, "panos", pqc_optional_commands={"panos": []}), "missing_cmd|show system info")
    # the configuration refused (403 from the XML API): no end:ok, nothing evaluated
    raw = base._panos_raw("panos_legacy")
    raw["show config running"] = None
    out = _render_lines(base.lines_for(raw, "panos"), "panos")
    assert out["system_info"]["collector_ok"] is False and not _playbook_accepts(out)


def test_endpoint_a_missing_ssh_tool_for_a_listed_ssh_port_makes_the_collection_incomplete():
    """need ssh ssh-keyscan ssh-keygen failed for the port in pqc_endpoint_ssh_port: the TLS ports
    were read, the SSH port was not."""
    base = _collectors()
    captured = [l for l in (HERE / "captured" / "endpoint_rhel9.txt").read_text().splitlines() if not l.startswith("#")]
    tls_only = [l for l in captured if not l.startswith(("kex|", "sshcfg|", "sshkey|", "not_read|"))]
    _whole(_render_lines(base.lines_for(tls_only, "endpoint"), "endpoint"))
    raw = list(tls_only)
    raw.insert(raw.index("end:ok"), "missing_cmd|ssh-keyscan")
    _refused(_render_lines(base.lines_for(raw, "endpoint"), "endpoint"), "missing_cmd|ssh-keyscan")


def test_imports_a_missing_command_line_makes_the_collection_incomplete():
    """The CBOM and snapshot importers emit no missing_cmd themselves; their lines run through the
    same mapper, so a missing_cmd line among them (injected here into the real importer output of
    the fixture documents) must decide there too."""
    base = _collectors()
    cbom = _cbom_module()
    doc = json.loads((HERE / "fixtures" / "cbom_other_tool.json").read_text())
    imp = json.loads(json.dumps(cbom.pqc_cbom_import(doc, "fixture-host.example.net", "2026-12-07", 30)))
    app = {"pqc_required_sections": ["certificates", "tls_listeners"]}     # an application's CBOM: no SSH
    _whole(_render_lines(imp["lines"], "cbom", pqc_imported_rows=imp["rows"], **app))
    lines = list(imp["lines"])
    lines.insert(lines.index("end:ok"), "missing_cmd|cbom-reader")
    _refused(_render_lines(lines, "cbom", pqc_imported_rows=imp["rows"], **app), "missing_cmd|cbom-reader")

    report = json.loads((HERE / "fixtures" / "pqc_ansible_snapshot.json").read_text())
    snap = json.loads(json.dumps(cbom.pqc_snapshot_import(report, "2026-12-07", 30)))
    lines = list(base.lines_for(snap["lines"], "linux"))
    _whole(_render_lines(lines, "pqc_ansible_snapshot"))
    lines.insert(lines.index("end:ok"), "missing_cmd|find")
    _refused(_render_lines(lines, "pqc_ansible_snapshot"), "missing_cmd|find")


def test_the_aap_reader_keeps_its_contract_for_the_commands_it_files_as_unreadable_rows():
    """aap: openssl and timeout are in the default pqc_optional_commands because without them
    _parse_aap files every planned port as an `unreadable` row (the policy fails it). Another
    command passed through on that platform still decides."""
    base = _collectors()
    plan = {"lines": [], "endpoints": [{"host": "aap.example.com", "roles": {"443": "gateway"}}]}
    reader = base.lines_for(["missing_cmd|openssl", "end:skipped"], "endpoint")
    lines = base.lines_for({"plan": plan, "reads": [{"host": "aap.example.com", "lines": reader}],
                            "ssh_client": _ssh_client()}, "aap")
    stated = list(lines)
    stated.insert(stated.index("end:unreachable"), "tls|gateway:aap.example.com:80|plaintext|none")
    stated[stated.index("end:unreachable")] = "end:ok"
    out = _render_lines(stated, "aap")
    assert out["system_info"]["collector_ok"] is True and "missing_cmd|openssl" in out["system_info"]["collector_notes"]
    assert [r for r in out["pqc"]["crypto_inventory"] if r["algorithm"] == "unreadable"]
    stated.insert(stated.index("end:ok"), "missing_cmd|getent")
    _refused(_render_lines(stated, "aap"), "missing_cmd|getent")


@pytest.mark.parametrize("platform", ["linux", "windows", "ios", "bigip", "panos", "endpoint", "aap", "cbom",
                                      "pqc_ansible_snapshot"])
def test_a_command_outside_the_optional_list_decides_on_every_platform(platform):
    """The rule itself, on every platform the playbook accepts: a missing_cmd for a command not in
    that platform's pqc_optional_commands makes the collection incomplete."""
    _refused(_render(lambda lines: _before_end(lines, "missing_cmd|some-command"), pqc_platform_resolved=platform),
             "missing_cmd|some-command")
    # truncation, an unparsable host key, a missing end:ok: incomplete everywhere, as before
    for line in ("truncated|cert_store", r"sshkey|C:\ProgramData\ssh\ssh_host_rsa_key.pub|unparsable|"):
        out = _render(lambda lines, line=line: _before_end(lines, line), pqc_platform_resolved=platform)
        assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    out = _render(lambda lines: lines.remove("end:ok"), pqc_platform_resolved=platform)
    assert out["system_info"]["collector_ok"] is False and not _playbook_accepts(out)


@pytest.mark.parametrize("platform", ["endpoint", "windows"])
def test_an_unprobed_listener_is_incomplete_on_every_platform(platform):
    out = _render(lambda lines: _before_end(lines, "tls_unprobed|8443|unknown"), pqc_platform_resolved=platform)
    assert out["system_info"]["collector_incomplete"] == ["tls_unprobed|8443|unknown"]
    assert out["pqc"]["crypto_inventory"] == [] and not _playbook_accepts(out)


def test_an_rsa_key_transport_listener_is_named_rsa_not_unprobed():
    """A handshake below TLS 1.3 whose suite has no key-exchange part has no group: the key was
    established with RSA, and the suite line proves it. Without a suite that says so the line
    stays tls_unprobed and the collection stays incomplete."""
    lf = _plugin().pqc_collector_lines
    out = list(lf(["tls_unprobed|9443|TLSv1.2", "tlssuite|9443|TLSv1.2|AES256-GCM-SHA384", "end:ok"], "linux"))
    assert "tls|9443|RSA|TLSv1.2|no" in out and not any(l.startswith("tls_unprobed") for l in out)
    for suite_line in ("tlssuite|9443|TLSv1.2|ECDHE-RSA-AES256-GCM-SHA384", "tlssuite|9443|TLSv1.3|TLS_AES_256_GCM_SHA384",
                       "tlssuite|9444|TLSv1.2|AES256-GCM-SHA384", "tlssuite|9443|unknown|AES256-SHA"):
        proto = suite_line.split("|")[2] if suite_line.split("|")[1] == "9443" else "TLSv1.2"
        kept = list(lf(["tls_unprobed|9443|" + proto, suite_line, "end:ok"], "linux"))
        assert "tls_unprobed|9443|" + proto in kept and not any(l.startswith("tls|9443|") for l in kept), suite_line
    rendered = _render(lambda lines: _before_end(lines, *out[:-1]))
    assert rendered["system_info"]["collector_ok"] is True
    assert {"asset": "fixture-host.example.net:tls:9443", "algorithm": "RSA"}.items() <= next(
        r for r in rendered["pqc"]["crypto_inventory"] if r["asset"].endswith(":tls:9443") and r["usage"] == "key_establishment").items()


def test_the_aap_reader_files_an_unprobed_port_as_unreadable_like_any_port_it_did_not_read():
    """The control-plane collector keeps its own contract: every planned port ends as a row, and
    one the endpoint reader could not read is `unreadable` beside a not_read note."""
    plan = {"lines": [], "endpoints": [{"host": "aap.example.com", "roles": {"443": "gateway"}}]}
    reads = [{"host": "aap.example.com", "lines": ["info|platform|endpoint", "tls_unprobed|443|unknown",
                                                   "tls13|tls:443|unknown", "end:ok"]}]
    lines = list(_plugin().pqc_collector_lines({"plan": plan, "reads": reads, "ssh_client": _ssh_client()}, "aap"))
    assert "tls|gateway:aap.example.com:443|unreadable|unknown" in lines
    assert any(l.startswith("not_read|endpoint|tls:gateway:aap.example.com:443|") for l in lines)
    assert not any(l.startswith(("tls_unprobed", "unparsed|")) for l in lines)


# ── attestations the policy reads must reach it ──

def test_cswp39_attestations_are_forwarded_to_the_policy_input():
    """cswp39_crypto_agility.rego reads input.pqc.cswp39; the mapper copied only four blocks."""
    block = {"develops_cryptographic_implementations": False, "self_manages_cloud_cryptography": True,
             "practices": {"3.2": True, "3.4.1-a": True}}
    out = _render(pqc_attestations={"profile": "general", "agility": {"algorithms_replaceable": True}, "cswp39": block})
    assert out["pqc"]["cswp39"] == block and out["pqc"]["agility"] == {"algorithms_replaceable": True}
    # never invented: absent stays absent
    assert "cswp39" not in _render(pqc_attestations={"profile": "general"})["pqc"]


@pytest.mark.parametrize("stated", ["yes", ["3.2"], None, True])
def test_a_cswp39_declaration_that_is_not_an_object_reaches_the_policy_and_is_reported(stated, tmp_path):
    """Dropped, a malformed declaration would read as "not declared"; forwarded, the policy's own input
    contract reports it. Evaluated with OPA against the pinned library."""
    out = _render(pqc_attestations={"profile": "general", "cswp39": stated})
    assert "cswp39" in out["pqc"] and out["pqc"]["cswp39"] == stated
    report = _collectors()._evaluate(out, tmp_path)["crypto_agility_cswp39"]
    assert "NIST CSWP 39 Input Contract: input.pqc.cswp39 must be an object" in report["violations"]
    assert report["compliant"] is False
    # the well-formed declaration does not get that finding
    good = _render(pqc_attestations={"profile": "general", "cswp39": {"practices": {"3.2": True}}})
    assert "NIST CSWP 39 Input Contract: input.pqc.cswp39 must be an object" not in \
        _collectors()._evaluate(good, tmp_path)["crypto_agility_cswp39"]["violations"]


def test_the_attestation_example_states_every_block_the_mapper_forwards():
    example = yaml.safe_load((ROOT / "ansible" / "vars" / "pqc_attestations.yml.example").read_text())["pqc_attestations"]
    mapper = (TASKS / "pqc_build_opa_input.yml").read_text()
    forwarded = re.search(r"for k in \[([^\]]+)\]", mapper).group(1).replace("'", "").replace(" ", "").split(",")
    assert forwarded == ["inventory", "agility", "federal", "nss", "cswp39"]
    assert all(isinstance(example.get(k), dict) for k in forwarded)
    assert set(example["cswp39"]) == {"develops_cryptographic_implementations", "self_manages_cloud_cryptography", "practices"}


def test_the_survey_profile_reaches_the_policy_input():
    """The profile comes from pqc_profile (the survey) or the attestation, in that order: asserted on
    the rendered input the policy reads, not on the mapper's text."""
    assert _render(pqc_profile="federal", pqc_attestations={})["pqc"]["profile"] == "federal"
    assert _render(pqc_profile="nss", pqc_attestations={"profile": "nss"})["pqc"]["profile"] == "nss"
    assert _render(pqc_attestations={"profile": "general"})["pqc"]["profile"] == "general"
    assert _render(pqc_profile="general", pqc_attestations={"profile": "federal"})["pqc"]["profile"] == "general"
    assert _render(pqc_profile="", pqc_attestations={"profile": "nss"})["pqc"]["profile"] == "nss"
    assert "profile" not in _render(pqc_attestations={})["pqc"]
    assert "profile" not in _render(pqc_profile="", pqc_attestations={})["pqc"]


def _profile_gate_passes(**site):
    """The playbook's own profile assertion, rendered as Ansible would: its task vars, then each `that`."""
    tasks = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]
    gate = next(t for t in tasks if t.get("name") == "Require the assessment profile (general, federal or nss)")
    ctx = dict(site)
    for key, expr in gate["vars"].items():
        ctx[key] = template(expr, ctx)
    return all(str(template("{{ (" + c + ") | bool }}", ctx)).lower() == "true" for c in gate["ansible.builtin.assert"]["that"])


@pytest.mark.parametrize("site, accepted", [
    ({"pqc_profile": "federal", "pqc_attestations": {"profile": "nss"}}, False),     # stated twice, differently
    ({"pqc_profile": "general", "pqc_attestations": {"profile": "federal"}}, False),
    ({"pqc_profile": "nss", "pqc_attestations": {"profile": "nss"}}, True),          # stated twice, the same
    ({"pqc_profile": "federal"}, True),                                              # the survey only
    ({"pqc_profile": "federal", "pqc_attestations": {}}, True),
    ({"pqc_attestations": {"profile": "general"}}, True),                            # the attestation only
    ({"pqc_profile": "", "pqc_attestations": {"profile": "nss"}}, True),             # an empty survey answer
    ({}, False),                                                                     # neither
    ({"pqc_profile": "", "pqc_attestations": {}}, False),
    ({"pqc_profile": "fedramp"}, False),                                             # not a profile
    ({"pqc_attestations": {"profile": "strict"}}, False),
])
def test_the_playbook_refuses_a_profile_that_is_missing_invalid_or_stated_twice_differently(site, accepted):
    assert _profile_gate_passes(**site) is accepted



# ── authorized_keys: a file that was not read is not a file that holds no key ──

AK_USERS = {
    "alice": "key",        # read, holds an ED25519 key
    "bob": "nokey",        # read, holds only a comment: ssh-keygen exits 255
    "carol": "denied",     # the read as carol fails (a link to a file only root can read)
    "dave": "slow",        # the read as dave times out
    "erin": "norun",       # read, and ssh-keygen could not be started as erin
    "frank": "multi",      # read, holds an ED25519 key, two RSA 2048 keys and a comment: every type and size
    "gina": "big",         # 1 MiB + 1 byte: the cap is on the read, not on a stat before it
    "hal": "exact",        # exactly 1 MiB, a key at the end: read whole, not too large
}


def _authorized_keys_block():
    shell = yaml.safe_load((TASKS / "collect_pqc_crypto_facts.yml").read_text())[0]["shell"]
    start = shell.index("# ── SSH keys authorised to log in")
    return shell[start:shell.index("# ── NSS certificate databases")]


def _run_authorized_keys_block(tmp_path, getent=True, runuser=True):
    """The collector's own authorized_keys block, run by bash with the commands that need root or a
    real user (getent, runuser, timeout) replaced by functions; ssh-keygen is the real one."""
    import shutil
    import subprocess
    if not shutil.which("ssh-keygen") or not shutil.which("bash"):
        pytest.skip("needs bash and ssh-keygen")
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(key)], check=True)
    rsa = []
    for n in (1, 2):
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "", "-f", str(tmp_path / ("r%d" % n))], check=True)
        rsa.append((tmp_path / ("r%d.pub" % n)).read_text())
    passwd = []
    for user, kind in AK_USERS.items():
        home = tmp_path / "home" / user
        (home / ".ssh").mkdir(parents=True)
        body = key.with_suffix(".pub").read_text() if kind != "nokey" else "# no key here\n"
        if kind == "multi":
            body = "# keys for frank\n" + body + rsa[0] + 'from="192.0.2.0/24" ' + rsa[1]
        if kind in ("big", "exact"):
            pad = 1048576 - len(body) - 1 + (1 if kind == "big" else 0)
            body = "#" + "x" * (pad - 1) + "\n" + body
        (home / ".ssh" / "authorized_keys").write_text(body)
        passwd.append("%s:x:1000:1000::%s:/bin/bash" % (user, home))
    stubs = "\n".join([
        "nm() { printf '%s' \"$1\"; }",
        "st=''",
        ("getent() { printf '%s\\n' " + " ".join("'%s'" % p for p in passwd) + "; }") if getent else "",
        ("runuser() { local u=$2; shift 3; case \"$u:$1\" in carol:head) return 1 ;; erin:ssh-keygen) return 126 ;; esac; \"$@\"; }"
         if runuser else ""),
        "timeout() { [ \"$1\" = -k ] && shift 2; shift; case \"$*\" in *'-u dave -- head'*) return 124 ;; esac; \"$@\"; }",
    ])
    script = stubs + "\n" + _authorized_keys_block()
    if not getent:
        script = script.replace("command -v getent >/dev/null 2>&1", "false")
    if not runuser:
        script = script.replace("if ! command -v runuser >/dev/null 2>&1; then", "if true; then")
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    return res.stdout.splitlines()


def test_the_collector_tells_a_file_it_could_not_read_from_a_file_with_no_key(tmp_path):
    lines = _run_authorized_keys_block(tmp_path)
    ak = {u: str(tmp_path / "home" / u / ".ssh" / "authorized_keys") for u in AK_USERS}
    assert "sshkey|%s|ED25519|256" % ak["alice"] in lines
    # several keys in one file: one line per distinct type and size, as with ssh-keygen -lf <file>
    assert sorted(l for l in lines if ak["frank"] in l) == ["sshkey|%s|ED25519|256" % ak["frank"],
                                                            "sshkey|%s|RSA|2048" % ak["frank"]]
    assert "sshkey|%s|unparsable|" % ak["bob"] in lines
    assert "not_read|authorized_keys|%s|it could not be read as its user, exit 1" % ak["carol"] in lines
    assert "not_read|authorized_keys|%s|reading it as its user timed out after 10 s" % ak["dave"] in lines
    assert "not_read|authorized_keys|%s|ssh-keygen did not run as its user, exit 126" % ak["erin"] in lines
    assert "not_read|authorized_keys|%s|too_large" % ak["gina"] in lines
    assert not [l for l in lines if l.startswith("sshkey|") and ak["gina"] in l]
    assert "sshkey|%s|ED25519|256" % ak["hal"] in lines                # 1 MiB exactly: read whole
    # none of the three that were not read is reported as a file with no key
    assert not [l for l in lines if l.startswith("sshkey|") and any(ak[u] in l for u in ("carol", "dave", "erin", "gina"))]
    # through the mapper: the file with no key is a note, each file not read makes the collection incomplete
    out = _render(lambda fixture: _before_end(fixture, *lines))
    assert out["system_info"]["collector_incomplete"] == [l for l in lines if l.startswith("not_read|authorized_keys|")]
    assert out["pqc"]["crypto_inventory"] == [] and not _playbook_accepts(out)
    out = _render(lambda fixture: _before_end(fixture, *[l for l in lines if not l.startswith("not_read|")]))
    assert out["system_info"]["collector_ok"] is True
    assert "unparsable|sshkey|%s" % ak["bob"] in out["system_info"]["collector_notes"]


def test_without_runuser_no_authorized_keys_file_is_read_as_root(tmp_path):
    lines = _run_authorized_keys_block(tmp_path, runuser=False)
    assert lines and all(l.startswith("not_read|authorized_keys|") and
                         l.endswith("|runuser is not installed, and the file is never read as root") for l in lines)
    assert len(lines) == len(AK_USERS)


def test_the_collector_checks_no_size_before_the_read():
    """Static: no stat of the file before reading it (time of check, time of use); the cap is head -c."""
    block = _authorized_keys_block()
    code = "\n".join(l for l in block.splitlines() if not l.lstrip().startswith("#"))
    assert not re.search(r"\bstat\b", code) and "head -c 1048577" in code and 'cat -- "$f"' not in block


def test_without_getent_the_authorized_keys_are_a_missing_command(tmp_path):
    lines = _run_authorized_keys_block(tmp_path, getent=False)
    assert lines == ["missing_cmd|getent"]
    out = _render(lambda fixture: _before_end(fixture, *lines))
    assert out["system_info"]["collector_incomplete"] == ["missing_cmd|getent"]


@pytest.mark.parametrize("why", ["too_large", "it could not be read as its user, exit 1",
                                 "reading it as its user timed out after 10 s", "ssh-keygen timed out after 10 s",
                                 "ssh-keygen did not run as its user, exit 126",
                                 "runuser is not installed, and the file is never read as root"])
def test_an_authorized_keys_file_that_was_not_read_makes_the_collection_incomplete(why):
    line = "not_read|authorized_keys|/home/bob/.ssh/authorized_keys|" + why
    out = _render(lambda lines: _before_end(lines, line))
    assert out["system_info"]["collector_incomplete"] == [line]
    assert out["pqc"]["crypto_inventory"] == [] and not _playbook_accepts(out)
    # a site that does not require the SSH key section is told, not refused
    out = _render(lambda lines: _before_end(lines, line), pqc_required_sections=["certificates", "ssh_kex", "tls_listeners"])
    assert out["system_info"]["collector_ok"] is True and line in out["system_info"]["collector_notes"]


@pytest.mark.parametrize("line", [
    "not_read|keystore|/opt/app/store.p12|no certificate can be read without the store password",
    "not_read|nss|/etc/pki/nssdb|certutil is not installed"])
def test_a_store_that_was_not_read_is_incomplete_unless_the_site_accepts_it(line):
    """A key store or NSS database that was not read (password needed, tool missing) is evidence not
    read. A site that knowingly supplies no passwords accepts it, by kind or by store."""
    out = _render(lambda lines: _before_end(lines, line))
    assert out["system_info"]["collector_incomplete"] == [line] and not _playbook_accepts(out)
    kind, what = line.split("|")[1:3]
    for accepted in ([kind], [kind + "|" + what]):
        out = _render(lambda lines: _before_end(lines, line), pqc_accepted_gaps={"linux": accepted})
        assert out["system_info"]["collector_ok"] is True and line in out["system_info"]["collector_notes"]
    out = _render(lambda lines: _before_end(lines, line), pqc_accepted_gaps={"linux": [kind + "|/elsewhere"]})
    assert out["system_info"]["collector_ok"] is False
    # the store belongs to the certificates section: a site that does not require it is told, not refused
    out = _render(lambda lines: _before_end(lines, line), pqc_required_sections=["ssh_host_keys", "ssh_kex", "tls_listeners"])
    assert out["system_info"]["collector_ok"] is True


# ── endpoint reader: a port the operator listed that was not read ──

def _endpoint_ssh_block():
    tasks = yaml.safe_load((TASKS / "collect_pqc_endpoint_facts.yml").read_text())
    shell = next(t["shell"] for t in tasks if "shell" in t)
    start = shell.index("# ── SSH: the algorithm lists the server sends before any authentication")
    return shell[start:shell.index('echo "info|endpoint|')]


def _run_endpoint_ssh(tmp_path, port_open=True, kexinit=True, hostkey=True):
    """The reader's own SSH block, run by bash; open, ssh and ssh-keyscan are functions standing in
    for the network, ssh-keygen is the real one."""
    import shutil
    import subprocess
    if not shutil.which("ssh-keygen") or not shutil.which("bash"):
        pytest.skip("needs bash and ssh-keygen")
    key = tmp_path / "hk"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)], check=True)
    pub = key.with_suffix(".pub").read_text().split()
    kex = ("debug2: peer server KEXINIT proposal\\ndebug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256\\n"
           "debug2: host key algorithms: ssh-ed25519\\ndebug2: ciphers ctos: aes256-gcm@openssh.com\\n"
           "debug2: ciphers stoc: aes256-gcm@openssh.com\\ndebug2: MACs ctos: hmac-sha2-256\\n"
           "debug2: MACs stoc: hmac-sha2-256\\ndebug2: first_kex_follows 0")
    stubs = "\n".join([
        "nm() { printf '%s' \"$1\"; }",
        "need() { return 0; }",
        "PQC_EP_SSH=22; hb=192.0.2.10; reach=0",
        "open() { return %d; }" % (0 if port_open else 1),
        "timeout() { shift; \"$@\"; }",
        "ssh() { printf '%b\\n' \"" + (kex if kexinit else "debug1: Connection closed") + "\"; }",
        "ssh-keyscan() { " + ("printf '192.0.2.10 %s %s\\n' '" + pub[0] + "' '" + pub[1] + "'" if hostkey else "return 1") + "; }",
    ])
    res = subprocess.run(["bash", "-c", stubs + "\n" + _endpoint_ssh_block()], capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    return ["info|platform|endpoint"] + res.stdout.splitlines() + ["end:ok"]


def test_endpoint_ssh_port_read_whole_is_complete(tmp_path):
    lines = _run_endpoint_ssh(tmp_path)
    assert "kex|mlkem768x25519-sha256" in lines and "sshkey|ssh:22:hostkey:ED25519|ED25519|256" in lines
    assert not [l for l in lines if l.startswith("not_read|")]
    _whole(_render_lines(_collectors().lines_for(lines, "endpoint"), "endpoint"))


@pytest.mark.parametrize("case,marker", [
    ({"port_open": False}, "not_read|endpoint|ssh:22|no TCP connection from the execution environment"),
    ({"kexinit": False}, "not_read|endpoint|ssh:22|the port is open and sent no SSH key-exchange message"),
    ({"hostkey": False}, "not_read|endpoint|ssh:22:hostkey|ssh-keyscan returned no host key"),
])
def test_endpoint_ssh_port_not_read_makes_the_collection_incomplete(tmp_path, case, marker):
    lines = _run_endpoint_ssh(tmp_path, **case)
    assert marker in lines
    _refused(_render_lines(_collectors().lines_for(lines, "endpoint"), "endpoint"), marker)


def test_endpoint_tls_port_that_gave_no_connection_makes_the_collection_incomplete():
    """The captured read (captured/endpoint_rhel9.txt): 443, 8443 and 25 answered, the listed 9999 did
    not. end:ok, because a port answered; incomplete, because the operator listed 9999."""
    base = _collectors()
    captured = [l for l in (HERE / "captured" / "endpoint_rhel9.txt").read_text().splitlines() if not l.startswith("#")]
    marker = "not_read|endpoint|tls:9999|no TCP connection from the execution environment"
    assert marker in captured and captured[-1] == "end:ok"
    _refused(_render_lines(base.lines_for(captured, "endpoint"), "endpoint"), marker)
    # a site that does not require the TLS section is told, not refused (the mapper's section rule)
    out = _render_lines(base.lines_for(captured, "endpoint"), "endpoint",
                        pqc_required_sections=["certificates", "ssh_host_keys", "ssh_kex"])
    assert out["system_info"]["collector_ok"] is True and marker in out["system_info"]["collector_notes"]


def test_the_aap_reader_files_a_port_it_did_not_read_as_a_row_not_a_gap():
    """aap re-files the endpoint reader's not_read line beside an `unreadable` row the policy fails;
    there the line is on record in the inventory, so it does not make the collection incomplete."""
    base = _collectors()
    plan = {"lines": [], "endpoints": [{"host": "aap.example.com", "roles": {"443": "gateway", "8443": "controller"}}]}
    reader = ["info|platform|endpoint", "tls|443|X25519|TLSv1.3|refused", "tls13|tls:443|yes",
              "not_read|endpoint|tls:8443|no TCP connection from the execution environment", "end:ok"]
    lines = base.lines_for({"plan": plan, "reads": [{"host": "aap.example.com", "lines": reader}], "ssh_client": _ssh_client()}, "aap")
    out = _render_lines(lines, "aap")
    assert out["system_info"]["collector_ok"] is True
    assert any(n.startswith("not_read|endpoint|tls:controller:aap.example.com:8443|") for n in out["system_info"]["collector_notes"])
    assert [r for r in out["pqc"]["crypto_inventory"] if r["algorithm"] == "unreadable"]


# ── system_info.platform is the collector the playbook chose ──

@pytest.mark.parametrize("platform", ["windows", "ios", "bigip", "panos", "endpoint", "aap", "cbom", "pqc_ansible_snapshot"])
def test_the_stored_platform_is_the_one_the_playbook_chose_not_linux_by_default(platform):
    """The endpoint reader stops before its info|platform line when openssl is missing; an import
    that is refused may carry none. The evidence must still name the collector that ran."""
    out = _render_lines(["missing_cmd|openssl", "end:skipped"], platform)
    assert out["system_info"]["platform"] == platform
    assert out["system_info"]["collector_ok"] is False and not _playbook_accepts(out)


def test_without_a_playbook_choice_the_platform_is_what_the_parser_wrote_else_linux():
    def parser_line(lines):
        lines.insert(0, "info|platform|windows")
    assert _render(parser_line)["system_info"]["platform"] == "windows"
    assert _render()["system_info"]["platform"] == "linux"          # the Linux collector writes no info|platform


# ── pqc_optional_commands: only a list of names silences, and only on its platform ──

def _optional_gate_passes(value):
    tasks = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]
    gate = next(t for t in tasks if t.get("name", "").startswith("Refuse a pqc_optional_commands"))
    ctx = {"pqc_optional_commands": value}
    return all(str(template("{{ (" + c + ") | bool }}", ctx)).lower() == "true" for c in gate["ansible.builtin.assert"]["that"])


@pytest.mark.parametrize("value, accepted", [
    ({"ios": ["show crypto ikev2 proposal", "show crypto isakmp policy"]}, True),
    ({"panos": []}, True),
    ({}, True),
    ({"linux": "openssl"}, False),                 # a string: would be searched as text, and 'ss' is in 'openssl'
    ({"ios": {"show ip ssh": True}}, False),
    ({"ios": [["show ip ssh"]]}, False),
    ({"ios": [1]}, False),
    ({"nxos": ["show crypto"]}, False),            # no such platform in this playbook
    (["show crypto ikev2 proposal"], False),
    ("ios: show ip ssh", False),
])
def test_the_playbook_refuses_an_optional_command_list_of_another_shape(value, accepted):
    assert _optional_gate_passes(value) is accepted


def test_a_string_where_the_list_belongs_silences_nothing_in_the_mapper():
    """Membership in a string is a substring test: {linux: 'openssl'} would silence ss. The mapper
    takes only a list of names; anything else silences nothing (the playbook also refuses it)."""
    for value in ({"linux": "openssl"}, {"linux": {"ss": True}}, "linux: ss"):
        out = _render(lambda lines: _before_end(lines, "missing_cmd|ss"), pqc_optional_commands=value)
        assert out["system_info"]["collector_incomplete"] == ["missing_cmd|ss"], value
    out = _render(lambda lines: _before_end(lines, "missing_cmd|ss"), pqc_optional_commands={"linux": ["openssl"]})
    assert out["system_info"]["collector_incomplete"] == ["missing_cmd|ss"]
    # a site list does not remove the other platforms' defaults, and replaces its own platform's
    base = _collectors()
    raw = base._panos_raw("panos_legacy")
    raw["show system info"] = None
    lines = base.lines_for(raw, "panos")
    _whole(_render_lines(lines, "panos", pqc_optional_commands={"ios": ["show ip ssh"]}))


# ── a section of a parser or collector that threw: what it reads was not read ──

def test_bigip_a_reply_the_parser_cannot_read_makes_the_collection_incomplete():
    """Client-SSL profiles whose certKeyChain is not a list: the TLS section throws, the other
    sections are read, the block still ends in end:ok."""
    base = _collectors()
    raw = base._bigip_raw("bigip_legacy")
    for profile in raw["ltm/profile/client-ssl"]["items"]:
        if "certKeyChain" in profile:
            profile["certKeyChain"] = 5
    lines = base.lines_for(raw, "bigip")
    assert "section_error|bigip_tls|TypeError" in lines and lines[-1] == "end:ok"
    _refused(_render_lines(lines, "bigip"), "section_error|bigip_tls|TypeError")


def test_panos_a_section_that_throws_makes_the_collection_incomplete(monkeypatch):
    """The parser's own wrapper with one section made to throw (no XML shape in the fixtures does):
    the others are read and the block ends in end:ok."""
    base = _collectors()

    def broken(cfg, scopes, out):
        raise ValueError("unexpected shape")
    broken.__name__ = "_panos_ike"
    sections = tuple(broken if s.__name__ == "_panos_ike" else s for s in base.plugin._PANOS_SECTIONS)
    monkeypatch.setattr(base.plugin, "_PANOS_SECTIONS", sections)
    lines = base.lines_for(base._panos_raw("panos_legacy"), "panos")
    assert "section_error|panos_ike|ValueError" in lines and lines[-1] == "end:ok"
    _refused(_render_lines(lines, "panos"), "section_error|panos_ike|ValueError")


def test_windows_an_openssh_read_that_threw_makes_the_collection_incomplete():
    """collect_pqc_windows_facts.yml prints section_error|openssh when the OpenSSH block throws; it
    does not end in end:partial for that, so without this rule the SSH class would be silently gone."""
    base = _collectors()
    raw = [l for l in base._windows_raw("windows_legacy") if not l.startswith(("kex|", "sshcfg|", "sshkey|"))]
    raw.insert(raw.index("end:ok"), "section_error|openssh")
    lines = base.lines_for(raw, "windows")
    assert lines[-1] == "end:ok"
    _refused(_render_lines(lines, "windows"), "section_error|openssh")


@pytest.mark.parametrize("marker, sections, incomplete", [
    ("not_read|endpoint|ssh:22:hostkey|ssh-keyscan returned no host key", ["certificates", "ssh_host_keys", "tls_listeners"], True),
    ("not_read|endpoint|ssh:22:hostkey|ssh-keyscan returned no host key", ["certificates", "ssh_kex", "tls_listeners"], False),
    ("not_read|endpoint|ssh:22|the port is open and sent no SSH key-exchange message", ["certificates", "ssh_kex"], True),
    ("not_read|endpoint|ssh:22|the port is open and sent no SSH key-exchange message", ["certificates", "ssh_host_keys"], True),
    ("not_read|endpoint|ssh:22|the port is open and sent no SSH key-exchange message", ["certificates", "tls_listeners"], False),
    ("not_read|endpoint|tls:9999|no TCP connection from the execution environment", ["tls_listeners"], True),
    ("not_read|endpoint|tls:9999|no TCP connection from the execution environment", ["ssh_kex", "ssh_host_keys"], False),
])
def test_an_endpoint_port_not_read_counts_against_the_section_it_reads(marker, sections, incomplete):
    """The host key scan belongs to ssh_host_keys, the key-exchange message to ssh_kex (and a port
    not read at all to both), a TLS port to tls_listeners."""
    out = _render(lambda lines: _before_end(lines, marker), pqc_platform_resolved="endpoint", pqc_required_sections=sections)
    assert (out["system_info"]["collector_incomplete"] == [marker]) is incomplete
    assert marker in out["system_info"]["collector_notes"]


# ── evidence a collector says it did not read: incomplete unless the site accepts it (pqc_accepted_gaps) ──

@pytest.mark.parametrize("reply, marker", [
    ("ltm/cipher/group", "not_read|cipher group|/Common/cg-pqc|"),
    ("ltm/cipher/rule", "not_read|cipher rule|/Common/cr-pqc|"),
])
def test_bigip_a_cipher_group_or_rule_not_in_the_reply_makes_the_collection_incomplete(reply, marker):
    base = _collectors()
    raw = base._bigip_raw("bigip_pqc")
    _whole(_render_lines(base.lines_for(raw, "bigip"), "bigip"))
    raw[reply]["items"] = []
    lines = base.lines_for(raw, "bigip")
    line = next(l for l in lines if l.startswith(marker))
    assert lines[-1] == "end:ok"
    _refused(_render_lines(lines, "bigip"), line)
    kind = marker.split("|")[1]
    assert _render_lines(lines, "bigip", pqc_accepted_gaps={"bigip": [kind]})["system_info"]["collector_ok"] is True


def _aap(ssh_client="captured", api_status=200):
    """The control-plane reader with one planned host read; the API read of instances answers api_status."""
    base = _collectors()
    api = base._aap_api()
    for r in api:
        if r["item"]["key"] == "controller_instances":
            r["status"] = api_status
    plan = base._aap_plan(api)
    reads = [base._aap_read(e["host"], e["ports"]) for e in plan["endpoints"]]
    client = _ssh_client() if ssh_client == "captured" else ssh_client
    return base.lines_for({"plan": plan, "reads": reads, "ssh_client": client}, "aap")


# the API fixture holds one gateway service node with no address; the test site accepts that record
AAP_FIXTURE_GAP = ["unparsed|aap"]


def test_aap_a_record_the_reader_drops_is_incomplete():
    lines = _aap()
    line = "unparsed|aap|gateway service node|no address or service_cluster"
    assert line in lines
    _refused(_render_lines(lines, "aap"), line)
    _whole(_render_lines(lines, "aap", pqc_accepted_gaps={"aap": AAP_FIXTURE_GAP}))


def test_aap_a_read_that_did_not_happen_makes_the_collection_incomplete():
    lines = _aap(ssh_client=None)                                     # ssh -G did not run
    line = next(l for l in lines if l.startswith("not_read|aap|ssh_client|"))
    _refused(_render_lines(lines, "aap", pqc_accepted_gaps={"aap": AAP_FIXTURE_GAP}), line)
    accepted = {"aap": AAP_FIXTURE_GAP + ["aap|ssh_client"]}
    assert _render_lines(lines, "aap", pqc_accepted_gaps=accepted)["system_info"]["collector_ok"] is True
    lines = _aap(api_status=401)                                      # an API read the token was refused
    line = next(l for l in lines if l.startswith("not_read|aap|api controller_instances|"))
    _refused(_render_lines(lines, "aap", pqc_accepted_gaps={"aap": AAP_FIXTURE_GAP}), line)


def test_aap_mesh_listeners_the_site_chose_not_to_read_are_a_gap_it_must_accept():
    base = _collectors()
    plan = base._aap_plan(read_mesh=False)
    reads = [base._aap_read(e["host"], e["ports"]) for e in plan["endpoints"]]
    lines = base.lines_for({"plan": plan, "reads": reads, "ssh_client": _ssh_client()}, "aap")
    line = next(l for l in lines if l.startswith("not_read|aap|mesh|"))
    _refused(_render_lines(lines, "aap", pqc_accepted_gaps={"aap": AAP_FIXTURE_GAP}), line)
    assert _render_lines(lines, "aap", pqc_accepted_gaps={"aap": AAP_FIXTURE_GAP + ["aap|mesh"]})["system_info"]["collector_ok"] is True


def test_aap_a_credential_whose_key_is_read_on_the_managed_node_is_a_note():
    """Not a read that failed: the API returns the key encrypted, and the Linux collector reads its
    algorithm from authorized_keys where it is used (read_elsewhere)."""
    out = _render_lines(_aap(), "aap", pqc_accepted_gaps={"aap": AAP_FIXTURE_GAP})
    assert [n for n in out["system_info"]["collector_notes"] if n.startswith("read_elsewhere|aap|credential:")]
    assert out["system_info"]["collector_ok"] is True


@pytest.mark.parametrize("line", [
    "untrusted_path|sshd",
    "not_read|rdp_listener|Win32_TSGeneralSetting|the listener setting could not be read",
    "not_read|winrm_listener|WSMan:\\localhost\\Listener|the listener configuration could not be read",
])
def test_windows_a_listener_or_sshd_not_read_makes_the_collection_incomplete(line):
    base = _collectors()
    raw = base._windows_raw("windows_legacy")
    raw.insert(raw.index("end:ok"), line)
    lines = base.lines_for(raw, "windows")
    assert line in lines and lines[-1] == "end:ok"
    _refused(_render_lines(lines, "windows"), line)
    kind = "untrusted_path" if line.startswith("untrusted_path") else line.split("|")[1]
    assert _render_lines(lines, "windows", pqc_accepted_gaps={"windows": [kind]})["system_info"]["collector_ok"] is True


@pytest.mark.parametrize("line", ["info|rdp_listener|disabled", "info|winrm_listener|service not running"])
def test_windows_a_listener_that_is_positively_absent_is_complete(line):
    base = _collectors()
    raw = base._windows_raw("windows_legacy")
    raw.insert(raw.index("end:ok"), line)
    _whole(_render_lines(base.lines_for(raw, "windows"), "windows"))


def test_the_windows_collector_says_not_read_unless_a_positive_check_says_absent():
    """Static: the RDP and WinRM catch blocks print not_read, except after the registry (RDP off) or the
    service state (WinRM stopped) says there is no listener."""
    text = (TASKS / "collect_pqc_windows_facts.yml").read_text()
    assert "info|rdp_listener|not read" not in text and "info|winrm_listener|not read" not in text
    assert "fDenyTSConnections" in text and "if ($deny -eq 1) { $out.Add('info|rdp_listener|disabled') }" in text
    assert "not_read|rdp_listener|Win32_TSGeneralSetting|" in text
    assert "$svc.Status -ne 'Running') { $out.Add('info|winrm_listener|service not running') }" in text
    assert "not_read|winrm_listener|" in text


def _accepted_gate_passes(value):
    tasks = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]
    gate = next(t for t in tasks if t.get("name", "").startswith("Refuse a pqc_accepted_gaps"))
    return all(str(template("{{ (" + c + ") | bool }}", {"pqc_accepted_gaps": value})).lower() == "true"
               for c in gate["ansible.builtin.assert"]["that"])


@pytest.mark.parametrize("value, accepted", [
    ({"linux": ["keystore", "nss|/etc/pki/nssdb"]}, True),
    ({}, True),
    ({"linux": "keystore"}, False),                # a string: would be searched as text
    ({"linux": {"keystore": True}}, False),
    ({"linux": [["keystore"]]}, False),
    ({"solaris": ["keystore"]}, False),
    (["keystore"], False),
])
def test_the_playbook_refuses_an_accepted_gap_list_of_another_shape(value, accepted):
    assert _accepted_gate_passes(value) is accepted


def test_the_default_accepts_no_gap_and_a_string_accepts_nothing():
    line = "not_read|keystore|/opt/app/store.p12|no certificate can be read without the store password"
    for value in (None, {"linux": "keystore|/opt/app/store.p12 keystore"}, "keystore"):
        extra = {} if value is None else {"pqc_accepted_gaps": value}
        out = _render(lambda lines: _before_end(lines, line), **extra)
        assert out["system_info"]["collector_incomplete"] == [line], value


# ── a CBOM section counts as read only from an asset of that section's own kind ──

def _cbom_rows(*rows):
    return [dict(zip(("asset", "algorithm", "usage", "protocol"), r)) for r in rows]


@pytest.mark.parametrize("rows, missing", [
    # rows that share a protocol with a section but are not its evidence
    (_cbom_rows(("h:ssh:hostkey_algorithms", "ssh-ed25519", "signature", "ssh"),
                ("h:ssh_client:hostkey_algorithms", "rsa-sha2-512", "signature", "ssh"),
                ("h:/home/bob/.ssh/authorized_keys", "ED25519", "signature", "ssh"),
                ("h:ssh_client:kex", "curve25519-sha256", "key_establishment", "ssh"),
                ("h:/etc/pki/tls/certs/a.pem", "SHA-256", "hashing", "x509")),
     ["certificates", "ssh_host_keys", "ssh_kex", "tls_listeners"]),
    # each section's own evidence
    (_cbom_rows(("h:/etc/ssh/ssh_host_ed25519_key.pub", "ED25519", "signature", "ssh"),
                ("h:sshd", "mlkem768x25519-sha256", "key_establishment", "ssh"),
                ("h:/etc/pki/tls/certs/a.pem", "RSA-2048", "signature", "x509"),
                ("h:tls:443", "X25519MLKEM768", "key_establishment", "tls")), []),
    (_cbom_rows(("h:ssh:22:hostkey:RSA", "RSA-3072", "signature", "ssh"), ("h:ssh:kex", "curve25519-sha256", "key_establishment", "ssh"),
                ("h:C:\\ProgramData\\ssh\\ssh_host_rsa_key.pub", "RSA-2048", "signature", "ssh"),
                ("h:https:suite:tls13-aes256-gcm-sha384", "AES256-GCM", "symmetric", "tls")), ["certificates"]),
    (_cbom_rows(("h:ssh:mgmt:hostkey", "ECDSA-P384", "signature", "ssh"), ("h:ssh:hostkey", "RSA-2048", "signature", "ssh")),
     ["certificates", "ssh_kex", "tls_listeners"]),
])
def test_a_cbom_section_is_read_only_from_an_asset_of_its_own_kind(rows, missing):
    out = _render_lines(["info|platform|cbom", "end:ok"], "cbom", pqc_imported_rows=rows)
    assert [g.split("|")[2] for g in out["system_info"]["collector_incomplete"]] == missing


# ── an input entry a parser dropped (unparsed, malformed) makes the collection incomplete ──

def test_panos_an_element_the_parser_does_not_read_makes_the_collection_incomplete():
    base = _collectors()
    raw = base._panos_raw("panos_legacy")
    _whole(_render_lines(base.lines_for(raw, "panos"), "panos"))
    cfg = raw["show config running"]
    assert "</ike-crypto-profiles>" in cfg
    raw["show config running"] = cfg.replace("<dh-group>", "<future-option>yes</future-option><dh-group>", 1)
    lines = base.lines_for(raw, "panos")
    line = next(l for l in lines if l.startswith("unparsed|") and "future-option" in l)
    _refused(_render_lines(lines, "panos"), line)
    where = line.split("|")[1]
    assert _render_lines(lines, "panos", pqc_accepted_gaps={"panos": ["unparsed|" + where]})["system_info"]["collector_ok"] is True


def test_ios_a_key_pair_whose_type_is_not_read_makes_the_collection_incomplete():
    base = _collectors()
    raw = base._ios_raw("ios_legacy")
    raw["show crypto key mypubkey all"] = raw["show crypto key mypubkey all"].replace("Key type: RSA KEYS", "Key type: XMSS KEYS", 1)
    lines = base.lines_for(raw, "ios")
    line = next(l for l in lines if l.startswith("unparsed|show crypto key mypubkey all|"))
    _refused(_render_lines(lines, "ios"), line)


@pytest.mark.parametrize("change, marker", [
    (lambda r: r.update(tls13_probes=r["tls13_probes"] + [{"port": "https", "handshake_ok": True}]), "malformed|tls13_probes"),
    (lambda r: r.update(ssh_host_keys=r["ssh_host_keys"] + ["not a mapping"]), "malformed|ssh_host_keys"),
    (lambda r: r.update(tls_services=r["tls_services"] + [{"port": None}]), "malformed|tls_services"),
    (lambda r: r.update(sshd_crypto_lines=["Ciphers +aes128-cbc"] + r["sshd_crypto_lines"]), "unparsed|sshd|Ciphers"),
])
def test_snapshot_an_entry_the_import_dropped_makes_the_collection_incomplete(change, marker):
    import copy
    base = _collectors()
    cbom = _cbom_module()
    report = json.loads((HERE / "captured" / "pqc_ansible_crypto_report_rhel10.json").read_text())
    report = report.get("pqc_crypto_report", report)
    lines = base.lines_for(cbom.pqc_snapshot_import(copy.deepcopy(report), "2026-12-07", 30)["lines"], "linux")
    _whole(_render_lines(lines, "pqc_ansible_snapshot"))
    broken = copy.deepcopy(report)
    change(broken)
    lines = base.lines_for(json.loads(json.dumps(cbom.pqc_snapshot_import(broken, "2026-12-07", 30)))["lines"], "linux")
    assert marker in lines
    _refused(_render_lines(lines, "pqc_ansible_snapshot"), marker)


def test_a_name_emitted_as_printed_is_a_row_and_a_note_not_a_gap():
    """unrenamed: the parser had no rename for a name and emitted the row as printed (the policy reports
    it as unrecognised). Nothing was dropped, so it is a note: the BIG-IP fixture's DEFAULT keyword."""
    base = _collectors()
    lines = base.lines_for(base._bigip_raw("bigip_legacy"), "bigip")
    note = next(l for l in lines if l.startswith("unrenamed|ltm profile client-ssl ciphers|DEFAULT|"))
    assert "alg|clientssl:/Common/clientssl-legacy|symmetric|DEFAULT|tls" in lines
    out = _render_lines(lines, "bigip")
    _whole(out)
    assert note in out["system_info"]["collector_notes"]


def test_a_process_run_as_the_user_reaches_no_collector_descriptor_and_cannot_hang_it(tmp_path):
    """The authorized_keys block run by bash with the real `timeout`, `head`, `cat` and `ssh-keygen`,
    and a `runuser` that is a program (so descriptors are inherited across exec as on a host). As
    lena it tries to write to fd 3 (the collector output channel) and to every other descriptor up
    to 9, which the test opens on the output as leaked privileged descriptors: nothing reaches the
    output. As ivan it leaves a background child holding its stdout open: the root-side timeout ends
    the read and the file is not_read, the block does not wait for the child."""
    import shutil
    import subprocess
    import time
    real_timeout = shutil.which("timeout") or shutil.which("gtimeout")
    if not (real_timeout and shutil.which("ssh-keygen") and shutil.which("bash")):
        pytest.skip("needs bash, GNU timeout and ssh-keygen")
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)], check=True)
    passwd = []
    for user in ("lena", "ivan"):
        home = tmp_path / "home" / user
        (home / ".ssh").mkdir(parents=True)
        (home / ".ssh" / "authorized_keys").write_text(key.with_suffix(".pub").read_text())
        passwd.append("%s:x:1000:1000::%s:/bin/bash" % (user, home))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "timeout").symlink_to(real_timeout)
    runuser = bindir / "runuser"
    runuser.write_text("""#!/bin/bash
u=$2; shift 3
for fd in 3 4 5 6 7 8 9 10 11 12 20 63 100; do eval "echo LEAK-fd$fd-$u >&$fd" 2>/dev/null; done
if [ "$u" = ivan ] && [ "$1" = head ]; then (sleep 20 &); fi
exec "$@"
""")
    runuser.chmod(0o755)
    script = "\n".join([
        "exec 3>&1 4>&1 5>&1 6>&1 7>&1 8>&1 9>&1 10>&1 11>&1 12>&1 20>&1 63>&1 100>&1",   # the channel and leaked fds
        "nm() { printf '%s' \"$1\"; }", "st=''",
        "getent() { printf '%s\\n' " + " ".join("'%s'" % p for p in passwd) + "; }",
        _authorized_keys_block()])
    env = dict(__import__("os").environ, PATH=str(bindir) + ":" + __import__("os").environ["PATH"])
    started = time.monotonic()
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, env=env)
    elapsed = time.monotonic() - started
    lines = res.stdout.splitlines()
    assert not [l for l in lines if "LEAK" in l], lines
    lena = str(tmp_path / "home" / "lena" / ".ssh" / "authorized_keys")
    ivan = str(tmp_path / "home" / "ivan" / ".ssh" / "authorized_keys")
    assert "sshkey|%s|ED25519|256" % lena in lines
    assert "not_read|authorized_keys|%s|reading it as its user timed out after 10 s" % ivan in lines
    assert elapsed < 19, "the block waited for the user process (%.1f s)" % elapsed


def test_every_command_run_as_a_user_closes_the_collector_descriptors():
    """Static, every PQC collector: each runuser / su / sudo -u command runs in a subshell that first
    closes every descriptor above 2 (nofds), under timeout -k, and never reads or writes a root file
    directly (its stdin and stdout are pipes or /dev/null)."""
    seen = 0
    for path in sorted(TASKS.glob("collect_pqc_*.yml")):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            code = line.split("#", 1)[0]
            if not re.search(r"\b(runuser -u|sudo -u|su -c|su -s)\b", code):
                continue
            seen += 1
            where = "%s:%d %s" % (path.name, n, line.strip())
            assert re.search(r"\(\s*nofds;\s*timeout -k 2 \d+ runuser -u", code), where
            run = code[code.index("( nofds"):]
            run = run[:run.index(")") + 1]
            assert not re.search(r'[<>]\s*"\$(akt|kout)"', run), where + ": a root file on a user command"
    assert seen == 2


@pytest.mark.parametrize("line", ["crypto_policy|LEGACY", "fips|0", "openssl|1.0.2k", "mlkem_available|no",
                                  "info|platform|linux"])
def test_a_line_the_collector_prints_once_that_appears_twice_makes_the_collection_incomplete(line):
    """Defence in depth: a second crypto_policy (or fips, openssl, mlkem_available, platform) line is
    not "the last one wins"; something wrote into the output, and nothing is evaluated."""
    def add(lines):
        if line.startswith("info|platform") and not any(l.startswith("info|platform|") for l in lines):
            _before_end(lines, line)
        _before_end(lines, line)
    out = _render(add)
    key = line.rsplit("|", 1)[0] if line.startswith("info|") else line.split("|")[0]
    assert [g for g in out["system_info"]["collector_incomplete"] if g.startswith("duplicate|%s|" % key)]
    assert out["pqc"]["crypto_inventory"] == [] and not _playbook_accepts(out)
    assert "host" not in out["pqc"]


def test_the_fixture_prints_each_singleton_once():
    out = _render()
    assert out["system_info"]["collector_ok"] is True
    assert not [g for g in out["system_info"]["collector_incomplete"] if g.startswith("duplicate|")]


def _run_hostile_users(tmp_path, behaviours, budget=None, tmpdir=None):
    """The authorized_keys block with the real `timeout`, `head`, `cat` and `ssh-keygen` and a
    `runuser` PROGRAM that, as each user, does what that user makes it do (a process run as a user is
    fully controlled by that user). Returns (output lines, seconds, {user: authorized_keys path})."""
    import os
    import shutil
    import subprocess
    import time
    real_timeout = shutil.which("timeout") or shutil.which("gtimeout")
    if not (real_timeout and shutil.which("ssh-keygen") and shutil.which("bash") and shutil.which("yes")):
        pytest.skip("needs bash, GNU timeout, yes and ssh-keygen")
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)], check=True)
    passwd, paths = [], {}
    for user in behaviours:
        home = tmp_path / "home" / user
        (home / ".ssh").mkdir(parents=True)
        paths[user] = home / ".ssh" / "authorized_keys"
        paths[user].write_text(key.with_suffix(".pub").read_text())
        passwd.append("%s:x:1000:1000::%s:/bin/bash" % (user, home))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "timeout").symlink_to(real_timeout)
    body = "#!/bin/bash\nu=$2; shift 3\nstage=$1\ncase \"$u:$stage\" in\n" + "\n".join(
        "  %s) %s ;;" % (pattern, action) for pattern, action in behaviours.values() if pattern) + "\nesac\nexec \"$@\"\n"
    (bindir / "runuser").write_text(body)
    (bindir / "runuser").chmod(0o755)
    script = "\n".join(["exec 3>&1", "nm() { printf '%s' \"$1\"; }", "st=''",
                        "getent() { printf '%s\\n' " + " ".join("'%s'" % p for p in passwd) + "; }",
                        _authorized_keys_block()])
    env = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"])
    if budget is not None:
        env["PQC_AK_BUDGET"] = str(budget)
    if tmpdir is not None:
        env["TMPDIR"] = str(tmpdir)
    started = time.monotonic()
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=180, env=env)
    return res.stdout.splitlines(), time.monotonic() - started, {u: str(p) for u, p in paths.items()}


def test_a_hostile_user_process_makes_only_its_own_file_not_read_and_root_bounds_it(tmp_path):
    behaviours = {
        "flora": ("flora:head", "exec yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),          # floods the read
        "dora": ("dora:head", "while :; do printf a; sleep 1; done"),                   # drips
        "terry": ("terry:head", "trap '' TERM; exec sleep 60"),                         # ignores TERM
        "sten": ("sten:ssh-keygen", "exec yes '256 SHA256:x (ED25519)'"),                # floods ssh-keygen output
        "nils": ("nils:ssh-keygen", "exec 1>&-; exec sleep 60"),                        # closes stdout, hangs
        "ann": ("", ""),                                                               # an honest user after them
    }
    lines, seconds, ak = _run_hostile_users(tmp_path, behaviours)
    assert "not_read|authorized_keys|%s|too_large" % ak["flora"] in lines
    assert "not_read|authorized_keys|%s|reading it as its user timed out after 10 s" % ak["dora"] in lines
    assert "not_read|authorized_keys|%s|reading it as its user timed out after 10 s" % ak["terry"] in lines
    assert "not_read|authorized_keys|%s|ssh-keygen printed more than 4 MiB" % ak["sten"] in lines
    assert "not_read|authorized_keys|%s|ssh-keygen timed out after 10 s" % ak["nils"] in lines
    assert "sshkey|%s|ED25519|256" % ak["ann"] in lines                   # nothing spilled onto the next user
    assert not [l for l in lines if l.startswith("sshkey|") and "ann" not in l]
    assert seconds < 60, "root did not bound the user processes (%.1f s)" % seconds
    assert not [l for l in lines if l.startswith("not_read|authorized_keys|users|")]


def test_the_block_stops_at_its_time_budget_and_says_so(tmp_path):
    behaviours = {"slow": ("slow:head", "sleep 2; exec \"$@\""), "next": ("", "")}
    lines, _, ak = _run_hostile_users(tmp_path, behaviours, budget=1)
    assert "sshkey|%s|ED25519|256" % ak["slow"] in lines
    assert [l for l in lines if l.startswith("truncated|authorized_keys_time|")]
    assert not [l for l in lines if ak["next"] in l]


def test_the_users_looked_at_are_held_to_the_users_listed():
    """Static: the block compares the passwd entries it looked at with the entries listed, and the list
    is held in a variable (no descriptor while a user process runs)."""
    block = _authorized_keys_block()
    code = "\n".join(l for l in block.splitlines() if not l.lstrip().startswith("#"))
    assert "pwl=$(getent passwd)" in code and "< <(getent passwd)" not in code
    assert 'not_read|authorized_keys|users|$np of $nl passwd entries were looked at' in code


def test_the_ssh_keygen_output_is_parsed_with_bounded_lines_and_entries(tmp_path):
    """What ssh-keygen prints is user-controlled: a 4 MiB single line, many long lines, more distinct
    key types and sizes than the cap. Root parses it in one bounded pass; each case makes only that
    file not_read (or, for long lines that hold no key under the line limit, a file with no key)."""
    long_line = "head -c 4000000 /dev/zero | tr '\\0' a; exit 0"
    many_long = "yes \"$(head -c 4000 /dev/zero | tr '\\0' b)\" | head -n 900; exit 0"
    over_cap = "i=0; while [ $i -lt 100 ]; do i=$((i+1)); echo \"$i SHA256:x c (ED25519)\"; done; exit 0"
    at_cap = "i=0; while [ $i -lt 64 ]; do i=$((i+1)); echo \"$i SHA256:x c (ED25519)\"; done; exit 0"
    behaviours = {
        "lina": ("lina:ssh-keygen", long_line),
        "manny": ("manny:ssh-keygen", many_long),
        "cap": ("cap:ssh-keygen", over_cap),
        "atcap": ("atcap:ssh-keygen", at_cap),
        "ok": ("", ""),
    }
    lines, seconds, ak = _run_hostile_users(tmp_path, behaviours)
    assert "not_read|authorized_keys|%s|ssh-keygen printed a line over 4096 bytes" % ak["lina"] in lines
    assert "sshkey|%s|unparsable|" % ak["manny"] in lines            # 4000-byte lines, none a key
    assert "not_read|authorized_keys|%s|more than 64 distinct key types and sizes" % ak["cap"] in lines
    assert len([l for l in lines if l.startswith("sshkey|%s|ED25519|" % ak["atcap"])]) == 64
    assert "sshkey|%s|ED25519|256" % ak["ok"] in lines
    assert seconds < 30, "%.1f s" % seconds


def _run_pemcerts(tmp_path, pem_text):
    """The collector's own certline and pemcerts functions, run by bash on the given PEM text."""
    import shutil
    import subprocess
    real_timeout = shutil.which("timeout") or shutil.which("gtimeout")
    if not (real_timeout and shutil.which("openssl") and shutil.which("bash")):
        pytest.skip("needs bash, GNU timeout and openssl")
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    if not (bindir / "timeout").exists():
        (bindir / "timeout").symlink_to(real_timeout)
    shell = yaml.safe_load((TASKS / "collect_pqc_crypto_facts.yml").read_text())[0]["shell"]
    funcs = shell[shell.index("certline() {"):shell.index("# p12 <file> <password>:")]
    src = tmp_path / "in.pem"
    src.write_text(pem_text)
    script = "nm() { printf '%s' \"$1\"; }\n" + funcs + '\npemcerts "store.p12" <"%s"\n' % src
    env = dict(__import__("os").environ, PATH=str(bindir) + ":" + __import__("os").environ["PATH"])
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120, env=env)
    return res.stdout.splitlines()


def _pem(tmp_path):
    import subprocess
    out = tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(tmp_path / "k.pem"), "-out", str(out), "-subj", "/CN=fixture", "-days", "1"],
                   check=True, capture_output=True)
    return out.read_text()


def test_key_store_text_is_split_with_bounded_lines_certificates_and_count(tmp_path):
    pem = _pem(tmp_path)
    lines = _run_pemcerts(tmp_path, pem + pem)
    assert [l.split("|")[1] for l in lines if l.startswith("cert|")] == ["store.p12#1", "store.p12#2"]
    assert all("|id-ecPublicKey|256|" in l for l in lines if l.startswith("cert|"))
    # a line over 4096 bytes, and a certificate over 64 KiB: malformed, nothing else read
    assert _run_pemcerts(tmp_path, "x" * 5000 + "\n" + pem) == ["malformed|keystore_entry|store.p12"]
    body = pem.splitlines()
    big = "\n".join([body[0]] + ["A" * 64] * 1100 + body[1:]) + "\n"
    assert _run_pemcerts(tmp_path, big) == ["malformed|keystore_entry|store.p12"]
    # more than 100 certificates: the first 100 and truncated
    lines = _run_pemcerts(tmp_path, pem * 101)
    assert len([l for l in lines if l.startswith("cert|")]) == 100 and lines[-1] == "truncated|keystore_entries"
    # a single 8 MiB line ends at once, without a line-by-line shell loop
    import time
    started = time.monotonic()
    assert _run_pemcerts(tmp_path, "B" * 8 * 1024 * 1024) == ["malformed|keystore_entry|store.p12"]
    assert time.monotonic() - started < 20



def test_no_temporary_file_outlives_its_authorized_keys_file_on_any_path(tmp_path):
    """Every return of the per-file work (a timeout, an ssh-keygen status, a read that failed) leaves
    no temporary file behind."""
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    behaviours = {
        "slowkey": ("slowkey:ssh-keygen", "exec sleep 60"),           # ssh-keygen times out
        "badkey": ("badkey:ssh-keygen", "exit 1"),                    # ssh-keygen exits 1
        "badread": ("badread:head", "exit 1"),                        # the read fails
        "flood": ("flood:head", "exec yes AAAAAAAAAAAAAAAA"),         # too_large
        "fine": ("", ""),
    }
    lines, _, ak = _run_hostile_users(tmp_path, behaviours, tmpdir=tmpdir)
    assert "not_read|authorized_keys|%s|ssh-keygen timed out after 10 s" % ak["slowkey"] in lines
    assert "not_read|authorized_keys|%s|ssh-keygen did not run as its user, exit 1" % ak["badkey"] in lines
    assert "not_read|authorized_keys|%s|it could not be read as its user, exit 1" % ak["badread"] in lines
    assert "not_read|authorized_keys|%s|too_large" % ak["flood"] in lines
    assert "sshkey|%s|ED25519|256" % ak["fine"] in lines
    assert list(tmpdir.iterdir()) == []


def _run_nss_listing(tmp_path, listing_cmd):
    """The collector's NSS block on one database directory, with a certutil that runs listing_cmd."""
    import os
    import shutil
    import subprocess
    real_timeout = shutil.which("timeout") or shutil.which("gtimeout")
    if not (real_timeout and shutil.which("bash")):
        pytest.skip("needs bash and GNU timeout")
    db = tmp_path / "nssdb"
    db.mkdir()
    (db / "cert9.db").write_text("")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "timeout").symlink_to(real_timeout)
    (bindir / "certutil").write_text("#!/bin/bash\n" + listing_cmd + "\n")
    (bindir / "certutil").chmod(0o755)
    shell = yaml.safe_load((TASKS / "collect_pqc_crypto_facts.yml").read_text())[0]["shell"]
    block = shell[shell.index("# ── NSS certificate databases"):shell.index("# ── Java and PKCS#12 key stores")]
    script = "export LC_ALL=C\nnm() { printf '%s' \"$1\"; }\n" + block
    env = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"], PQC_NSS_DB_DIRS=str(db))
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120, env=env)
    return [l for l in res.stdout.splitlines() if str(db) in l]


@pytest.mark.parametrize("listing, expected", [
    ("head -c 2097152 /dev/zero | tr '\\0' x", "the listing is over 1 MiB"),      # well over the cap
    ("head -c 1048576 /dev/zero | tr '\\0' x", "the listing is over 1 MiB"),      # exactly at the cap
    ("head -c 1048577 /dev/zero | tr '\\0' x; exit 0", "the listing is over 1 MiB"),
    ("echo 'Certificate Nickname    Trust Attributes'; echo '    SSL,S/MIME,JAR/XPI'; exit 1", "certutil could not list the database"),
])
def test_an_nss_listing_at_or_over_its_cap_is_not_read_never_shortened(tmp_path, listing, expected):
    lines = _run_nss_listing(tmp_path, listing)
    assert len(lines) == 1 and lines[0].startswith("not_read|nss|") and lines[0].endswith("|" + expected), lines


def test_an_nss_listing_under_the_cap_is_read(tmp_path):
    lines = _run_nss_listing(tmp_path, "echo 'Certificate Nickname    Trust Attributes'; echo '    SSL,S/MIME,JAR/XPI'; exit 0")
    assert lines == []                                              # an empty database: no line, no gap
