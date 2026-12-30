"""The Windows Server 2022 collector sends what the policy library's manifest asks for.

`fixtures/windows_server_2022_collector_manifest.json` is a copy of
benchmarks/cis/windows_server_2022_modular/data/collector_manifest.json at
library commit 34a26439: this suite runs without the policies/ submodule. When
the submodule is checked out, its own manifest is tested as well.

The playbook's parsing and input tasks are rendered with replies written by
hand (made-up hosts). The PowerShell is only read as text here: no test runs or
parses it.
"""
import base64
import json
from pathlib import Path

import pytest
import yaml
from _ansible_render import render_set_fact, template, when_true

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = ROOT / "ansible/playbooks/cis_windows_server_2022_assessment.yml"
TASKS = {t["name"]: t for t in yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]}
REGISTRY = TASKS["Collect registry values (HKLM and every loaded user profile)"]["ansible.windows.win_powershell"]
HOST = next(t for n, t in TASKS.items() if n.startswith("Collect the state of the host"))["ansible.windows.win_powershell"]
SNAPSHOT = ROOT / "tests/fixtures/windows_server_2022_collector_manifest.json"
PINNED = ROOT / "policies/benchmarks/cis/windows_server_2022_modular/data/collector_manifest.json"
MANIFESTS = [json.loads(p.read_text())["collector_manifest"] for p in (SNAPSHOT, PINNED) if p.exists()]
CURRENT = MANIFESTS[0]

# Every list of the manifest, and how the collector serves it. A new list in
# the library fails the test until the collector reads it.
SERVED = {
    "registry": "each pair is looked up",
    "registry_users": "each pair is looked up in every loaded profile",
    "windows_features": "each name is given a state",
    "audit_policy_guids": "auditpol /backup returns every subcategory",
    "secedit_system_access": "secedit /export returns the whole section",
    "secedit_kerberos_policy": "secedit /export returns the whole section",
    "privilege_rights": "secedit /export returns the whole section",
}
SID = "S-1-5-21-1000000001-1000000002-1000000003-1001"


def _reply(**facts):
    return {"output": [json.dumps(facts)]}


def _payload(manifest=CURRENT, **replies):
    ctx = {
        "_cis_manifest": manifest,
        "registry_raw": _reply(registry={}, registry_users={}, not_read=[]),
        "host_raw": _reply(system_info={"domain_role": "member"}, not_read=[]),
        "features_raw": {"features": [{"name": "DNS", "install_state": "Available"}]},
        "audit_policy_raw": {"rc": 0, "stdout": "{}"},
        "secedit_raw": {"rc": 0, "stdout": "{}"},
    }
    ctx.update(replies)
    for name in ("Parse collected data", "Name the state of each Windows feature the policy reads",
                 "Gather the facts about the system", "Build OPA input payload"):
        ctx.update(render_set_fact(TASKS[name], ctx, "ansible.builtin.set_fact"))
    return ctx["opa_input"]


@pytest.mark.parametrize("manifest", MANIFESTS)
def test_every_list_of_the_manifest_is_served(manifest):
    assert {k for k, v in manifest.items() if isinstance(v, list)} <= set(SERVED)


@pytest.mark.parametrize("manifest", MANIFESTS)
def test_every_registry_pair_reaches_the_script(manifest):
    sent = template(REGISTRY["parameters"], {"_cis_manifest": manifest})
    assert sent == {"Machine": manifest["registry"], "User": manifest["registry_users"]}
    assert all(path.startswith("HKLM\\") and name for path, name in manifest["registry"])


@pytest.mark.parametrize("manifest", MANIFESTS)
def test_every_fact_of_the_contract_is_sent_for_a_domain_controller(manifest):
    host = {
        "system_info": {"domain_role": "domain_controller"}, "device_guard": {"SecurityServicesRunning": []},
        "tpm": {"present": False}, "volumes": [{"name": "C:"}], "firmware": {"mode": "UEFI"},
        "accounts": [{"name": "a"}], "directory_service": {"max_conn_idle_time": None},
        "krbtgt": {"password_age_days": 12.31}, "not_read": [],
    }
    sent = _payload(manifest, host_raw=_reply(**host))
    assert set(manifest["contract"]) <= set(sent)
    for fact in set(host) - {"system_info", "not_read"}:
        assert sent[fact] == host[fact], fact
        assert f"$out.{fact} = " in HOST["script"], fact
    assert "not_read" not in sent
    assert sent["cis_profile"]["role"] == "domain_controller"


def test_no_script_is_longer_than_a_windows_command_line():
    # win_shell passes the script as -encodedcommand <base64 of UTF-16>
    for name, task in TASKS.items():
        if "ansible.windows.win_shell" in task:
            script = template(task["ansible.windows.win_shell"], {"_cis_manifest": CURRENT})
            assert len(base64.b64encode(script.encode("utf-16-le"))) < 32000, name


def test_names_that_differ_only_in_letter_case_both_arrive():
    key = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
    names = [n for k, n in CURRENT["registry"] if k == key and n.lower() == "scremoveoption"]
    assert len(names) == 2
    registry = {key: {n: "1" for n in names}, key.upper(): {}}
    assert _payload(registry_raw=_reply(registry=registry, registry_users={SID: {}}))["registry"] == registry
    script = REGISTRY["script"]
    assert "[System.StringComparer]::Ordinal" in script
    # text, because the module rebuilds a hashtable without regard to case
    assert script.rstrip().endswith("ConvertTo-Json -InputObject $out -Depth 6 -Compress")


def test_a_key_is_empty_only_when_it_was_read_or_shown_not_to_exist():
    script = REGISTRY["script"]
    opened = script.index("$key = $root.OpenSubKey($path)")
    absent = script.index("if (Test-KeyAbsent $root $path) { return $values }")
    assert opened < absent < script.index("throw 'the key could not be opened'")
    # an error drops the key and names it
    assert "catch { [void]$notRead.Add(" in script


def test_a_profile_that_did_not_open_is_still_named():
    script = REGISTRY["script"]
    assert "$hku.GetSubKeyNames()" in script
    assert script.index("$out.registry_users[$sid] = @{}") < script.index("$hku.OpenSubKey($sid)")
    assert _payload(registry_raw=_reply(registry={}, registry_users={SID: {}}))["registry_users"] == {SID: {}}


def test_features_are_matched_in_any_letter_case():
    features = [{"name": "PowerShell-V2", "install_state": "Installed"},
                {"name": "FS-SMB1", "install_state": "Removed"}]
    sent = _payload(features_raw={"features": features})
    assert set(sent["windows_features"]) == set(CURRENT["windows_features"])
    assert sent["windows_features"]["PowerShell-v2"] == "Installed"
    assert sent["windows_features"]["PNRP"] == "Absent"
    assert sent["system_info"]["smb1_feature_removed"] is True


@pytest.mark.parametrize("reply", [{"msg": "no such cmdlet"}, {"features": []}])
def test_a_feature_list_that_was_not_read_names_no_feature_absent(reply):
    sent = _payload(features_raw=reply)
    assert sent["windows_features"] == {}
    assert "smb1_feature_removed" not in sent["system_info"]


@pytest.mark.parametrize("reply", [{"msg": "failed"}, {"output": []}])
def test_scripts_that_failed_leave_their_facts_out(reply):
    ctx = {"registry_raw": reply, "host_raw": reply, "features_raw": {},
           "audit_policy_raw": {"rc": 1, "stdout": ""}, "secedit_raw": {"rc": 1, "stdout": ""}}
    sent = _payload(**ctx)
    assert sent == {
        "cis_profile": {"level": 2, "next_generation": False}, "registry": {}, "registry_users": {},
        "audit_policy": {}, "secedit": {}, "system_info": {}, "windows_features": {}, "attestations": [],
    }


def test_what_could_not_be_read_is_named():
    task = TASKS["Name what could not be read"]
    full = {"_registry_doc": {"not_read": []}, "_host": {"not_read": []}, "features_raw": {"features": [{"name": "DNS"}]}}
    assert not when_true(task, full)
    assert when_true(task, dict(full, _host={"not_read": ["tpm - Access denied"]}))
    assert when_true(task, dict(full, features_raw={}))


def test_facts_only_the_organisation_knows_are_sent_when_stated():
    assert _payload()["system_info"] == {"domain_role": "member", "smb1_feature_removed": True}
    sent = _payload(cis_windows_classification="unclassified", cis_windows_events_written_to_audit_server=True)
    assert sent["system_info"]["classification"] == "unclassified"
    assert sent["system_info"]["events_written_to_audit_server"] is True


def test_kerberos_policy_is_read_from_its_section():
    script = TASKS["Collect account policy, Kerberos policy and user rights (secedit /export)"]["ansible.windows.win_shell"]
    assert "$section -eq 'Kerberos Policy'" in script
    assert "if ($kp.Count -gt 0) { $out.kerberos_policy = $kp }" in script
