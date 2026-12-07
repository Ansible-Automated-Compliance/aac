"""Missing evidence never reaches the STIG policy as a passing value.

Where the passing answer is "nothing found" (an empty list of offenders, an
"..._ok: true"), `stig_linux_build_opa_input.yml` sends the key only when the
collector showed the source was read. A task that timed out or failed leaves its
raw text empty; the key must then be absent (the Linux STIG modules report an
absent key as Open / evidence missing), never an empty list or `true`.

Renders the mapper with Ansible's own templating, the way render_stig_mapper.py
does: no hosts, no OPA. The same statement against the policies themselves
(empty evidence passes no control in any of the four modules) is
check_no_pass_without_evidence.py, which needs `opa` and the policy library.
"""
import json
import pathlib
import sys

import pytest
import yaml
from ansible.utils.unsafe_proxy import wrap_var

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
from _ansible_render import render_set_fact  # noqa: E402

MAPPER = ROOT / "ansible" / "tasks" / "stig_linux_build_opa_input.yml"
BASE = {"opa_hostname": "fixture-host", "inventory_hostname": "fixture-host"}

# every key whose passing answer is "nothing found", as a path into opa_input
GATED = [
    ("local_accounts_with_empty_passwords",), ("duplicate_uids",), ("duplicate_gids",),
    ("invalid_group_references",), ("wireless_interfaces",), ("promiscuous_interfaces",),
    ("unsigned_packages",), ("crypto_policy_overrides",), ("yum_repos",), ("filesystem_mounts",),
    ("selinux",),
    ("file_permissions", "unowned_files"), ("file_permissions", "ungrouped_files"),
    ("file_permissions", "insecure_home_dirs"), ("file_permissions", "system_commands_ok"),
    ("file_permissions", "library_files_ok"), ("file_permissions", "library_dirs_owned_root"),
    ("file_permissions", "undocumented_suid_files"), ("file_permissions", "world_writable_files"),
    ("network_config", "ipv4_forwarding"), ("network_config", "wireless_disabled"),
    ("certificates", "expired_certs"), ("openssl_config", "legacy_override"),
]


def _build():
    tasks = yaml.safe_load(MAPPER.read_text())
    return next(t for t in tasks if "set_fact" in t and "opa_input" in t["set_fact"])


def _render(mutate=None, **extra):
    data = json.loads((HERE / "fixture_linux_collected.json").read_text())
    if mutate:
        mutate(data)
    return render_set_fact(_build(), {**BASE, **extra, "facts_data": wrap_var(data)})["opa_input"]


def _has(out, path):
    node = out
    for part in path:
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return True


def _get(out, path):
    node = out
    for part in path:
        node = node[part]
    return node


def test_a_collected_clean_host_sends_every_key_with_its_clean_value():
    out = _render(stig_documented_suid_files=["/usr/bin/sudo", "/usr/bin/passwd"])
    for path in GATED:
        assert _has(out, path), f"{'.'.join(path)} was collected and must be sent"
    for path in [p for p in GATED if p[-1].endswith(("_files", "_uids", "_gids", "_passwords", "_references",
                                                    "_interfaces", "_packages", "_overrides", "_dirs", "_certs"))]:
        assert _get(out, path) == [], path
    fp = out["file_permissions"]
    assert fp["system_commands_ok"] is True and fp["library_files_ok"] is True and fp["library_dirs_owned_root"] is True
    assert out["network_config"]["ipv4_forwarding"] is False and out["network_config"]["wireless_disabled"] is True
    assert out["selinux"] == {"status": "enforcing", "policy": "targeted"}
    assert [r["id"] for r in out["yum_repos"]] and all(r["gpgcheck"] is True for r in out["yum_repos"])
    assert len(out["filesystem_mounts"]) == 2


def test_no_evidence_at_all_sends_none_of_the_keys():
    """Every supplement task timed out or failed: each raw text is empty."""
    def mut(data):
        data["ansible_facts"] = {"hostname": "fixture-host"}
        data["custom_facts"] = {"stig_raw": {k: "" for k in data["custom_facts"]["stig_raw"]}}

    out = _render(mut)
    sent = [".".join(p) for p in GATED if _has(out, p)]
    assert sent == [], f"sent without evidence: {sent}"


# one source lost → exactly the keys read from it are absent, the others stay
@pytest.mark.parametrize("raw, lost", [
    ("perms_raw", [("file_permissions", k) for k in ("unowned_files", "ungrouped_files", "insecure_home_dirs",
                                                      "system_commands_ok", "library_files_ok",
                                                      "library_dirs_owned_root")]),
    ("accounts_raw", [("local_accounts_with_empty_passwords",), ("duplicate_uids",), ("duplicate_gids",),
                      ("invalid_group_references",)]),
    ("system_raw", [("wireless_interfaces",), ("promiscuous_interfaces",), ("network_config", "wireless_disabled")]),
    ("unsigned_raw", [("unsigned_packages",)]),
    ("repos_raw", [("yum_repos",)]),
    ("crypto_raw", [("crypto_policy_overrides",), ("openssl_config", "legacy_override")]),
    ("certs_raw", [("certificates", "expired_certs")]),
    ("sysctl_raw", [("network_config", "ipv4_forwarding")]),
])
def test_a_timed_out_source_sends_none_of_its_keys(raw, lost):
    def mut(data):
        data["custom_facts"]["stig_raw"][raw] = ""  # what a timeout / failed task leaves

    out = _render(mut)
    for path in GATED:
        assert _has(out, path) == (path not in lost), ".".join(path)


def test_a_section_the_collector_could_not_read_is_absent_the_rest_of_the_block_is_kept():
    def mut(data):
        sr = data["custom_facts"]["stig_raw"]
        sr["accounts_raw"] = "=== duplicate_uid ===\n=== duplicate_gid ===\n=== invalid_group ==="  # /etc/shadow unreadable
        sr["system_raw"] = "fips:1\nwireless_read:yes"  # `ip` absent: no promisc sentinel
        sr["perms_raw"] = sr["perms_raw"].replace("=== unowned ===\n", "")

    out = _render(mut)
    assert "local_accounts_with_empty_passwords" not in out and out["duplicate_uids"] == []
    assert "promiscuous_interfaces" not in out and out["wireless_interfaces"] == []
    assert "unowned_files" not in out["file_permissions"] and out["file_permissions"]["ungrouped_files"] == []


def test_findings_are_still_sent():
    def mut(data):
        sr = data["custom_facts"]["stig_raw"]
        sr["accounts_raw"] = "=== empty_password ===\nbob\n=== duplicate_uid ===\n1001\n=== duplicate_gid ===\n=== invalid_group ===\ncarol:4242"
        sr["system_raw"] += "\nwireless:wlan0\npromisc:eth1"
        sr["unsigned_raw"] = "unsigned_read:yes\nunsigned:rogue-pkg\nunsigned:other.pkg"
        sr["perms_raw"] = sr["perms_raw"].replace("=== unowned ===", "=== unowned ===\n/opt/orphan").replace(
            "=== cmd_group_or_world_writable ===", "=== cmd_group_or_world_writable ===\n/usr/local/bin/tool")
        sr["certs_raw"] = "dod_root_ca:no\nexpired:/etc/pki/ca-trust/source/anchors/old.pem\nopenssl_system_policy:no"

    out = _render(mut)
    assert out["local_accounts_with_empty_passwords"] == ["bob"] and out["duplicate_uids"] == ["1001"]
    assert out["invalid_group_references"] == ["carol:4242"]
    assert out["wireless_interfaces"] == ["wlan0"] and out["promiscuous_interfaces"] == ["eth1"]
    assert out["network_config"]["wireless_disabled"] is False
    assert out["unsigned_packages"] == ["rogue-pkg", "other.pkg"]
    assert out["file_permissions"]["unowned_files"] == ["/opt/orphan"]
    assert out["file_permissions"]["system_commands_ok"] is False
    assert out["certificates"]["expired_certs"] == ["/etc/pki/ca-trust/source/anchors/old.pem"]
    # both SUID files are undocumented until the site lists them
    assert out["file_permissions"]["undocumented_suid_files"] == ["/usr/bin/sudo", "/usr/bin/passwd"]


def test_the_old_unsigned_format_without_a_sentinel_is_not_collected():
    """Before the sentinel an empty text meant both "none unsigned" and "rpm never answered"."""
    def mut(data):
        data["custom_facts"]["stig_raw"]["unsigned_raw"] = ""

    assert "unsigned_packages" not in _render(mut)


@pytest.mark.parametrize("flag", [True, None, "missing"])
def test_an_incomplete_sweep_with_nothing_left_to_report_is_not_collected(flag):
    """Timed out, never ran, or over the cap with every listed path documented."""
    def mut(data):
        cf = data["custom_facts"]
        for name in ("suid_sgid", "world_writable"):
            if flag == "missing":
                cf.pop(name + "_truncated")
            else:
                cf[name + "_truncated"] = flag
        cf["world_writable_files"] = []

    out = _render(mut, stig_documented_suid_files=["/usr/bin/sudo", "/usr/bin/passwd"])
    assert "undocumented_suid_files" not in out["file_permissions"]
    assert "world_writable_files" not in out["file_permissions"]


def test_an_incomplete_sweep_that_still_names_files_is_a_finding():
    def mut(data):
        cf = data["custom_facts"]
        cf["suid_sgid_truncated"] = True
        cf["world_writable_truncated"] = True
        cf["world_writable_files"] = ["/srv/drop"]

    out = _render(mut)
    assert out["file_permissions"]["undocumented_suid_files"] == ["/usr/bin/sudo", "/usr/bin/passwd"]
    assert out["file_permissions"]["world_writable_files"] == ["/srv/drop"]


def test_selinux_and_mounts_need_the_ansible_fact():
    def mut(data):
        data["ansible_facts"]["selinux"] = {"status": "disabled"}
        data["ansible_facts"]["mounts"] = []

    out = _render(mut)
    # a disabled SELinux states its status; the policy type is unknown and is not sent as ""
    assert out["selinux"] == {"status": "disabled"}
    assert "filesystem_mounts" not in out
