"""PQC Readiness: the Windows and Cisco IOS collectors, end to end without a target.

    fixture (what the platform prints)
      -> aac.pqc.pqc_collector_lines   (controller-side parser, renames only)
      -> ansible/tasks/pqc_build_opa_input.yml, rendered by Ansible's templar
      -> OPA, policies/frameworks/federal/pqc   (the decision)

EVERY FIXTURE HERE WAS WRITTEN FROM VENDOR DOCUMENTATION. None was captured
from a device: no real Windows host or Cisco device was available. What these
tests prove is that the parsers turn the documented output formats into rows
the policy classifies; they do not prove the formats match every software
release.

The parser tests need nothing but Python. The mapper tests need ansible-core.
The policy tests also need `opa` and a library checkout whose PQC policy has
the required-profile / tls_1_3_supported contract:

    PQC_POLICY_DIR=<rego library>/frameworks/federal/pqc OPA=<opa binary> \
        python -m pytest tests/pqc_mapper -q -rs

Without them the policy tests are skipped with the reason printed.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIX = HERE / "fixtures"
MAPPER = REPO / "ansible" / "tasks" / "pqc_build_opa_input.yml"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


plugin = _load("pqc_collector_lines", REPO / "collections" / "ansible_collections" / "aac" / "pqc"
               / "plugins" / "filter" / "pqc_collector_lines.py")
lines_for = plugin.pqc_collector_lines


def _ios_raw(name):
    raw = {}
    for cmd in plugin.IOS_COMMANDS:
        f = FIX / name / (cmd.replace(" ", "_") + ".txt")
        raw[cmd] = f.read_text() if f.exists() else None
    return raw


def _windows_raw(name):
    return (FIX / (name + ".txt")).read_text().splitlines()


def _lines(fixture):
    if fixture.startswith("ios"):
        return lines_for(_ios_raw(fixture), "ios")
    return lines_for(_windows_raw(fixture), "windows")


def _algs(lines):
    """{(asset, usage, algorithm)} of the alg| lines."""
    return {tuple(l.split("|")[1:4]) for l in lines if l.startswith("alg|")}


# ── fixtures are labelled ────────────────────────────────────────────────────

def test_every_fixture_says_it_was_written_from_documentation():
    files = [p for p in FIX.rglob("*.txt")]
    assert len(files) == 16
    for p in files:
        first = p.read_text().splitlines()[0]
        assert "WRITTEN FROM" in first and "NOT CAPTURED FROM" in first, p


# ── parser: Cisco IOS / IOS-XE ───────────────────────────────────────────────

def test_ios_ssh_lists_are_filed_under_the_right_usage():
    a = _algs(_lines("ios_legacy"))
    assert ("ssh:kex", "key_establishment", "diffie-hellman-group14-sha1") in a
    assert ("ssh:kex", "key_establishment", "ecdh-sha2-nistp256") in a
    assert ("ssh:hostkey_algorithms", "signature", "rsa-sha2-512") in a
    assert ("ssh:encryption", "symmetric", "aes128-ctr") in a
    assert ("ssh:encryption", "symmetric", "3des-cbc") in a
    assert ("ssh:mac", "hashing", "hmac-sha1") in a
    assert ("ssh:hostkey", "signature", "RSA-2048") in a


def test_ios_key_pairs_carry_type_and_size():
    a = _algs(_lines("ios_legacy"))
    assert ("key:rtr-01.example.net", "signature", "RSA-2048") in a
    assert ("key:ecKey", "signature", "ECDSA-P256") in a


def test_ios_key_size_is_read_from_the_public_key_when_the_type_line_has_none():
    rsa = ("30820122300d06092a864886f70d01010105000382010f003082010a0282010100b35db7c60094fe0d0b9a060dd49a1f51"
           "929815aa233dadb4ac4d6a0b4ff963484eb80003be553ddbe8f98db5b5cceaa04b4163e23d8f18b79a68db69769777f45b"
           "3d251ab7a2f762e0e618888a3411900588010c432fc5b079f161193303d5771180d357a9de972f1dea24ba74fb6a30d42a"
           "c0c3d68dc373e0bbe68b351706ba10660ad5ae20c47e2ed1682cf3e74a05e003ec68edb33c79e38e82a425a12faa5d2459"
           "d50e3b2af499d27ee43736e1c2525e66c9e7bbf9b80ed64faf593e755b9c0a2138bcc40877031325f930afb67f7e8f8a1d"
           "4348c9f3ed0be4051566a1e411f4632074da0001cc2a6330c297b0880291ba4c7deab501c0a15b4cdf923e2f0203010001")
    ec = ("3076301006072a8648ce3d020106052b81040022036200043b625055edc7db249bfd38720dc694096cefd2e5fdf0ffdffd8b"
          "225e4c2d358a4ef831d2ce651b8f19a5c824b3d9092cc9a7e5d08d6471e7edeabd61e758e6da6803b58938bd5a947c5ca5a2"
          "347408ee4e0e06ad079d17f215fa42693050c8e5")
    assert plugin.public_key_token(rsa) == "RSA-2048"
    assert plugin.public_key_token(ec) == "ECDSA-P384"
    assert plugin.public_key_token("3082 [..truncated..]") == ""
    # the older output form: "Key type: RSA KEYS" and the bytes under "Key Data:"
    grouped = " ".join(rsa[i:i + 8].upper() for i in range(0, len(rsa), 8))
    text = "Key name: old-form\nKey type: RSA KEYS\n Usage: Encryption Key\n Key Data:\n  %s\n" % grouped
    lines = lines_for({"show crypto key mypubkey all": text}, "ios")
    assert ("key:old-form", "key_establishment", "RSA-2048") in _algs(lines)
    # no size anywhere: the name is emitted without one and a note says so; never a guess
    lines = lines_for({"show crypto key mypubkey all": "Key name: bare\nKey type: RSA KEYS\n"}, "ios")
    assert ("key:bare", "signature", "RSA") in _algs(lines)
    assert any(l.startswith("unsized|") for l in lines)


def test_ike_group_numbers_follow_the_iana_registry():
    expected = {1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072",
                16: "MODP-4096", 17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384",
                21: "ECP-521", 22: "MODP-1024", 23: "MODP-2048", 24: "MODP-2048", 25: "ECP-192",
                26: "ECP-224", 27: "brainpoolP224r1", 28: "brainpoolP256r1", 29: "brainpoolP384r1",
                30: "brainpoolP512r1", 31: "Curve25519", 32: "Curve448", 35: "ML-KEM-512",
                36: "ML-KEM-768", 37: "ML-KEM-1024"}
    assert plugin.IKE_GROUPS == expected


def test_unknown_ike_group_is_emitted_as_printed_with_a_note():
    text = " IKEv2 proposal: X\n     DH Group   : DH_GROUP_NEW/Group 99\n"
    lines = lines_for({"show crypto ikev2 proposal": text}, "ios")
    assert ("ikev2:proposal:X", "key_establishment", "group99") in _algs(lines)
    assert "unknown_group|ikev2:proposal:X|99" in lines


def test_ios_ikev2_renames_size_after_mode_and_files_usages():
    a = _algs(_lines("ios_legacy"))
    d = "ikev2:proposal:default"
    assert (d, "symmetric", "AES-256-CBC") in a and (d, "symmetric", "AES-128-CBC") in a
    assert (d, "symmetric", "3DES") in a
    assert (d, "hashing", "HMAC-SHA-512") in a and (d, "hashing", "HMAC-SHA1-96") in a
    assert (d, "hashing", "HMAC-MD5-96") in a
    assert (d, "hashing", "PRF-HMAC-SHA-256") in a and (d, "hashing", "PRF-HMAC-MD5") in a
    assert (d, "key_establishment", "MODP-1536") in a and (d, "key_establishment", "MODP-1024") in a
    p = "ikev2:proposal:PROP-14"
    assert (p, "key_establishment", "MODP-2048") in a and (p, "key_establishment", "ECP-256") in a
    c = _algs(_lines("ios_cnsa"))
    assert ("ikev2:proposal:CNSA", "symmetric", "AES-256-GCM") in c


def test_ios_isakmp_policy_renames():
    a = _algs(_lines("ios_legacy"))
    assert ("ikev1:policy:10", "symmetric", "AES-128") in a
    assert ("ikev1:policy:10", "hashing", "SHA-256") in a
    assert ("ikev1:policy:10", "signature", "RSA") in a
    assert ("ikev1:policy:10", "key_establishment", "MODP-2048") in a
    assert ("ikev1:policy:20", "symmetric", "3DES") in a
    assert ("ikev1:policy:20", "hashing", "SHA1") in a
    assert ("ikev1:policy:20", "key_establishment", "MODP-1024") in a
    assert ("ikev1:policy:30", "symmetric", "DES") in a
    assert ("ikev1:policy:30", "hashing", "MD5") in a
    # a pre-shared key is not an algorithm: recorded, never a row
    assert not any(x[0] == "ikev1:policy:20" and x[1] == "signature" for x in a)


def test_ios_transform_sets_rename_to_size_first():
    a = _algs(_lines("ios_legacy"))
    assert ("ipsec:transform-set:TS-AES128", "symmetric", "AES-128") in a
    assert ("ipsec:transform-set:TS-AES128", "hashing", "HMAC-SHA-256") in a
    assert ("ipsec:transform-set:TS-AES256-OLDFORM", "symmetric", "AES-256") in a
    assert ("ipsec:transform-set:TS-AES256-OLDFORM", "hashing", "HMAC-SHA1") in a
    assert ("ipsec:transform-set:TS-3DES", "symmetric", "3DES") in a
    assert ("ipsec:transform-set:TS-3DES", "hashing", "HMAC-MD5") in a
    c = _algs(_lines("ios_cnsa"))
    assert ("ipsec:transform-set:TS-GCM256", "symmetric", "AES-256-GCM") in c
    assert ("ipsec:transform-set:TS-AES256", "hashing", "HMAC-SHA-384") in c


def test_esp_aes_without_a_size_is_not_given_one():
    # IOS_ESP_DEFAULT_AES_BITS is None until the Cisco sentence has been read; see the plugin
    assert plugin.IOS_ESP_DEFAULT_AES_BITS is None
    lines = _lines("ios_legacy")
    assert ("ipsec:transform-set:default", "symmetric", "AES") in _algs(lines)
    assert any(l.startswith("unsized|show crypto ipsec transform-set|default|") for l in lines)


def test_ios_certificates_reuse_the_cert_line():
    lines = _lines("ios_legacy")
    assert "cert|pki:TP-EXAMPLE:0A1B|rsaEncryption|2048||SHA256 with RSA Encryption" in lines
    assert "cert|pki:TP-EXAMPLE:01|rsaEncryption|2048||SHA1 with RSA Encryption" in lines
    assert "cert|pki:TP-CNSA:2C|id-ecPublicKey|384|P-384|SHA384 with ECDSA" in _lines("ios_cnsa")
    # subject and issuer never leave the parser
    assert not any("Example" in l or "cn=" in l for l in lines)


def test_ios_https_suites_and_tls_versions():
    lines = _lines("ios_legacy")
    a = _algs(lines)
    assert ("https:suite:3des-ede-cbc-sha", "symmetric", "3DES-CBC") in a
    assert ("https:suite:3des-ede-cbc-sha", "hashing", "SHA1") in a
    assert ("https:suite:rc4-128-md5", "symmetric", "RC4") in a
    assert ("https:suite:rc4-128-md5", "hashing", "MD5") in a
    assert ("https:suite:dhe-aes-128-cbc-sha", "key_establishment", "DHE") in a
    assert ("https:suite:ecdhe-rsa-aes-gcm-sha2", "key_establishment", "ECDHE") in a
    assert ("https:suite:ecdhe-rsa-aes-gcm-sha2", "symmetric", "AES-GCM") in a
    assert ("https:suite:rsa-aes-cbc-sha2", "key_establishment", "RSA") in a
    # "sha2" names a family, not a size: no hash row, a note instead
    assert not any(x[0] == "https:suite:rsa-aes-cbc-sha2" and x[1] == "hashing" for x in a)
    assert any(l.startswith("unsized|https|rsa-aes-cbc-sha2|") for l in lines)
    assert "tls13|https|no" in lines
    assert "tls13|https|yes" in _lines("ios_cnsa")
    assert ("https:suite:tls13-aes256-gcm-sha384", "symmetric", "AES256-GCM") in _algs(_lines("ios_cnsa"))


def test_ios_refused_command_is_a_note_and_a_silent_device_has_no_end_ok():
    raw = _ios_raw("ios_legacy")
    raw["show crypto ikev2 proposal"] = "show crypto ikev2 proposal\n      ^\n% Invalid input detected at '^' marker.\n"
    raw["show crypto isakmp policy"] = None
    lines = lines_for(raw, "ios")
    assert "missing_cmd|show crypto ikev2 proposal" in lines and "missing_cmd|show crypto isakmp policy" in lines
    assert lines[-1] == "end:ok"
    silent = lines_for({c: None for c in plugin.IOS_COMMANDS}, "ios")
    assert "end:ok" not in silent and silent[-1] == "end:skipped"


def test_hostile_device_string_is_hashed_not_copied():
    text = "KEX Algorithms:good-alg,evil|alg\n"
    lines = lines_for({"show ip ssh": text}, "ios")
    assert "unsafe_name|ssh" in lines
    assert not any("evil" in l for l in lines)
    assert any(l.startswith("alg|ssh:kex|key_establishment|unsafe:") for l in lines)


HOSTILE = "{{ lookup('pipe', 'id') }}"


def test_template_text_from_a_device_never_leaves_the_parser():
    """A device or host chooses the text it prints. Nothing that could be read as a Jinja expression may
    come out of the filter: every field holding a brace is replaced by unsafe:<hash> and noted."""
    ios = {
        "show ip ssh": "KEX Algorithms:%s,ecdh-sha2-nistp384\nHostkey Algorithms:%s\n" % (HOSTILE, HOSTILE),
        "show crypto ikev2 proposal": " IKEv2 proposal: %s\n     Encryption : %s\n     DH Group   : DH_GROUP_384_ECP/Group 20\n" % (HOSTILE, HOSTILE),
    }
    win = [
        "suite|%s" % HOSTILE, "curve|%s" % HOSTILE, "cert|Cert:\\LocalMachine\\My\\AB|%s|2048||%s" % (HOSTILE, HOSTILE),
        "kex|%s" % HOSTILE, "info|%s" % HOSTILE, "sshkey|%s|RSA|2048" % HOSTILE, "missing_cmd|%s" % HOSTILE,
        "{%% set x = 1 %%}|a|b", "end:ok",
    ]
    for lines in (lines_for(ios, "ios"), lines_for(win, "windows")):
        assert lines, "the parser returned nothing"
        assert not any("{" in l or "}" in l for l in lines), [l for l in lines if "{" in l or "}" in l]
        assert not any("lookup" in l for l in lines)
        assert any(l.startswith("unsafe_name|") for l in lines)


def test_filter_output_is_marked_unsafe_for_ansible():
    """Rebuilding strings in a filter drops Ansible's unsafe mark; the filter must put it back."""
    pytest.importorskip("ansible", reason="ansible-core is not installed here")
    from ansible.utils.unsafe_proxy import AnsibleUnsafe

    out = plugin.pqc_collector_lines(_ios_raw("ios_legacy"), "ios")
    assert len(out) > 0 and all(isinstance(l, AnsibleUnsafe) for l in out)
    out = plugin.pqc_collector_lines(_windows_raw("windows_legacy"), "windows")
    assert len(out) > 0 and all(isinstance(l, AnsibleUnsafe) for l in out)


def test_unknown_platform_is_refused():
    with pytest.raises(ValueError):
        lines_for({}, "nxos")


# ── parser: Windows ──────────────────────────────────────────────────────────

def test_windows_suites_are_split_into_the_parts_the_name_states():
    a = _algs(_lines("windows_legacy"))
    s = "schannel:suite:"
    assert (s + "TLS_RSA_WITH_AES_128_CBC_SHA", "key_establishment", "RSA") in a
    assert (s + "TLS_RSA_WITH_AES_128_CBC_SHA", "symmetric", "AES-128-CBC") in a
    assert (s + "TLS_RSA_WITH_AES_128_CBC_SHA", "hashing", "SHA1") in a
    assert (s + "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "key_establishment", "DHE") in a
    assert (s + "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "symmetric", "AES-256-GCM") in a
    assert (s + "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "hashing", "SHA384") in a
    assert (s + "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "symmetric", "3DES-CBC") in a
    assert (s + "TLS_RSA_WITH_RC4_128_MD5", "symmetric", "RC4") in a
    # with the curve list collected, ECDHE is carried by the curve rows, not repeated per suite
    assert not any(x[2].startswith("ECDHE") for x in a)
    assert ("schannel:ecc_curves", "key_establishment", "curve25519") in a
    assert ("schannel:ecc_curves", "key_establishment", "NistP256") in a
    # no usage other than the four the policy accepts
    assert {x[1] for x in a} <= set(plugin.USAGES)


def test_windows_suite_without_the_curve_list_keeps_its_key_exchange():
    lines = lines_for(["os_build|20348", "suite|TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                       "suite|TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_P384",
                       "missing_cmd|Get-TlsEccCurve", "end:ok"], "windows")
    a = _algs(lines)
    assert ("schannel:suite:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "key_establishment", "ECDHE") in a
    assert ("schannel:suite:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_P384", "key_establishment", "ECDHE-P384") in a
    assert "missing_cmd|Get-TlsEccCurve" in lines


def test_windows_openssh_lines():
    lines = _lines("windows_legacy")
    a = _algs(lines)
    assert "kex|diffie-hellman-group14-sha256" in lines
    assert "sshkey|C:\\ProgramData\\ssh\\ssh_host_rsa_key.pub|RSA|2048" in lines
    assert ("ssh:encryption", "symmetric", "chacha20-poly1305@openssh.com") in a
    assert ("ssh:mac", "hashing", "hmac-sha1") in a
    assert ("ssh:hostkey_algorithms", "signature", "ssh-ed25519") in a


@pytest.mark.parametrize("build,enabled,suites,expected", [
    ("20348", "", ["TLS_AES_256_GCM_SHA384"], "yes"),      # Server 2022, OS default
    ("20348", "1", ["TLS_AES_256_GCM_SHA384"], "yes"),
    ("20348", "0", ["TLS_AES_256_GCM_SHA384"], "no"),      # disabled in the registry
    ("20348", "", ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"], "no"),   # no TLS 1.3 suite enabled
    ("17763", "1", ["TLS_AES_256_GCM_SHA384"], "no"),      # Server 2019: no TLS 1.3 in Schannel
    ("", "", ["TLS_AES_256_GCM_SHA384"], "unknown"),
])
def test_windows_tls13_measurement(build, enabled, suites, expected):
    raw = ["os_build|" + build, "proto|TLS 1.3|Server|%s|" % enabled] + ["suite|" + s for s in suites] + ["end:ok"]
    assert "tls13|schannel|" + expected in lines_for(raw, "windows")


def test_windows_collector_that_did_not_finish_has_no_end_ok():
    lines = lines_for(["os_build|20348", "suite|TLS_AES_256_GCM_SHA384", "section_error|cert_store", "end:partial"], "windows")
    assert "end:ok" not in lines and "section_error|cert_store" in lines
    assert not any(l.startswith("tls13|") for l in lines)


# ── mapper (needs ansible-core) ──────────────────────────────────────────────

def _render(stdout_lines, extra=None, host="fixture-target"):
    """Render the mapper with the existing harness, in its own interpreter.

    A separate process on purpose: in a full `python -m pytest` run the
    repository's ansible/ directory and the module stubs other test modules
    install leave `import ansible` unusable inside the pytest process.
    """
    data = {"opa_hostname": host, "pqc_raw": {"rc": 0, "stdout_lines": list(stdout_lines)}}
    data.update(extra or {})
    with tempfile.TemporaryDirectory() as tmp:
        src, out = Path(tmp) / "fixture.json", Path(tmp) / "opa_input.json"
        src.write_text(json.dumps(data))
        res = subprocess.run([sys.executable, str(HERE / "render_pqc_mapper.py"), str(src), str(out), str(MAPPER),
                              "--render-only"], capture_output=True, text=True, cwd=tmp)
        assert res.returncode == 0, res.stderr[-2000:]
        return json.loads(out.read_text())


def _attested(profile=None, **federal):
    d = json.loads((FIX / "attestations_all_true.json").read_text())
    d.pop("_comment")
    if profile:
        d["pqc_profile"] = profile
    d["pqc_attestations"]["federal"].update(federal)
    return d


def test_mapper_has_no_default_profile():
    out = _render(_lines("ios_cnsa"), _attested())
    assert "profile" not in out["pqc"]
    for profile in ("general", "federal", "nss"):
        assert _render(_lines("ios_cnsa"), _attested(profile))["pqc"]["profile"] == profile
    # stated in the attestations file instead of the survey
    att = _attested()
    att["pqc_attestations"]["profile"] = "federal"
    assert _render(_lines("ios_cnsa"), att)["pqc"]["profile"] == "federal"


def test_mapper_copies_alg_rows_with_their_usage():
    out = _render(_lines("ios_legacy"), _attested("nss"), host="rtr-01")
    rows = {(r["asset"], r["usage"], r["algorithm"]) for r in out["pqc"]["crypto_inventory"]}
    assert ("rtr-01:ssh:kex", "key_establishment", "diffie-hellman-group14-sha1") in rows
    assert ("rtr-01:ikev2:proposal:PROP-14", "key_establishment", "MODP-2048") in rows
    assert ("rtr-01:pki:TP-EXAMPLE:0A1B", "signature", "RSA-2048") in rows
    assert ("rtr-01:pki:TP-EXAMPLE:01", "hashing", "SHA-1") in rows
    assert {r["usage"] for r in out["pqc"]["crypto_inventory"]} <= set(plugin.USAGES)
    assert all(r["pqc_migration_planned"] is True for r in out["pqc"]["crypto_inventory"])
    assert out["system_info"]["platform"] == "ios"
    assert out["system_info"]["collector_ok"] is True


def test_measured_no_tls13_overrides_the_attestation():
    out = _render(_lines("ios_legacy"), _attested("federal"), host="rtr-01")
    assert out["pqc"]["federal"]["tls_1_3_supported"] is False
    assert out["system_info"]["tls_1_3_measured"]["not_supported"] == ["rtr-01:https"]
    assert out["system_info"]["tls_1_3_attested"] is True
    out = _render(_lines("windows_legacy"), _attested("federal"), host="win-host-01")
    assert out["pqc"]["federal"]["tls_1_3_supported"] is False


def test_measured_tls13_never_stands_in_for_the_attestation():
    att = _attested("federal")
    del att["pqc_attestations"]["federal"]["tls_1_3_supported"]
    out = _render(_lines("ios_cnsa"), att, host="rtr-02")
    assert "tls_1_3_supported" not in out["pqc"]["federal"]
    assert out["system_info"]["tls_1_3_measured"]["supported"] == ["rtr-02:https"]
    assert out["system_info"]["tls_1_3_attested"] == "not attested"
    # attested false stays false when the target measures yes
    out = _render(_lines("ios_cnsa"), _attested("federal", tls_1_3_supported=False))
    assert out["pqc"]["federal"]["tls_1_3_supported"] is False


def test_linux_tls13_lines_are_read_the_same_way():
    base = json.loads((HERE / "fixture_pqc_raw.json").read_text())
    lines = [l for l in base["pqc_raw"]["stdout_lines"] if l != "end:ok"]
    out = _render(lines + ["tls13|tls:443|yes", "tls13|tls:8443|no", "tls13|tls:9443|unknown", "end:ok"],
                  _attested("federal"), host="web-01")
    assert out["pqc"]["federal"]["tls_1_3_supported"] is False
    assert out["system_info"]["tls_1_3_measured"] == {
        "supported": ["web-01:tls:443"], "not_supported": ["web-01:tls:8443"], "unknown": ["web-01:tls:9443"]}


def test_without_end_ok_no_inventory_is_emitted():
    lines = [l for l in _lines("windows_legacy") if l != "end:ok"]
    out = _render(lines, _attested("general"))
    assert out["pqc"]["crypto_inventory"] == []
    assert out["system_info"]["collector_ok"] is False


# ── policy (needs opa and a library checkout with the current PQC contract) ──

def _policy():
    d = Path(os.environ.get("PQC_POLICY_DIR", REPO / "policies" / "frameworks" / "federal" / "pqc"))
    opa = os.environ.get("OPA") or shutil.which("opa")
    main = d / "pqc_main.rego"
    if not main.exists():
        pytest.skip("the PQC policy (Rego library, policies/ submodule) is not shipped in this repository "
                    "and is not checked out here; set PQC_POLICY_DIR")
    if "tls_1_3_supported" not in main.read_text():
        pytest.skip("the PQC policy with the required-profile / tls_1_3_supported contract is not shipped "
                    "in this repository at the pinned policies commit; set PQC_POLICY_DIR")
    if not opa:
        pytest.skip("opa is not shipped in this repository and is not on PATH; set OPA")
    return opa, d


def _evaluate(opa_input, tmp_path):
    opa, d = _policy()
    f = tmp_path / "input.json"
    f.write_text(json.dumps(opa_input))
    cmd = [opa, "eval", "-f", "json", "-d", str(d / "pqc_main.rego"), "-d", str(d / "cswp39_crypto_agility.rego"),
           "-i", str(f), "data.pqc.main.compliance_report"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(res.stdout)["result"][0]["expressions"][0]["value"]


ALL = ("ios_legacy", "ios_cnsa", "windows_legacy", "windows_cnsa")


@pytest.mark.parametrize("fixture", ALL)
@pytest.mark.parametrize("profile", ("general", "federal", "nss"))
def test_policy_classifies_every_fixture_name_and_sees_the_profile(fixture, profile, tmp_path):
    opa_input = _render(_lines(fixture), _attested(profile))
    report = _evaluate(opa_input, tmp_path)
    assert report["profile"] == profile
    assert report["inventory_assets_total"] == len(opa_input["pqc"]["crypto_inventory"]) > 0
    unrecognised = [c for c in report["inventory_classification"] if c["class"] == "unrecognised"]
    assert unrecognised == []
    assert report["inventory_assets_unrecognised"] == 0
    assert "data.unrecognised_algorithm" not in report["failed_control_ids"]
    assert "data.input_contract_and_inventory_evidence" not in report["failed_control_ids"]


@pytest.mark.parametrize("fixture", ("ios_cnsa", "windows_cnsa"))
def test_cnsa_clean_fixture_is_compliant_under_nss(fixture, tmp_path):
    report = _evaluate(_render(_lines(fixture), _attested("nss")), tmp_path)
    assert report["violations"] == []
    assert report["compliant"] is True
    assert report["failed_controls"] == 0


@pytest.mark.parametrize("fixture,expected", [
    ("ios_legacy", ("RSA-2048", "MODP-2048", "AES-128")),
    ("windows_legacy", ("RSA-2048", "AES-128-CBC", "NistP256")),
])
def test_legacy_fixture_is_not_compliant_under_nss(fixture, expected, tmp_path):
    report = _evaluate(_render(_lines(fixture), _attested("nss")), tmp_path)
    assert report["compliant"] is False
    assert "data.cnsa_suite_algorithms" in report["failed_control_ids"]
    cnsa = [v for v in report["violations"] if v.startswith("PQC CNSA (CNSS Policy 15)")]
    for name in expected:
        assert any("uses '%s'" % name in v for v in cnsa), name
    # the measured endpoint without TLS 1.3 fails the federal control although it was attested
    assert "federal.tls_1_3_supported" in report["failed_control_ids"]


def test_unstated_profile_is_a_finding(tmp_path):
    report = _evaluate(_render(_lines("ios_cnsa"), _attested()), tmp_path)
    assert report["profile"] == "not stated"
    assert any("input.pqc.profile not collected" in v for v in report["violations"])


def test_classes_of_some_renamed_names(tmp_path):
    report = _evaluate(_render(_lines("ios_legacy"), _attested("general"), host="rtr-01"), tmp_path)
    cls = {(c["asset"], c["algorithm"]): c for c in report["inventory_classification"]}
    assert cls[("rtr-01:ikev2:proposal:PROP-14", "MODP-2048")]["class"] == "quantum_vulnerable"
    assert cls[("rtr-01:ikev2:proposal:PROP-14", "MODP-2048")]["public_key_bits"] == [2048]
    assert cls[("rtr-01:ikev2:proposal:PROP-14", "ECP-256")]["public_key_bits"] == [256]
    assert cls[("rtr-01:ikev1:policy:30", "MODP-768")]["public_key_bits"] == [768]
    assert cls[("rtr-01:ipsec:transform-set:TS-AES128", "AES-128")]["class"] == "symmetric_or_hash"
    assert cls[("rtr-01:ipsec:transform-set:TS-AES128", "HMAC-SHA-256")]["class"] == "symmetric_or_hash"
    assert "data.undersized_public_key" in report["failed_control_ids"]          # MODP-768, MODP-1024, MODP-1536
    assert "data.disallowed_symmetric_or_hash" in report["failed_control_ids"]   # 3DES, DES, MD5, SHA-1


# ── row context for policy module v1.1 ───────────────────────────────────────

_PROTOCOLS = {"tls", "ssh", "ike", "x509", "code_signing", "s_mime", "other"}


@pytest.mark.parametrize("fixture", ("ios_cnsa", "windows_cnsa"))
def test_every_row_states_its_protocol_and_the_declared_context(fixture):
    lines = _lines(fixture)
    for line in lines:
        if line.startswith("alg|"):
            assert line.split("|")[4] in _PROTOCOLS, line
    out = _render(lines, _attested("nss"))
    rows = out["pqc"]["crypto_inventory"]
    assert rows
    for row in rows:
        assert row["protocol"] in _PROTOCOLS, row
        assert row["criticality"] == "high" and row["system"] == "fixture-system", row
    assert out["pqc"]["assessment_date"] == "2026-12-04"
    # no system-wide crypto policy line from these platforms, so no host block is sent
    assert "host" not in out["pqc"]


def test_ios_rows_are_filed_under_the_protocol_they_serve():
    by_asset = {l.split("|")[1]: l.split("|")[4] for l in _lines("ios_cnsa") if l.startswith("alg|")}
    assert {p for a, p in by_asset.items() if a.startswith("ssh:")} == {"ssh"}
    assert {p for a, p in by_asset.items() if a.startswith(("ikev2:", "ipsec:"))} <= {"ike"}
    assert {p for a, p in by_asset.items() if a.startswith("key:")} <= {"other"}


def test_windows_collector_never_finds_sshd_through_path():
    script = (HERE.parent.parent / "ansible" / "tasks" / "collect_pqc_windows_facts.yml").read_text()
    assert "Get-Command sshd" not in script and "Get-Command ssh-keygen" not in script
    assert r"HKLM:\SYSTEM\CurrentControlSet\Services\sshd" in script


def test_an_sshd_outside_the_system_directories_is_a_note_not_a_row():
    lines = lines_for(["untrusted_path|sshd", "end:ok"], "windows")
    assert "untrusted_path|sshd" in lines
    out = _render(lines, _attested("general"))
    assert "untrusted_path|sshd" in out["system_info"]["collector_notes"]
