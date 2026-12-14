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


def _bigip_raw(name):
    raw = {}
    for ep in plugin.BIGIP_ENDPOINTS:
        f = FIX / name / (ep.replace("/", "_") + ".json")
        raw[ep] = json.loads(f.read_text()) if f.exists() else None
    return raw


def _panos_raw(name):
    raw = {}
    for cmd in plugin.PANOS_COMMANDS:
        f = FIX / name / (cmd.replace(" ", "_") + ".xml")
        raw[cmd] = f.read_text() if f.exists() else None
    return raw


def _lines(fixture):
    if fixture.startswith("bigip"):
        return lines_for(_bigip_raw(fixture), "bigip")
    if fixture.startswith("panos"):
        return lines_for(_panos_raw(fixture), "panos")
    if fixture.startswith("ios"):
        return lines_for(_ios_raw(fixture), "ios")
    return lines_for(_windows_raw(fixture), "windows")


def _algs(lines):
    """{(asset, usage, algorithm)} of the alg| lines."""
    return {tuple(l.split("|")[1:4]) for l in lines if l.startswith("alg|")}


def never_a_template(text):
    """True when Ansible will not evaluate this string as a template.

    Up to ansible-core 2.18 that is the AnsibleUnsafe mark. From 2.19 a string is a template only
    when it is marked as trusted, and wrap_var returns it without that mark.
    """
    try:
        from ansible.template import is_trusted_as_template
    except ImportError:
        from ansible.utils.unsafe_proxy import AnsibleUnsafe
        return isinstance(text, AnsibleUnsafe)
    return not is_trusted_as_template(text)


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
    out = plugin.pqc_collector_lines(_ios_raw("ios_legacy"), "ios")
    assert len(out) > 0 and all(never_a_template(l) for l in out)
    out = plugin.pqc_collector_lines(_windows_raw("windows_legacy"), "windows")
    assert len(out) > 0 and all(never_a_template(l) for l in out)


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
    # every module in the policy directory, not a fixed list: module v1.2 added pqc_regulation_evidence.rego,
    # which pqc_main.rego reads, and a missing module makes the report undefined
    cmd = [opa, "eval", "-f", "json"]
    for module in sorted(d.glob("*.rego")):
        cmd += ["-d", str(module)]
    cmd += ["-i", str(f), "data.pqc.main.compliance_report"]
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
    # library module v1.2 does not apply the EO 14412 / OMB M-26-15 controls to a national security system
    assert not [c for c in report["failed_control_ids"] if c.startswith("federal.")]
    # under the federal profile the measured endpoint without TLS 1.3 fails the control although it was attested
    federal = _evaluate(_render(_lines(fixture), _attested("federal")), tmp_path)
    assert "federal.tls_1_3_supported" in federal["failed_control_ids"]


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


# ── Linux: sshd cipher, MAC and host-key algorithm lists; the negotiated TLS suite ──
# These two files were CAPTURED from the collector's own shell block (see their first line), unlike
# the documentation-derived fixtures above, so they live outside fixtures/.

CAPTURED = HERE / "captured"
LINUX = ("linux_rhel9", "linux_rhel10")


def _linux_raw(name):
    text = (CAPTURED / (name + ".txt")).read_text().splitlines()
    assert text[0].startswith("# CAPTURED ")
    return text[1:]


def _linux(name):
    return lines_for(_linux_raw(name), "linux")


def test_linux_parser_copies_every_other_line_unchanged_and_in_order():
    base = json.loads((HERE / "fixture_pqc_raw.json").read_text())["pqc_raw"]["stdout_lines"]
    assert list(lines_for(base, "linux")) == base
    evil = "cert|/etc/pki/tls/certs/{{ lookup('pipe','id') }}.pem|rsaEncryption|2048||sha256WithRSAEncryption"
    assert list(lines_for([evil, "end:ok"], "linux")) == [evil, "end:ok"]
    assert lines_for(None, "linux") == []          # a collector that returned nothing: no end:ok


@pytest.mark.parametrize("fixture", LINUX)
def test_linux_sshd_lists_are_filed_as_on_windows(fixture):
    raw, lines = _linux_raw(fixture), _linux(fixture)
    a = _algs(lines)
    assert ("ssh:encryption", "symmetric", "aes256-gcm@openssh.com") in a
    assert ("ssh:encryption", "symmetric", "chacha20-poly1305@openssh.com") in a
    assert ("ssh:mac", "hashing", "hmac-sha1") in a
    assert ("ssh:hostkey_algorithms", "signature", "rsa-sha2-512") in a
    assert sum(l.startswith("sshcfg|") for l in raw) == sum(l.startswith("alg|ssh:") for l in lines) == 29
    assert not any(l.startswith(("sshcfg|", "tlssuite|")) for l in lines)
    assert all(l.split("|")[4] == "ssh" for l in lines if l.startswith("alg|ssh:"))
    assert [l for l in lines if l.startswith("kex|")] == [l for l in raw if l.startswith("kex|")]
    assert lines[-1] == "end:ok"


def test_linux_negotiated_suite_gives_the_cipher_and_the_hash_not_the_key_exchange():
    a = _algs(_linux("linux_rhel9"))
    assert ("tls:8443", "symmetric", "AES-256-GCM") in a and ("tls:8443", "hashing", "SHA384") in a   # TLS 1.3 name
    assert ("tls:443", "symmetric", "AES256-GCM") in a and ("tls:443", "hashing", "SHA384") in a      # ECDHE-RSA-...
    assert not any(usage == "key_establishment" for asset, usage, _ in a if asset.startswith("tls:"))


def test_linux_rsa_key_transport_names_the_tls_row():
    lines = _linux("linux_rhel9")
    assert "tls|9443|unknown|TLSv1.2|no" in _linux_raw("linux_rhel9")
    assert "tls|9443|RSA|TLSv1.2|no" in lines and not any(l.startswith("tls|9443|unknown") for l in lines)
    # a group that WAS negotiated is never replaced, and TLS 1.3 names never mean RSA
    assert "tls|443|X25519|TLSv1.2|refused" in lines and "tls|8443|X25519|TLSv1.3|refused" in lines
    out = lines_for(["tls|443|unknown|TLSv1.3|no", "tlssuite|443|TLSv1.3|TLS_AES_256_GCM_SHA384",
                     "tls|444|unknown|unknown|no", "tlssuite|444|unknown|AES256-SHA", "end:ok"], "linux")
    assert "tls|443|unknown|TLSv1.3|no" in out and "tls|444|unknown|unknown|no" in out


def test_linux_listener_that_refused_the_handshake_keeps_its_unknown_row():
    # RHEL 10's DEFAULT policy does not offer RSA key transport, so the 9443 listener gave no suite
    lines = _linux("linux_rhel10")
    assert "tls|9443|unknown|unknown|no" in lines and "tls13|tls:9443|unknown" in lines
    assert not any(l.startswith("alg|tls:9443|") for l in lines)
    assert "tls|8443|X25519MLKEM768|TLSv1.3|negotiated" in lines


@pytest.mark.parametrize("name,rows", [
    ("ECDHE-ECDSA-CHACHA20-POLY1305", [("symmetric", "CHACHA20-POLY1305")]),
    ("DHE-RSA-AES128-SHA256", [("symmetric", "AES128"), ("hashing", "SHA256")]),
    ("AES128-SHA", [("symmetric", "AES128"), ("hashing", "SHA1")]),
    ("DES-CBC3-SHA", [("symmetric", "3DES-CBC"), ("hashing", "SHA1")]),
    ("TLS_CHACHA20_POLY1305_SHA256", [("symmetric", "CHACHA20-POLY1305"), ("hashing", "SHA256")]),
])
def test_linux_suite_names_openssl_prints(name, rows):
    out = lines_for(["tlssuite|443|TLSv1.2|" + name, "end:ok"], "linux")
    assert [tuple(l.split("|")[2:4]) for l in out if l.startswith("alg|")] == rows
    assert all(l.split("|")[1] == "tls:443" and l.split("|")[4] == "tls" for l in out if l.startswith("alg|"))


@pytest.mark.parametrize("line,tag", [
    ("sshcfg|kexalgorithms|curve25519-sha256", "sshcfg"), ("sshcfg|ciphers|", "sshcfg"),
    ("sshcfg|ciphers|aes256-ctr|extra", "sshcfg"), ("tlssuite|44x|TLSv1.3|TLS_AES_256_GCM_SHA384", "tlssuite"),
    ("tlssuite|443|TLSv1.3|", "tlssuite"), ("tlssuite|443|TLSv1.3|A|B", "tlssuite"),
])
def test_linux_line_in_the_wrong_shape_is_a_note_not_a_row(line, tag):
    out = lines_for([line, "end:ok"], "linux")
    assert out == ["malformed|" + tag, "end:ok"]
    notes = _render(out, _attested("general"))["system_info"]["collector_notes"]
    assert notes == ["malformed|" + tag]


def test_linux_hostile_algorithm_name_is_hashed_not_copied():
    out = lines_for(["sshcfg|ciphers|{{ 7*7 }}", "tlssuite|443|TLSv1.2|$(id)", "end:ok"], "linux")
    assert not any("{{" in l or "$(" in l for l in out)
    assert any(l.startswith("alg|ssh:encryption|symmetric|unsafe:") for l in out)
    assert "unsafe_name|sshcfg" in out and "unsafe_name|tlssuite" in out


@pytest.mark.parametrize("fixture", LINUX)
def test_linux_rows_reach_the_mapper_with_protocol_and_asset(fixture):
    out = _render(_linux(fixture), _attested("federal"), host="web-01")
    rows = {(r["asset"], r["usage"], r["algorithm"], r["protocol"]) for r in out["pqc"]["crypto_inventory"]}
    assert ("web-01:ssh:encryption", "symmetric", "aes256-ctr", "ssh") in rows
    assert ("web-01:ssh:mac", "hashing", "hmac-sha2-512", "ssh") in rows
    assert ("web-01:tls:8443", "symmetric", "AES-256-GCM", "tls") in rows
    assert out["system_info"]["collector_ok"] is True and out["system_info"]["platform"] == "linux"
    assert out["system_info"]["tls_1_3_measured"]["supported"] == ["web-01:tls:8443", "web-01:tls:10443"]
    assert out["pqc"]["federal"]["tls_1_3_supported"] is False        # 443 is TLS 1.2 only: measured


@pytest.mark.parametrize("fixture,unrecognised", [("linux_rhel9", []), ("linux_rhel10", ["unknown"])])
def test_policy_classifies_the_captured_linux_names(fixture, unrecognised, tmp_path):
    opa_input = _render(_linux(fixture), _attested("federal"), host="web-01")
    report = _evaluate(opa_input, tmp_path)
    assert report["inventory_assets_total"] == len(opa_input["pqc"]["crypto_inventory"])
    classes = {(c["asset"], c["algorithm"]): c["class"] for c in report["inventory_classification"]}
    assert sorted(alg for (_, alg), cls in classes.items() if cls == "unrecognised") == unrecognised
    assert classes[("web-01:ssh:encryption", "aes256-gcm@openssh.com")] == "symmetric_or_hash"
    assert classes[("web-01:ssh:encryption", "chacha20-poly1305@openssh.com")] == "symmetric_non_nist"
    assert classes[("web-01:ssh:hostkey_algorithms", "rsa-sha2-512")] == "quantum_vulnerable"
    if fixture == "linux_rhel9":
        assert classes[("web-01:tls:9443", "RSA")] == "quantum_vulnerable"
    else:
        assert classes[("web-01:tls:8443", "X25519MLKEM768")] == "hybrid"


def test_linux_collector_shell_block_survives_ansible_argument_splitting():
    # A free-form shell task is split on quotes before it runs: one apostrophe in a comment of the
    # block stops the task at load time ("unbalanced jinja2 block or quotes"). Own interpreter, as _render.
    code = ("import sys, yaml\n"
            "from ansible.parsing.splitter import split_args\n"
            "tasks = yaml.safe_load(open(sys.argv[1]))\n"
            "split_args(tasks[0]['shell'])\n"
            "assert tasks[2]['ansible.builtin.set_fact']['pqc_raw']['stdout_lines'].count(\"pqc_collector_lines('linux')\") == 1\n")
    res = subprocess.run([sys.executable, "-c", code, str(REPO / "ansible" / "tasks" / "collect_pqc_crypto_facts.yml")],
                         capture_output=True, text=True, cwd=tempfile.gettempdir())
    assert res.returncode == 0, res.stderr[-1500:]


def test_linux_store_passwords_travel_on_stdin_and_the_task_is_hidden_when_they_are_set():
    # A store password must never be in the environment or on a command line: Ansible writes the
    # task environment into the remote command line, and argv is readable by every local user.
    yaml = pytest.importorskip("yaml")
    tasks = yaml.safe_load((REPO / "ansible" / "tasks" / "collect_pqc_crypto_facts.yml").read_text())
    task = tasks[0]
    assert "password" not in " ".join(task["environment"].values()).lower()
    shell = task["shell"]
    for on_argv in ("-passin pass:", "-storepass", "-password", "export PWS", "export pw"):
        assert on_argv not in shell, on_argv
    assert shell.count("-passin stdin") == 2 and 'printf \'%s\\n\' "$pw" | timeout 30 keytool' in shell
    # the first pass is sent nothing; the second pass is the same block, hidden, and gets only
    # what pqc_keystore_send chose for this host
    assert "stdin" not in task["args"] and "no_log" not in task
    second = tasks[1]
    assert second["shell"] == shell and second["no_log"] is True
    assert second["environment"] == {"PQC_KEYSTORE_PASS": "1"}
    assert "_pqc_ks_send" in second["args"]["stdin"] and "pqc_keystore_send" in second["vars"]["_pqc_ks_send"]
    assert "pqc_keystore_passwords" not in second["args"]["stdin"]


def test_a_host_is_sent_only_the_passwords_of_its_own_closed_stores():
    first = ["cert|/opt/app/conf/app.jks#1|rsaEncryption|3072||sha384WithRSAEncryption",
             "not_read|keystore|/opt/app/conf/protected.p12|no certificate can be read without the store password",
             "not_read|keystore|/opt/app/conf/other.p12|no certificate can be read without the store password",
             "not_read|keystore|unsafe:0123456789abcdef|no certificate can be read without the store password",
             "not_read|nss|/etc/ipsec.d|certutil is not installed", "end:ok"]
    pws = {"/opt/app/conf/protected.p12": "S3cretpw", "/opt/app/conf/app.jks": "opens-without",
           "/other/host/store.p12": "elsewhere", "*": "fallback"}
    assert plugin.pqc_keystore_send(first, pws) == [["/opt/app/conf/protected.p12", "S3cretpw"],
                                                 ["/opt/app/conf/other.p12", "fallback"]]
    del pws["*"]
    assert plugin.pqc_keystore_send(first, pws) == [["/opt/app/conf/protected.p12", "S3cretpw"]]
    assert plugin.pqc_keystore_send(first, {}) == [] and plugin.pqc_keystore_send(["end:ok"], pws) == []
    assert plugin.pqc_keystore_send(first, {"*": "two\nlines"}) == []


def test_second_key_store_pass_replaces_the_note_only_when_it_ran_to_the_end():
    first = ["not_read|keystore|/a.p12|no certificate can be read without the store password",
             "not_read|keystore|/b.p12|no certificate can be read without the store password",
             "not_read|keystore|/c.p12|no certificate can be read without the store password", "end:ok"]
    second = ["cert|/a.p12#1|id-ecPublicKey|256|prime256v1|ecdsa-with-SHA384",
              "not_read|keystore|/b.p12|the supplied store password did not open it",
              "info|keystore_passwords|sent for 2 stores that did not open without one, 1 opened", "end:ok"]
    assert plugin.pqc_keystore_merge(first, second) == [first[2], "end:ok"] + second[:3]
    assert plugin.pqc_keystore_merge(first, second[:3]) == first      # killed before end:ok
    assert plugin.pqc_keystore_merge(first, []) == first              # skipped


def test_linux_store_opened_with_a_supplied_password_is_rows_and_a_wrong_one_is_a_note():
    # lines produced for real in a ubi9 container through ansible-playbook, 2026-12-05
    raw = ["not_read|keystore|/etc/app-trust.truststore|the supplied store password did not open it",
           "cert|/opt/app/conf/protected.p12#1|id-ecPublicKey|256|prime256v1|ecdsa-with-SHA384",
           "cert|/srv/app/old.p12#1|rsaEncryption|2048||sha256WithRSAEncryption",
           "info|keystore_passwords|supplied, 2 stores opened with one", "end:ok"]
    raw[3] = "info|keystore_passwords|sent for 3 stores that did not open without one, 2 opened"
    out = _render(lines_for(raw, "linux"), _attested("general"), host="web-01")
    assets = {r["asset"] for r in out["pqc"]["crypto_inventory"]}
    assert assets == {"web-01:/opt/app/conf/protected.p12#1", "web-01:/srv/app/old.p12#1"}
    assert out["system_info"]["collector_notes"] == [
        "not_read|keystore|/etc/app-trust.truststore|the supplied store password did not open it"]
    assert out["system_info"]["collector_info"]["keystore_passwords"].endswith("2 opened")


# ── Linux: listener discovery and the certificate a listener serves ──

@pytest.mark.parametrize("fixture", LINUX)
def test_linux_discovery_reads_the_unlisted_tls_listener_and_no_other_port(fixture):
    raw = _linux_raw(fixture)
    # 10443 is not a listed port and is bound to a non-loopback address; 22, 8080 and 7000 do not speak TLS
    ports = sorted({l.split("|")[1] for l in raw if l.startswith("tls|")}, key=int)
    assert ports == ["443", "8443", "9443", "10443"]
    assert "info|tls_discovery|on, 7 listening TCP ports, 4 answered TLS or were listed" in raw
    out = _render(_linux(fixture), _attested("federal"), host="web-01")
    assert out["system_info"]["collector_info"]["tls_discovery"].startswith("on, 7 listening TCP ports")
    assets = {r["asset"] for r in out["pqc"]["crypto_inventory"]}
    assert "web-01:tls:10443" in assets
    assert not any(a.endswith((":22", ":8080", ":7000")) for a in assets)
    assert not [n for n in out["system_info"]["collector_notes"] if not n.startswith("not_read|keystore|")]


@pytest.mark.parametrize("fixture", LINUX)
def test_linux_served_certificate_is_filed_on_the_listener(fixture):
    out = _render(_linux(fixture), _attested("federal"), host="web-01")
    rows = {(r["asset"], r["usage"], r["algorithm"], r["protocol"]) for r in out["pqc"]["crypto_inventory"]}
    assert ("web-01:tls:8443", "signature", "RSA-2048", "x509") in rows
    assert ("web-01:tls:8443", "hashing", "SHA-256", "x509") in rows
    assert ("web-01:tls:10443", "signature", "ECDSA-secp384r1", "x509") in rows
    # the same certificate as a file is a separate asset: the file exists, the listener serves it
    assert ("web-01:/etc/pki/tls/certs/fixture-server.pem", "signature", "RSA-2048", "x509") in rows
    # a listener that completed no handshake has no certificate row and no note
    served = {l.split("|")[1] for l in _linux_raw(fixture) if l.startswith("cert|tls:")}
    assert served == ({"tls:443", "tls:8443", "tls:9443", "tls:10443"} if fixture == "linux_rhel9"
                      else {"tls:443", "tls:8443", "tls:10443"})


def test_policy_classifies_the_served_certificates(tmp_path):
    report = _evaluate(_render(_linux("linux_rhel10"), _attested("federal"), host="web-01"), tmp_path)
    classes = {(c["asset"], c["algorithm"]): c["class"] for c in report["inventory_classification"]}
    assert classes[("web-01:tls:10443", "ECDSA-secp384r1")] == "quantum_vulnerable"
    assert classes[("web-01:tls:10443", "X25519MLKEM768")] == "hybrid"
    assert classes[("web-01:tls:8443", "RSA-2048")] == "quantum_vulnerable"


# ── Linux: authorised SSH keys, NSS databases, Java and PKCS#12 key stores ──

@pytest.mark.parametrize("fixture", LINUX)
def test_linux_authorized_keys_are_one_row_per_distinct_type_and_size(fixture):
    raw = _linux_raw(fixture)
    # the user file holds RSA-2048 twice (once behind a command= option), RSA-4096 and ED25519
    assert [l for l in raw if l.startswith("sshkey|/home/")] == [
        "sshkey|/home/alice/.ssh/authorized_keys|ED25519|256",
        "sshkey|/home/alice/.ssh/authorized_keys|RSA|2048",
        "sshkey|/home/alice/.ssh/authorized_keys|RSA|4096"]
    assert "sshkey|/root/.ssh/authorized_keys|ECDSA|384" in raw
    assert not any("/home/bob/" in l for l in raw)            # a user with no authorized_keys file: no line
    out = _render(_linux(fixture), _attested("federal"), host="web-01")
    rows = {(r["asset"], r["usage"], r["algorithm"], r["protocol"]) for r in out["pqc"]["crypto_inventory"]}
    assert ("web-01:/home/alice/.ssh/authorized_keys", "signature", "RSA-4096", "ssh") in rows
    assert ("web-01:/root/.ssh/authorized_keys", "signature", "ECDSA-P384", "ssh") in rows


@pytest.mark.parametrize("fixture", LINUX)
def test_linux_nss_database_certificates(fixture):
    out = _render(_linux(fixture), _attested("federal"), host="web-01")
    rows = {(r["asset"], r["usage"], r["algorithm"], r["protocol"]) for r in out["pqc"]["crypto_inventory"]}
    assert ("web-01:/etc/pki/nssdb#Fixture EC CA", "signature", "ECDSA-secp384r1", "x509") in rows
    assert ("web-01:/etc/pki/nssdb#server-cert", "signature", "RSA-2048", "x509") in rows
    assert ("web-01:/etc/pki/nssdb#server-cert", "hashing", "SHA-256", "x509") in rows


@pytest.mark.parametrize("fixture", LINUX)
def test_linux_key_stores_read_without_a_password_and_the_rest_are_on_record(fixture):
    out = _render(_linux(fixture), _attested("federal"), host="web-01")
    rows = {(r["asset"], r["usage"], r["algorithm"]) for r in out["pqc"]["crypto_inventory"]}
    assert ("web-01:/opt/app/conf/app.jks#1", "signature", "RSA-3072") in rows
    assert ("web-01:/opt/app/conf/app.jks#1", "hashing", "SHA-384") in rows
    assert ("web-01:/opt/app/conf/app.jks#2", "signature", "ECDSA-secp384r1") in rows
    assert ("web-01:/srv/app/open.p12#1", "signature", "RSA-2048") in rows
    # a store that needs its password gives no row and is not silent
    assert not any("protected.p12" in a or "app-trust.truststore" in a for a, _, _ in rows)
    assert out["system_info"]["collector_notes"] == [
        "not_read|keystore|/etc/app-trust.truststore|no certificate can be read without the store password",
        "not_read|keystore|/opt/app/conf/protected.p12|no certificate can be read without the store password"]


@pytest.mark.parametrize("fixture", LINUX)
def test_policy_classifies_the_keys_and_store_certificates(fixture, tmp_path):
    report = _evaluate(_render(_linux(fixture), _attested("federal"), host="web-01"), tmp_path)
    classes = {(c["asset"], c["algorithm"]): c["class"] for c in report["inventory_classification"]}
    for key in (("web-01:/home/alice/.ssh/authorized_keys", "ED25519"), ("web-01:/root/.ssh/authorized_keys", "ECDSA-P384"),
                ("web-01:/etc/pki/nssdb#Fixture EC CA", "ECDSA-secp384r1"), ("web-01:/opt/app/conf/app.jks#1", "RSA-3072")):
        assert classes[key] == "quantum_vulnerable"
    assert classes[("web-01:/opt/app/conf/app.jks#1", "SHA-384")] == "symmetric_or_hash"


def test_linux_key_file_or_store_that_could_not_be_read_is_a_note_not_a_row():
    # what the collector emits for a link to a file its user cannot read, an oversized file and a
    # database certutil cannot list (each produced for real in a ubi9 container, 2026-12-05)
    raw = ["sshkey|/home/bob/.ssh/authorized_keys|unparsable|",
           "not_read|authorized_keys|/home/erin/.ssh/authorized_keys|larger than 1 MB",
           "not_read|nss|/etc/brokennss|certutil could not list the database",
           "sshkey|/home/frank/.ssh/authorized_keys|ED25519|256", "end:ok"]
    out = _render(lines_for(raw, "linux"), _attested("general"), host="web-01")
    assert [r["asset"] for r in out["pqc"]["crypto_inventory"]] == ["web-01:/home/frank/.ssh/authorized_keys"]
    assert out["system_info"]["collector_notes"] == [
        "unparsable|sshkey|/home/bob/.ssh/authorized_keys",
        "not_read|authorized_keys|/home/erin/.ssh/authorized_keys|larger than 1 MB",
        "not_read|nss|/etc/brokennss|certutil could not list the database"]


# ── Endpoint: TLS, STARTTLS and SSH handshakes from the execution environment, no login ──

def _endpoint():
    return lines_for(_linux_raw("endpoint_rhel9"), "endpoint")


def test_endpoint_probe_function_is_the_linux_one_byte_for_byte():
    # one probe, two callers: a fix to the TLS reading must reach both
    def fn(name, indent):
        text = (REPO / "ansible" / "tasks" / name).read_text()
        start = text.index(indent + "probe() {")
        body = text[start:text.index("\n" + indent + "}\n", start)]
        return [l[len(indent):] for l in body.splitlines()]
    assert fn("collect_pqc_endpoint_facts.yml", "    ") == fn("collect_pqc_crypto_facts.yml", "      ")


def test_endpoint_shell_block_survives_ansible_argument_splitting_and_runs_on_the_controller():
    yaml = pytest.importorskip("yaml")
    path = REPO / "ansible" / "tasks" / "collect_pqc_endpoint_facts.yml"
    tasks = yaml.safe_load(path.read_text())
    code = ("import sys, yaml\nfrom ansible.parsing.splitter import split_args\n"
            "split_args(yaml.safe_load(open(sys.argv[1]))[1]['shell'])\n")
    res = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True,
                         cwd=tempfile.gettempdir())
    assert res.returncode == 0, res.stderr[-1500:]
    assert tasks[1]["delegate_to"] == "localhost" and tasks[1]["become"] is False
    # the host and ports reach the shell only after the assert in front of it
    assert "ansible.builtin.assert" in tasks[0] and len(tasks[0]["ansible.builtin.assert"]["that"]) == 3


def test_endpoint_rows_cover_tls_starttls_and_ssh_with_no_host_block(tmp_path):
    out = _render(_endpoint(), _attested("federal"), host="appliance-01")
    rows = out["pqc"]["crypto_inventory"]
    assets = {r["asset"] for r in rows}
    assert {"appliance-01:tls:443", "appliance-01:tls:8443", "appliance-01:tls:25", "appliance-01:ssh:encryption",
            "appliance-01:ssh:mac", "appliance-01:ssh:hostkey_algorithms", "appliance-01:ssh:22:hostkey:RSA"} <= assets
    assert out["system_info"]["platform"] == "endpoint" and "host" not in out["pqc"]
    assert out["system_info"]["collector_notes"] == [
        "not_read|endpoint|tls:9999|no TCP connection from the execution environment"]
    # the STARTTLS listener serves the ECDSA certificate; the others the RSA one
    by = {(r["asset"], r["algorithm"]) for r in rows}
    assert ("appliance-01:tls:25", "ECDSA-secp384r1") in by and ("appliance-01:tls:443", "RSA-2048") in by
    report = _evaluate(out, tmp_path)
    assert report["inventory_assets_total"] == len(rows) == 44
    assert report["inventory_assets_unrecognised"] == 0 and report["inventory_assets_quantum_vulnerable"] == 22


def test_endpoint_that_accepted_no_connection_gives_no_inventory():
    raw = ["info|platform|endpoint", "not_read|endpoint|tls:443|no TCP connection from the execution environment",
           "info|endpoint|192.0.2.10, 0 listed ports accepted a connection", "end:unreachable"]
    out = _render(lines_for(raw, "endpoint"), _attested("general"), host="saas-01")
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    assert "assessment_date" not in out["pqc"]


def test_controller_side_tasks_never_escalate():
    """The seeded template enables privilege escalation for the Linux collector. A task
    delegated to the controller runs in the execution environment, which has no sudo:
    each one must say become: false (found on the lab, 2026-12-07)."""
    import yaml
    play = yaml.safe_load((REPO / "ansible" / "playbooks" / "pqc_readiness_assessment.yml").read_text())[0]
    local = [t for t in play["tasks"] if t.get("delegate_to") == "localhost"]
    assert len(local) >= 4
    assert [t["name"] for t in local if t.get("become") is not False] == []


# ── F5 BIG-IP and Palo Alto PAN-OS: device-side collectors ───────────────────
# Fixtures built from vendor documentation (see the first line / _comment of each).
# Neither collector has run against a device.

DEVICE = ("bigip_legacy", "bigip_pqc", "panos_legacy", "panos_pqc")
TASKS = REPO / "ansible" / "tasks"


def _info(lines):
    return {l.split("|")[1]: "|".join(l.split("|")[2:]) for l in lines if l.startswith("info|")}


def test_device_fixtures_say_they_were_written_from_documentation():
    files = [p for d in DEVICE for p in sorted((FIX / d).iterdir())]
    assert len(files) == 2 * len(plugin.BIGIP_ENDPOINTS) + 2 * len(plugin.PANOS_COMMANDS)
    for p in files:
        label = json.loads(p.read_text())["_comment"] if p.suffix == ".json" else p.read_text().splitlines()[0]
        assert "WRITTEN FROM" in label and "NOT CAPTURED FROM A DEVICE" in label, p
        # documentation addresses only (RFC 5737), never a site value
        import re
        for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", p.read_text()):
            assert ip.startswith("192.0.2.") or ip in ("16.1.4", "17.5.1"), (p, ip)


def test_bigip_profile_rows_come_from_the_cipher_string_and_the_cipher_rule():
    a = _algs(_lines("bigip_legacy"))
    prof = "clientssl:/Common/clientssl-legacy"
    assert (prof, "key_establishment", "ECDHE") in a
    assert (prof, "symmetric", "AES-128-GCM") in a and (prof, "hashing", "SHA256") in a
    # a suite with no key-exchange part below TLS 1.3 is RSA key transport
    assert (prof, "key_establishment", "RSA") in a and (prof, "symmetric", "AES-256") in a
    assert (prof, "symmetric", "3DES-CBC") in a and (prof, "hashing", "SHA1") in a
    b = _algs(_lines("bigip_pqc"))
    prof = "clientssl:/Common/clientssl-pqc"
    # the hybrid group is copied as the device prints it; ECDHE is carried by the dhGroups rows
    assert (prof, "key_establishment", "X25519MLKEM768") in b and (prof, "key_establishment", "P384") in b
    assert (prof, "key_establishment", "ECDHE") not in b
    assert (prof, "symmetric", "AES-256-GCM") in b and (prof, "hashing", "SHA384") in b


def test_bigip_keyword_in_a_cipher_string_is_a_row_as_printed_and_a_note():
    lines = _lines("bigip_legacy")
    assert "alg|clientssl:/Common/clientssl-legacy|symmetric|DEFAULT|tls" in lines
    assert any(l.startswith("unparsed|ltm profile client-ssl ciphers|DEFAULT|") for l in lines)
    assert _info(lines)["clientssl:/Common/clientssl-legacy:excluded"] == "!SSLv3"
    raw = _bigip_raw("bigip_pqc")
    raw["ltm/cipher/rule"]["items"][0].update(cipher="ECDHE+AES-GCM:HIGH", dhGroups="DEFAULT", signatureAlgorithms="DEFAULT")
    a = _algs(lines_for(raw, "bigip"))
    prof = "clientssl:/Common/clientssl-pqc"
    assert {(prof, "symmetric", "ECDHE+AES-GCM"), (prof, "symmetric", "HIGH"), (prof, "key_establishment", "DEFAULT"),
            (prof, "signature", "DEFAULT")} <= a


def test_bigip_profiles_are_reported_for_the_virtual_servers_that_use_them():
    lines = _lines("bigip_legacy")
    info = _info(lines)
    assert info["clientssl:/Common/clientssl-legacy:virtual_servers"] == "/Common/vs_web"
    assert info["serverssl:/Common/serverssl:virtual_servers"] == "/Common/vs_web"
    assert info["clientssl_profiles_not_on_a_virtual_server"] == "1"
    assert not any("clientssl:/Common/clientssl|" in l or "clientssl:/Common/clientssl:" in l for l in lines)
    # with the virtual server list unread, which profile serves traffic is unknown: every profile is reported
    raw = _bigip_raw("bigip_legacy")
    raw["ltm/virtual"] = None
    lines = lines_for(raw, "bigip")
    assert "missing_cmd|GET /mgmt/tm/ltm/virtual" in lines
    assert "alg|clientssl:/Common/clientssl|symmetric|DEFAULT|tls" in lines and lines[-1] == "end:ok"


def test_bigip_tls13_is_read_from_the_profile_options():
    assert "tls13|clientssl:/Common/clientssl-legacy|no" in _lines("bigip_legacy")      # no-tlsv1.3 is set
    assert "tls13|clientssl:/Common/clientssl-pqc|yes" in _lines("bigip_pqc")           # not disabled, a TLS 1.3 suite named
    raw = _bigip_raw("bigip_pqc")
    raw["ltm/cipher/rule"]["items"][0]["cipher"] = "ECDHE-ECDSA-AES256-GCM-SHA384"
    assert "tls13|clientssl:/Common/clientssl-pqc|unknown" in lines_for(raw, "bigip")   # not disabled is not proof
    assert "tls13|mgmt:httpd|unknown" in _lines("bigip_legacy")                         # "all" names no version
    raw["sys/httpd"]["sslProtocol"] = "all -TLSv1.3"
    assert "tls13|mgmt:httpd|no" in lines_for(raw, "bigip")


def test_bigip_certificates_keys_management_and_ipsec():
    lines = _lines("bigip_pqc")
    a = _algs(lines)
    assert "cert|cert:/Common/app.crt|id-ecPublicKey||secp384r1|" in lines
    assert "not_printed|sys file ssl-cert|signature algorithm" in lines
    assert _info(lines)["expiry:cert:/Common/app.crt"] == "Jun 01 12:00:00 2027 GMT"
    assert ("key:/Common/app.key", "signature", "ECDSA-secp384r1") in a
    assert "kex|ecdh-sha2-nistp384" in lines and ("ssh:encryption", "symmetric", "aes256-ctr") in a
    assert ("ike:peer:/Common/peer-dc", "key_establishment", "ECP-384") in a
    assert ("ike:peer:/Common/peer-dc", "hashing", "PRF-HMAC-SHA-384") in a
    assert ("ike:peer:/Common/peer-dc", "signature", "ECDSA-P384") in a
    assert ("ipsec:policy:/Common/pol-dc", "symmetric", "AES-256-GCM") in a
    legacy = _lines("bigip_legacy")
    b = _algs(legacy)
    assert "cert|cert:/Common/www.crt|rsaEncryption|2048||" in legacy
    assert ("ike:peer:/Common/peer-branch", "key_establishment", "MODP-1024") in b
    assert ("ike:peer:/Common/peer-branch", "symmetric", "3DES") in b
    assert ("ipsec:policy:/Common/pol-branch", "hashing", "HMAC-SHA1") in b
    # sshd `include` states no list: the daemon defaults apply and the configuration does not print them
    assert {"not_printed|sys sshd include|KexAlgorithms", "not_printed|sys sshd include|Ciphers"} <= set(legacy)
    assert ("mgmt:httpd", "symmetric", "AES-128") in b and ("mgmt:httpd", "key_establishment", "RSA") in b


def test_bigip_unread_endpoint_is_a_note_and_a_silent_device_has_no_end_ok():
    raw = _bigip_raw("bigip_legacy")
    raw["net/ipsec/ike-peer"] = None
    raw["sys/httpd"] = "<html>401</html>"
    lines = lines_for(raw, "bigip")
    assert {"missing_cmd|GET /mgmt/tm/net/ipsec/ike-peer", "missing_cmd|GET /mgmt/tm/sys/httpd"} <= set(lines)
    assert lines[-1] == "end:ok"
    silent = lines_for({e: None for e in plugin.BIGIP_ENDPOINTS}, "bigip")
    assert "end:ok" not in silent and silent[-1] == "end:skipped"
    assert lines_for("not a mapping", "bigip")[-1] == "end:skipped"
    # a referenced cipher group that is not in the reply is on record, not skipped
    raw = _bigip_raw("bigip_pqc")
    raw["ltm/cipher/group"]["items"] = []
    assert any(l.startswith("not_read|cipher group|/Common/cg-pqc|") for l in lines_for(raw, "bigip"))
    # a reply in an unexpected shape is a note, never a crash and never a clean result
    raw = _bigip_raw("bigip_pqc")
    raw["sys/file/ssl-key"]["items"] = [{"fullPath": "/Common/x.key", "keyType": ["list"]}]
    assert any(l.startswith(("section_error|bigip_keys", "unparsed|sys file ssl-key")) for l in lines_for(raw, "bigip"))


def test_bigip_secrets_in_a_reply_never_reach_the_lines():
    raw = _bigip_raw("bigip_legacy")
    raw["ltm/profile/client-ssl"]["items"][1]["certKeyChain"][0]["passphrase"] = "$M$SECRET-PASSPHRASE"
    raw["net/ipsec/ike-peer"]["items"][0].update(presharedKey="SECRET-PSK", presharedKeyEncrypted="$M$SECRET-PSK-ENC",
                                                 phase1AuthMethod="pre-shared-key")
    lines = lines_for(raw, "bigip")
    assert not any("SECRET" in l for l in lines)
    assert _info(lines)["ike:peer:/Common/peer-branch:authentication"] == "pre-shared key"


def test_panos_tls_profiles_give_one_row_per_algorithm_set_to_yes():
    lines = _lines("panos_legacy")
    a = _algs(lines)
    svc = "ssl-tls-service-profile:shared:mgmt-tls"
    assert {(svc, "key_establishment", "RSA"), (svc, "key_establishment", "DHE"), (svc, "key_establishment", "ECDHE"),
            (svc, "symmetric", "3DES"), (svc, "symmetric", "AES-256-GCM"), (svc, "hashing", "SHA1")} <= a
    assert (svc, "symmetric", "RC4") not in a                                   # set to no
    dec = "decryption-profile:vsys1:decrypt-default"
    assert {(dec, "symmetric", "RC4"), (dec, "hashing", "MD5")} <= a
    assert "tls13|%s|no" % svc in lines and "tls13|%s|no" % dec in lines
    # a profile that states no protocol settings is at the release defaults: noted, nothing assumed
    assert any(l.startswith("not_printed|ssl-tls-service-profile|ssl-tls-service-profile:shared:portal-tls|") for l in lines)
    assert "tls13|ssl-tls-service-profile:shared:portal-tls|unknown" in lines
    assert not any(l.startswith("alg|ssl-tls-service-profile:shared:portal-tls|") for l in lines)
    strict = _lines("panos_pqc")
    assert "tls13|%s|yes" % svc in strict
    assert {x for x in _algs(strict) if x[0] == svc} == {(svc, "key_establishment", "ECDHE"), (svc, "symmetric", "AES-256-GCM"),
                                                         (svc, "hashing", "SHA384")}
    # "max" is the highest version the release supports; the configuration does not name it
    raw = _panos_raw("panos_pqc")
    raw["show config running"] = raw["show config running"].replace("<max-version>tls1-3</max-version>", "<max-version>max</max-version>")
    assert "tls13|%s|unknown" % svc in lines_for(raw, "panos")


def test_panos_certificate_key_and_signature_are_read_from_the_public_part():
    assert "cert|certificate:shared:mgmt-cert|rsaEncryption|2048||sha256WithRSAEncryption" in _lines("panos_legacy")
    assert "cert|certificate:shared:mgmt-cert|id-ecPublicKey||P-384|ecdsa-with-SHA384" in _lines("panos_pqc")
    lines = _lines("panos_legacy")
    # a certificate whose public part is not in the configuration: the stated key type, no size, and a note
    assert "alg|certificate:shared:old-cert|signature|RSA|x509" in lines
    assert any(l.startswith("unsized|certificate|certificate:shared:old-cert|") for l in lines)
    assert plugin.certificate_fields("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----") is None
    assert plugin.certificate_fields("") is None


def test_panos_ike_and_ipsec_profiles_rename_as_the_ios_parser_does():
    a = _algs(_lines("panos_legacy"))
    assert {("ike-crypto-profile:default", "symmetric", "AES-128-CBC"), ("ike-crypto-profile:default", "symmetric", "3DES"),
            ("ike-crypto-profile:default", "hashing", "HMAC-SHA1"),
            ("ike-crypto-profile:default", "key_establishment", "MODP-1024"),
            ("ipsec-crypto-profile:default", "key_establishment", "MODP-1024")} <= a
    b = _algs(_lines("panos_pqc"))
    assert {("ike-crypto-profile:ike-pq", "key_establishment", "ECP-384"),
            ("ike-crypto-profile:ike-pq", "hashing", "HMAC-SHA-384"),
            ("ipsec-crypto-profile:ipsec-pq", "symmetric", "AES-256-GCM")} <= b
    raw = _panos_raw("panos_pqc")
    raw["show config running"] = raw["show config running"].replace("<member>group20</member>", "<member>group99</member>")
    lines = lines_for(raw, "panos")
    assert "alg|ike-crypto-profile:ike-pq|key_establishment|group99|ike" in lines
    assert "unknown_group|ike-crypto-profile:ike-pq|99" in lines


def test_panos_ikev2_post_quantum_settings():
    lines = _lines("panos_pqc")
    info = _info(lines)
    # RFC 9370 additional key exchange: the KEM of each round, as the device prints it
    assert "alg|ike-crypto-profile:ike-pq:ake-1|key_establishment|ml-kem-1024|ike" in lines
    assert "alg|ipsec-crypto-profile:ipsec-pq:ake-1|key_establishment|ml-kem-1024|ike" in lines
    # RFC 8784: that it is on, the mode and the number of keys; never a key
    assert info["ike-gateway:gw-dc:pq_ppk"] == "enabled=yes negotiation-mode=mandatory keys=1"
    assert info["ike-gateway:gw-dc:pq_kem"] == "enable=yes block-vulnerable-cipher=yes"
    legacy = _info(_lines("panos_legacy"))
    assert legacy["ike-gateway:gw-branch:pq_ppk"] == "not configured"
    assert legacy["ike-gateway:gw-branch:authentication"] == "pre-shared key"


def test_panos_element_the_parser_has_no_reader_for_is_reported_by_name():
    """The IKEv2 post-quantum element names are not confirmed by vendor documentation. A setting spelt
    differently on a real firewall must be on record, not silently missed."""
    raw = _panos_raw("panos_pqc")
    cfg = raw["show config running"]
    cfg = cfg.replace("<pq-kem>", "<post-quantum-kem>").replace("</pq-kem>", "</post-quantum-kem>")
    cfg = cfg.replace("<ake><ake-1><member>ml-kem-1024</member></ake-1></ake>", "<additional-ke><round-1>x</round-1></additional-ke>")
    raw["show config running"] = cfg
    lines = lines_for(raw, "panos")
    assert "unparsed|ike gateway|ike-gateway:gw-dc|ikev2/post-quantum-kem" in lines
    assert "unparsed|ike crypto profile|ike-crypto-profile:ike-pq|additional-ke" in lines


def test_panos_management_ssh_profile():
    lines = _lines("panos_pqc")
    a = _algs(lines)
    assert "kex|ecdh-sha2-nistp384" in lines and "sshkey|ssh:mgmt:hostkey|ECDSA|384" in lines
    assert {("ssh:encryption", "symmetric", "aes256-ctr"), ("ssh:mac", "hashing", "hmac-sha2-512")} <= a
    # no profile selected: the service runs on the release defaults, which the configuration does not print
    assert "not_printed|deviceconfig system ssh|mgmt server-profile" in _lines("panos_legacy")


def test_panos_secrets_in_the_configuration_never_reach_the_lines():
    for fixture in ("panos_legacy", "panos_pqc"):
        assert "PLACEHOLDER-NOT-A-KEY" in _panos_raw(fixture)["show config running"]
        lines = _lines(fixture)
        assert not any("PLACEHOLDER" in l or "BEGIN CERTIFICATE" in l or "ppk-1" in l for l in lines)


def test_panos_configuration_that_was_not_returned_gives_no_end_ok():
    ok = _panos_raw("panos_legacy")
    for bad in (None, "", "<response status=\"error\"><msg>Invalid credentials</msg></response>", "<not-xml",
                "<!DOCTYPE x [<!ENTITY e \"x\">]>" + ok["show config running"]):
        lines = lines_for({"show config running": bad, "show system info": ok["show system info"]}, "panos")
        assert "missing_cmd|show config running" in lines and lines[-1] == "end:skipped", bad
    # the version read is separate: without it the configuration is still read, and the gap is noted
    lines = lines_for({"show config running": ok["show config running"], "show system info": None}, "panos")
    assert "missing_cmd|show system info" in lines and lines[-1] == "end:ok"
    assert lines_for(["not", "a", "mapping"], "panos")[-1] == "end:skipped"


def test_template_text_from_a_load_balancer_or_firewall_never_leaves_the_parser():
    raw = _bigip_raw("bigip_pqc")
    raw["ltm/cipher/rule"]["items"][0].update(cipher=HOSTILE, dhGroups=HOSTILE)
    raw["ltm/virtual"]["items"][0]["fullPath"] = HOSTILE
    raw["sys/sshd"]["include"] = "KexAlgorithms %s" % HOSTILE
    raw["sys/file/ssl-cert"]["items"][0]["expirationString"] = HOSTILE
    pan = _panos_raw("panos_pqc")
    pan["show config running"] = pan["show config running"].replace("ml-kem-1024", HOSTILE).replace(
        'name="ike-pq"', 'name="%s"' % HOSTILE.replace("'", "&apos;")).replace("aes256-ctr", HOSTILE)
    for lines in (lines_for(raw, "bigip"), lines_for(pan, "panos")):
        assert lines[-1] == "end:ok"
        assert not any("{" in l or "}" in l or "lookup" in l for l in lines), [l for l in lines if "{" in l]
        assert any(l.startswith("unsafe_name|") for l in lines)


def test_api_replies_keeps_only_a_successful_reply_of_the_expected_type():
    results = [
        {"item": {"name": "sys/httpd", "path": "sys/httpd"}, "status": 200, "json": {"sslProtocol": "all"}, "content": "{}"},
        {"item": {"name": "sys/sshd", "path": "sys/sshd"}, "status": 401, "json": {"code": 401}},
        {"item": {"name": "ltm/virtual", "path": "x"}, "status": -1, "msg": "connection refused"},
        {"item": {"name": "ltm/cipher/rule"}, "status": 200, "content": "<html>"},
        "not a result",
    ]
    assert plugin.pqc_api_replies(results, "json") == {"sys/httpd": {"sslProtocol": "all"}, "sys/sshd": None,
                                                       "ltm/virtual": None, "ltm/cipher/rule": None}
    assert plugin.pqc_api_replies(results, "content")["ltm/cipher/rule"] == "<html>"
    assert plugin.pqc_api_replies(None, "json") == {}
    assert lines_for(plugin.pqc_api_replies(results[1:], "json"), "bigip")[-1] == "end:skipped"


def test_device_collectors_are_read_only_hide_their_requests_and_carry_no_site_value():
    import re
    import yaml
    bigip = yaml.safe_load((TASKS / "collect_pqc_bigip_facts.yml").read_text())
    panos = yaml.safe_load((TASKS / "collect_pqc_panos_facts.yml").read_text())
    calls = [t for t in bigip if "ansible.builtin.uri" in t]
    assert len(calls) == 1 and calls[0]["ansible.builtin.uri"]["method"] == "GET"
    assert [i["name"] for i in calls[0]["loop"]] == list(plugin.BIGIP_ENDPOINTS)
    assert all("{{" not in i["path"] for i in calls[0]["loop"])                       # the endpoint list is fixed
    peer = next(i for i in calls[0]["loop"] if i["name"] == "net/ipsec/ike-peer")
    assert "$select=" in peer["path"] and "preshared" not in peer["path"].lower()     # the key is not requested
    pcalls = [t for t in panos if "ansible.builtin.uri" in t]
    assert len(pcalls) == 1 and pcalls[0]["ansible.builtin.uri"]["body"]["type"] == "op"
    assert [i["name"] for i in pcalls[0]["loop"]] == list(plugin.PANOS_COMMANDS)
    assert all(i["cmd"].startswith("<show>") and i["cmd"].endswith("</show>") for i in pcalls[0]["loop"])
    for tasks in (bigip, panos):
        text = json.dumps(tasks)
        assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
        assert "tmsh" not in text and "commit" not in text.lower() and "type: config" not in text
        for t in tasks:
            if "ansible.builtin.uri" in t or "Discard" in t["name"] or "Stop when" in t["name"]:
                assert t.get("no_log") is True, t["name"]
            if t.get("delegate_to") == "localhost":
                assert t.get("become") is False, t["name"]
        assert tasks[-1]["name"] == "Discard the raw API replies"
    assert "password" not in json.dumps([i for i in calls[0]["loop"]]).lower()


def test_playbook_selects_the_device_collectors_from_the_inventory():
    import yaml
    play = yaml.safe_load((REPO / "ansible" / "playbooks" / "pqc_readiness_assessment.yml").read_text())[0]
    assert play["vars"]["pqc_bigip_network_os"][0] == "f5networks.f5_bigip.bigip"
    assert play["vars"]["pqc_panos_network_os"][0] == "paloaltonetworks.panos.panos"
    inc = {t["when"]: t["ansible.builtin.include_tasks"] for t in play["tasks"]
           if isinstance(t.get("when"), str) and isinstance(t.get("ansible.builtin.include_tasks"), str)}
    assert inc["pqc_platform_resolved == 'bigip'"] == "../tasks/collect_pqc_bigip_facts.yml"
    assert inc["pqc_platform_resolved == 'panos'"] == "../tasks/collect_pqc_panos_facts.yml"


@pytest.mark.parametrize("fixture", DEVICE)
def test_device_rows_state_their_protocol_and_reach_the_mapper(fixture):
    lines = _lines(fixture)
    for line in lines:
        if line.startswith("alg|"):
            assert line.split("|")[4] in _PROTOCOLS, line
    out = _render(lines, _attested("federal"), host="dev-01")
    rows = out["pqc"]["crypto_inventory"]
    assert rows and all(r["protocol"] in _PROTOCOLS and r["asset"].startswith("dev-01:") for r in rows)
    assert out["system_info"]["platform"] == fixture.split("_")[0]
    assert out["system_info"]["collector_ok"] is True
    notes = out["system_info"]["collector_notes"]
    assert any(n.startswith("not_printed|") for n in notes)          # what the configuration does not state is on record
    assert {r["protocol"] for r in rows if ":ike" in r["asset"] or r["asset"].split(":")[1].startswith(("ike", "ipsec"))} == {"ike"}


@pytest.mark.parametrize("fixture,unrecognised", [
    ("bigip_legacy", {"DEFAULT"}), ("bigip_pqc", set()), ("panos_legacy", set()), ("panos_pqc", set())])
@pytest.mark.parametrize("profile", ("general", "federal", "nss"))
def test_policy_classifies_the_device_fixture_names(fixture, unrecognised, profile, tmp_path):
    opa_input = _render(_lines(fixture), _attested(profile))
    report = _evaluate(opa_input, tmp_path)
    assert report["profile"] == profile
    assert report["inventory_assets_total"] == len(opa_input["pqc"]["crypto_inventory"]) > 0
    # the only name the policy cannot classify is a cipher-string keyword the configuration does not expand
    assert {c["algorithm"] for c in report["inventory_classification"] if c["class"] == "unrecognised"} == unrecognised
    assert ("data.unrecognised_algorithm" in report["failed_control_ids"]) == bool(unrecognised)
    assert "data.input_contract_and_inventory_evidence" not in report["failed_control_ids"]


def test_policy_decides_on_the_device_rows(tmp_path):
    """The collectors only name what is configured. Hybrid or not, allowed or not is the policy's answer."""
    r = _evaluate(_render(_lines("bigip_pqc"), _attested("general"), host="lb-01"), tmp_path)
    cls = {(c["asset"], c["algorithm"]): c["class"] for c in r["inventory_classification"]}
    assert cls[("lb-01:clientssl:/Common/clientssl-pqc", "X25519MLKEM768")] == "hybrid"
    assert cls[("lb-01:clientssl:/Common/clientssl-pqc", "P384")] == "quantum_vulnerable"
    assert r["compliant"] is True and r["violations"] == []
    r = _evaluate(_render(_lines("panos_pqc"), _attested("general"), host="fw-01"), tmp_path)
    cls = {(c["asset"], c["algorithm"]): c["class"] for c in r["inventory_classification"]}
    assert cls[("fw-01:ike-crypto-profile:ike-pq:ake-1", "ml-kem-1024")] == "post_quantum"
    assert cls[("fw-01:ike-crypto-profile:ike-pq", "ECP-384")] == "quantum_vulnerable"
    assert r["compliant"] is True
    for fixture, expected in (("bigip_legacy", ("MODP-1024", "3DES-CBC")), ("panos_legacy", ("MODP-1024", "RC4", "MD5"))):
        r = _evaluate(_render(_lines(fixture), _attested("nss")), tmp_path)
        assert r["compliant"] is False
        assert {"data.undersized_public_key", "data.disallowed_symmetric_or_hash", "data.cnsa_suite_algorithms"} <= set(r["failed_control_ids"])
        for name in expected:
            assert any("'%s'" % name in v for v in r["violations"]), name
        # library module v1.2 does not apply the EO 14412 / OMB M-26-15 controls to a national security system
        assert not [c for c in r["failed_control_ids"] if c.startswith("federal.")]
        # under the federal profile, a profile on a virtual server, or a service profile, without TLS 1.3
        # overrides the attestation
        federal = _evaluate(_render(_lines(fixture), _attested("federal")), tmp_path)
        assert "federal.tls_1_3_supported" in federal["failed_control_ids"]
