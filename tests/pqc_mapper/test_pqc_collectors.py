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
import re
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


@pytest.mark.parametrize("reply", [
    "Command authorization failed.\n",                                   # TACACS+ command authorization, no "%"
    "show crypto pki certificates verbose\n% Authorization failed.\n",
    "Command rejected: not permitted in this view\n",                    # parser view without the command
    "% Permission denied\n",
    "% Access denied\n",
    "% Not authorized to run this command\n",
    "show crypto pki certificates verbose\n                    ^\n% Invalid input detected at '^' marker.\n",
    "% Incomplete command.\n",
    "% Ambiguous command:  \"show crypto pki certificates verbose\"\n",
    "% Unknown command or computer name, or unable to find computer address\n",
    "%Error opening the certificate store\n",
    "% PKI Error: the subsystem is not ready\n",
    "ERROR: command failed\n",
])
def test_ios_any_refusal_reply_is_a_missing_command_never_an_empty_answer(reply):
    """A refusal parsed as output gives no certificate row and looks like a device with no
    certificates. Every refusal form IOS prints (parser, AAA, error) is missing_cmd."""
    raw = _ios_raw("ios_legacy")
    raw["show crypto pki certificates verbose"] = reply
    lines = lines_for(raw, "ios")
    assert "missing_cmd|show crypto pki certificates verbose" in lines
    assert not [l for l in lines if l.startswith("cert|pki:")]


def test_ios_data_lines_that_begin_with_percent_are_output_not_a_refusal():
    """`show crypto key mypubkey all` prints "% Key pair was generated at: ..." as data."""
    for fixture in ("ios_legacy", "ios_cnsa"):
        raw = _ios_raw(fixture)
        assert any(l.startswith("% Key pair") for l in raw["show crypto key mypubkey all"].splitlines())
        for command, text in raw.items():
            assert not plugin._ios_refused(text), (fixture, command)
        assert not [l for l in lines_for(raw, "ios") if l.startswith("missing_cmd|")], fixture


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


# The gaps the site in these tests accepts (pqc_accepted_gaps):
# - linux: the site the captures were taken at supplied no key store passwords, knowingly; the two
#   protected stores in each Linux capture are gaps it accepts. Without this the captured collections
#   are incomplete (test_linux_capture_without_the_sites_acceptance_is_incomplete).
# - cbom: the CBOMs imported in these tests describe an application and hosts without an SSH server, so
#   they hold no SSH asset, and a CBOM states nothing about a class it holds no asset of. The site
#   accepts that for SSH; without it the import is incomplete (test_pqc_cbom.py,
#   test_a_cbom_with_no_asset_of_a_required_class_is_incomplete).
# - aap: the API fixture holds one gateway service node record with no address, so that the reader is
#   seen to report it (unparsed|aap|gateway service node). A record the reader drops makes the collection
#   incomplete; the test site accepts that one (test_aap_a_record_the_reader_drops_is_incomplete).
CAPTURE_SITE_ACCEPTED_GAPS = {"linux": ["keystore"], "cbom": ["cbom|ssh_host_keys", "cbom|ssh_kex"],
                              "aap": ["unparsed|aap"]}


def _attested(profile=None, **federal):
    """The site's declarations: attestations, the profile, and the gaps it accepts (above)."""
    d = json.loads((FIX / "attestations_all_true.json").read_text())
    d.pop("_comment")
    d["pqc_accepted_gaps"] = CAPTURE_SITE_ACCEPTED_GAPS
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


# The RHEL 10 capture has one listed listener the collector could not read: 9443 offers only RSA key
# transport, which RHEL 10's DEFAULT policy refuses, so no handshake completed and no suite came back.
# A listed port that was not read makes the WHOLE collection incomplete (fail closed): the mapper files
# no inventory from it and the policy reports the host as not assessed. The capture is kept exactly as
# taken and tested as that below (_linux_as_captured). The row-level tests need a complete collection,
# so they read a DERIVED set: the same capture with that listener's two lines taken out. Derived here,
# in code, from the captured file, so the two cannot drift; it is not a second capture. A fresh RHEL 10
# capture in which every listed port is readable replaces this when one is taken.
UNREAD_LISTENER = {"linux_rhel10": ("tls|9443|", "tls13|tls:9443|")}


def _linux_as_captured(name):
    return lines_for(_linux_raw(name), "linux")


def _linux(name):
    unread = UNREAD_LISTENER.get(name)
    raw = _linux_raw(name)
    return lines_for([l for l in raw if not (unread and l.startswith(unread))], "linux")


def test_linux_capture_without_the_sites_acceptance_is_incomplete():
    """A key store that needs a password and was not opened is evidence not read: incomplete unless the
    site accepts that gap (pqc_accepted_gaps), by kind or by store."""
    site = _attested("federal")
    site.pop("pqc_accepted_gaps")
    out = _render(_linux("linux_rhel9"), site, host="web-01")
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    assert out["system_info"]["collector_incomplete"] == [
        "not_read|keystore|/etc/app-trust.truststore|no certificate can be read without the store password",
        "not_read|keystore|/opt/app/conf/protected.p12|no certificate can be read without the store password"]
    site["pqc_accepted_gaps"] = {"linux": ["keystore|/etc/app-trust.truststore"]}
    out = _render(_linux("linux_rhel9"), site, host="web-01")
    assert out["system_info"]["collector_incomplete"] == [
        "not_read|keystore|/opt/app/conf/protected.p12|no certificate can be read without the store password"]
    site["pqc_accepted_gaps"] = {"windows": ["keystore"]}          # another platform's list accepts nothing here
    assert _render(_linux("linux_rhel9"), site, host="web-01")["system_info"]["collector_ok"] is False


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


def test_linux_listener_that_refused_the_handshake_makes_the_collection_incomplete(tmp_path):
    # RHEL 10's DEFAULT policy does not offer RSA key transport, so the 9443 listener gave no suite.
    # The capture says so in the collector's older spelling; the mapper reads it as "not read", never as a row.
    assert "tls|9443|unknown|unknown|no" in _linux_raw("linux_rhel10")
    lines = _linux_as_captured("linux_rhel10")
    assert "tls|9443|unknown|unknown|no" in lines and "tls13|tls:9443|unknown" in lines
    assert not any(l.startswith("alg|tls:9443|") for l in lines)
    assert "tls|8443|X25519MLKEM768|TLSv1.3|negotiated" in lines     # what was read is still there
    out = _render(lines, _attested("federal"), host="web-01")
    assert out["system_info"]["collector_ok"] is False
    assert out["system_info"]["collector_incomplete"] == ["tls_unprobed|9443"]
    assert out["pqc"]["crypto_inventory"] == []                       # no inventory from partial evidence
    report = _evaluate(out, tmp_path)
    assert report["compliant"] is False


def test_the_derived_rhel10_set_is_the_capture_minus_the_unread_listener_only():
    raw = _linux_raw("linux_rhel10")
    dropped = [l for l in raw if l.startswith(UNREAD_LISTENER["linux_rhel10"])]
    assert dropped == ["tls|9443|unknown|unknown|no", "tls13|tls:9443|unknown"]
    assert _linux("linux_rhel10") == lines_for([l for l in raw if l not in dropped], "linux")
    assert "end:ok" in _linux("linux_rhel10") and UNREAD_LISTENER.keys() == {"linux_rhel10"}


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


@pytest.mark.parametrize("fixture,unrecognised", [("linux_rhel9", []), ("linux_rhel10", [])])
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


def test_linux_key_file_or_store_that_could_not_be_read_is_never_a_row():
    # what the collector emits for an authorized_keys file that holds no key, an oversized one and a
    # database certutil cannot list (the oversized file and the database produced for real in a ubi9
    # container, 2026-12-05)
    held_no_key = "sshkey|/home/bob/.ssh/authorized_keys|unparsable|"
    oversized = "not_read|authorized_keys|/home/erin/.ssh/authorized_keys|too_large"
    nss = "not_read|nss|/etc/brokennss|certutil could not list the database"
    read = "sshkey|/home/frank/.ssh/authorized_keys|ED25519|256"
    site = dict(_attested("general"), pqc_accepted_gaps={"linux": ["nss"]})     # the site accepts the database
    out = _render(lines_for([held_no_key, nss, read, "end:ok"], "linux"), site, host="web-01")
    assert [r["asset"] for r in out["pqc"]["crypto_inventory"]] == ["web-01:/home/frank/.ssh/authorized_keys"]
    assert out["system_info"]["collector_notes"] == ["unparsable|sshkey|/home/bob/.ssh/authorized_keys", nss]
    # an authorized_keys file that was not read leaves the SSH key class incomplete: no row at all
    out = _render(lines_for([held_no_key, oversized, nss, read, "end:ok"], "linux"), site, host="web-01")
    assert out["pqc"]["crypto_inventory"] == [] and out["system_info"]["collector_incomplete"] == [oversized]
    assert oversized in out["system_info"]["collector_notes"]
    # not accepted, the database that could not be listed is incomplete too
    out = _render(lines_for([held_no_key, nss, read, "end:ok"], "linux"), _attested("general"), host="web-01")
    assert out["system_info"]["collector_incomplete"] == [nss]


# ── Endpoint: TLS, STARTTLS and SSH handshakes from the execution environment, no login ──

# The endpoint capture lists a port nothing answered on (9999: no TCP connection from the execution
# environment). A listed port that was not read makes the WHOLE collection incomplete (fail closed), as a
# Linux listener that could not be read does: the capture is kept exactly as taken and tested as that
# (test_endpoint_capture_with_a_listed_port_not_read_is_incomplete). The row-level tests need a complete
# read, so they use a DERIVED set: the same capture with that one not_read line taken out, derived here in
# code from the captured file so the two cannot drift, and held to that difference by a test.
ENDPOINT_UNREAD_PORT = "not_read|endpoint|tls:9999|"


def _endpoint_as_captured():
    return lines_for(_linux_raw("endpoint_rhel9"), "endpoint")


def _endpoint():
    return lines_for([l for l in _linux_raw("endpoint_rhel9") if not l.startswith(ENDPOINT_UNREAD_PORT)], "endpoint")


def test_endpoint_capture_with_a_listed_port_not_read_is_incomplete(tmp_path):
    lines = _endpoint_as_captured()
    assert "not_read|endpoint|tls:9999|no TCP connection from the execution environment" in lines
    assert lines[-1] == "end:ok"                                     # the other three listed ports answered
    out = _render(lines, _attested("federal"), host="appliance-01")
    assert out["system_info"]["collector_ok"] is False
    assert out["system_info"]["collector_incomplete"] == [
        "not_read|endpoint|tls:9999|no TCP connection from the execution environment"]
    assert out["pqc"]["crypto_inventory"] == []
    assert _evaluate(out, tmp_path)["compliant"] is False


def test_the_derived_endpoint_set_is_the_capture_minus_the_unread_port_only():
    raw = _linux_raw("endpoint_rhel9")
    dropped = [l for l in raw if l.startswith(ENDPOINT_UNREAD_PORT)]
    assert dropped == ["not_read|endpoint|tls:9999|no TCP connection from the execution environment"]
    assert _endpoint() == lines_for([l for l in raw if l not in dropped], "endpoint")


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
    assert "ansible.builtin.assert" in tasks[0] and len(tasks[0]["ansible.builtin.assert"]["that"]) == 4
    # a caller that has resolved and checked the address passes the name for the handshake only
    assert tasks[1]["environment"]["PQC_EP_SNI"] == "{{ _pqc_ep_sni }}"
    assert 'xtra="$sni -starttls ${spec#*/}"' in tasks[1]["shell"] and "-servername $PQC_EP_SNI" in tasks[1]["shell"]


def test_endpoint_rows_cover_tls_starttls_and_ssh_with_no_host_block(tmp_path):
    out = _render(_endpoint(), _attested("federal"), host="appliance-01")
    rows = out["pqc"]["crypto_inventory"]
    assets = {r["asset"] for r in rows}
    assert {"appliance-01:tls:443", "appliance-01:tls:8443", "appliance-01:tls:25", "appliance-01:ssh:encryption",
            "appliance-01:ssh:mac", "appliance-01:ssh:hostkey_algorithms", "appliance-01:ssh:22:hostkey:RSA"} <= assets
    assert out["system_info"]["platform"] == "endpoint" and "host" not in out["pqc"]
    assert out["system_info"]["collector_ok"] is True and out["system_info"]["collector_notes"] == []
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


# ── Ansible Automation Platform control plane: endpoints from the API, read over the network ──

AAP_URL = "https://aap.example.com"


def _aap_api():
    doc = json.loads((FIX / "aap_api_results.json").read_text())
    assert "WRITTEN FROM" in doc["_comment"] and "NOT CAPTURED FROM" in doc["_comment"]
    return doc["results"]


# No DNS in a unit test: the names the tests use resolve from this table, anything else to nothing.
AAP_DNS = {"rebind.example.com": ["127.0.0.1"], "meta.example.com": ["169.254.169.254"],
           "mixed.example.com": ["192.0.2.60", "127.0.0.1"], "nat64.example.com": ["64:ff9b::7f00:1"],
           "inside.example.net": ["192.0.2.77"], "split.example.net": ["192.0.2.78", "198.51.100.9"],
           "aap.example.com": ["192.0.2.10", "192.0.2.110"], "db.example.com": ["2001:db8::5432"]}


def _aap_dns(host):
    """Every other placeholder name resolves to one documentation address; gone.* does not resolve."""
    if host in AAP_DNS:
        return AAP_DNS[host]
    if host.startswith("gone.") or not host.endswith((".example.com", ".example.net")):
        return []
    return ["192.0.2.250"]


plugin._aap_resolve = _aap_dns


def _aap_plan(api=None, **settings):
    s = {"url": AAP_URL, "have_token": True, "read_mesh": True, "database_host": "db.example.com",
         "database_port": 5432, "extra_endpoints": [], "allowed_endpoints": ["example.com", "2001:db8::/32"]}
    s.update(settings)
    return plugin.pqc_aap_plan(_aap_api() if api is None else api, s)


def _aap_read(host, ports, group="X25519", pq="refused", down=()):
    """What collect_pqc_endpoint_facts.yml returns for one host, in the shape of captured/endpoint_rhel9.txt."""
    raw = ["info|platform|endpoint", "info|probed_from|the execution environment, OpenSSL 3.5.8"]
    up = 0
    for spec in ports:
        p = spec.split("/")[0]
        if p in down:
            raw.append("not_read|endpoint|tls:%s|no TCP connection from the execution environment" % p)
            continue
        up += 1
        raw += ["tls|%s|%s|TLSv1.3|%s" % (p, group, pq), "tlssuite|%s|TLSv1.3|TLS_AES_256_GCM_SHA384" % p,
                "tls13|tls:%s|yes" % p, "cert|tls:%s|rsaEncryption|4096||sha256WithRSAEncryption" % p]
    raw += ["info|endpoint|%s, %d listed ports accepted a connection" % (host, up), "end:ok" if up else "end:unreachable"]
    return {"host": host, "lines": lines_for(raw, "endpoint")}


def _aap_lines(plan=None, skip=("hub1.example.com",), ssh=True):
    """The whole collector result: every planned host read except `skip`; exec2 refuses the connection
    and the gateway negotiates the ML-KEM hybrid."""
    plan = plan or _aap_plan()
    reads = []
    for ep in plan["endpoints"]:
        if ep["host"] in skip:
            continue
        hybrid = ep["host"] == "aap.example.com"
        reads.append(_aap_read(ep["host"], ep["ports"], group="X25519MLKEM768" if hybrid else "X25519",
                               pq="negotiated" if hybrid else "refused",
                               down=("27200",) if ep["host"] == "exec2.example.com" else ()))
    client = (CAPTURED / "ssh_client_openssh_10.txt").read_text().splitlines() if ssh else None
    return lines_for({"plan": plan, "reads": reads, "ssh_client": client}, "aap")


def test_aap_endpoints_come_from_the_api_records_and_the_variables():
    plan = _aap_plan()
    got = {(e["host"], p): e["roles"][p.split("/")[0]] for e in plan["endpoints"] for p in e["ports"]}
    assert got == {
        ("aap.example.com", "443"): "gateway",                       # the platform URL
        ("controller1.example.com", "8443"): "controller",           # service_port on each node of the cluster
        ("controller2.example.com", "8443"): "controller",
        ("hub1.example.com", "8444"): "hub",
        ("[2001:db8::45]", "8445"): "eda",                           # two services, one port: read once
        ("controller1.example.com", "27199"): "mesh-control",        # listener_port of the instance record
        ("hop1.example.com", "27199"): "mesh-hop",
        ("exec1.example.com", "27199"): "mesh-execution",
        ("exec2.example.com", "27200"): "mesh-execution",
        ("db.example.com", "5432/postgres"): "database",             # the variable; the API does not list it
    }
    notes = [l for l in plan["lines"] if not l.startswith("info|")]
    assert notes == [
        "unparsed|aap|gateway service node|no address or service_cluster",
        # a path the platform records as having no TLS: a note AND a row for the policy
        "not_read|endpoint|tls:gateway:gw1.example.com:8446|recorded by the gateway as is_service_https: false. "
        "The connection itself was not observed",
        "tls|gateway:gw1.example.com:8446|plaintext|none",
        "not_read|endpoint|tls:mesh-execution:exec3.example.com:27199|recorded by the controller with protocol ws. "
        "The connection itself was not observed",
        "tls|mesh-execution:exec3.example.com:27199|plaintext|none",
        "read_elsewhere|aap|credential:3|holds a private key. The API returns it encrypted, so its algorithm is read "
        "on the managed node from authorized_keys by the Linux collector, not here",
        "read_elsewhere|aap|credential:4|holds a private key and a signed certificate. The API returns it encrypted, so "
        "its algorithm is read on the managed node from authorized_keys by the Linux collector, not here",
    ]
    info = dict(l.split("|")[1:3] for l in plan["lines"] if l.startswith("info|"))
    assert info["aap_allowed_endpoints"] == "2001:db8::/32, aap.example.com, example.com"
    assert info["aap_instances"] == "2 control, 3 execution, 1 hop, of which 5 with a mesh listener"
    assert info["aap_instance_groups"] == "3, 1 of them container groups"
    assert info["aap_controller"] == "version 4.7.2, ha True"
    assert info["aap_machine_credentials"] == ("4: 1 with no key, certificate or password, 1 with a password, "
                                               "2 with a private key, 1 with a signed certificate")


def test_aap_plan_never_carries_a_credential_name_or_a_secret_field():
    api = _aap_api()
    for r in api:
        if r["item"]["key"] == "controller_credentials":
            r["json"]["results"][0]["inputs"]["ssh_key_data"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"
    text = json.dumps(_aap_plan(api))
    assert "BEGIN" not in text and "AAAA" not in text and "encrypted$" not in text
    assert "linux key" not in text and "netops" not in text and "ansible" not in text


def test_aap_without_a_token_reads_the_url_and_the_variables_and_says_so():
    plan = _aap_plan(api=[], have_token=False, extra_endpoints=[
        {"role": "controller", "host": "192.0.2.50", "port": 8443},
        {"role": "mesh-hop", "host": "hop9.example.com", "port": "27199"},
        {"role": "hub", "host": "bad host; id", "port": 443}, "not a mapping"])
    # what the operator names is read without being in the allowlist: it is not taken from the API
    assert [(e["host"], e["ports"]) for e in plan["endpoints"]] == [
        ("aap.example.com", ["443"]), ("db.example.com", ["5432/postgres"]), ("192.0.2.50", ["8443"]),
        ("hop9.example.com", ["27199"])]
    # the reader is given the checked address; the name is kept for the handshake and the asset
    assert [(e["connect"], e["servername"]) for e in plan["endpoints"]] == [
        ("192.0.2.10", "aap.example.com"), ("[2001:db8::5432]", "db.example.com"), ("192.0.2.50", ""),
        ("192.0.2.250", "hop9.example.com")]
    assert ("info|aap_pinned_addresses|aap.example.com=192.0.2.10, db.example.com=[2001:db8::5432], "
            "hop9.example.com=192.0.2.250") in plan["lines"]
    assert "not_read|aap|api|no API token, aap_token is not set: endpoints come from the URL and the variables only" in plan["lines"]
    assert "not_read|aap|hub endpoint|the host, port or STARTTLS protocol on record is not one the reader accepts" in plan["lines"]
    assert "not_read|aap|extra endpoint|an entry of pqc_aap_extra_endpoints is not a mapping" in plan["lines"]


@pytest.mark.parametrize("status, body, note", [
    (401, {"detail": "x"}, "not_read|aap|api controller_instances|HTTP status 401"),
    (-1, None, "not_read|aap|api controller_instances|HTTP status -1"),
    (200, {"detail": "x"}, "not_read|aap|api controller_instances|the answer has no results list"),
    (200, {"next": "/api/controller/v2/instances/?page=2", "results": []},
     "truncated|aap|api controller_instances|more records than one page, the rest were not read"),
])
def test_aap_api_read_that_failed_or_was_cut_is_a_note(status, body, note):
    api = [dict(r, status=status, json=body) if r["item"]["key"] == "controller_instances" else r for r in _aap_api()]
    plan = _aap_plan(api)
    assert note in plan["lines"]
    if status != 200 or "results" not in (body or {}):
        assert not any("mesh" in r for e in plan["endpoints"] for r in e["roles"].values())


def test_aap_hostile_api_strings_never_reach_an_endpoint_or_a_line():
    api = _aap_api()
    for r in api:
        if r["item"]["key"] == "gateway_service_nodes":
            r["json"]["results"][1]["address"] = "x; " + HOSTILE
        if r["item"]["key"] == "controller_instances":
            r["json"]["results"][2]["hostname"] = HOSTILE
            r["json"]["results"][3]["node_type"] = HOSTILE
        if r["item"]["key"] == "controller_ping":
            r["json"]["version"] = HOSTILE
    plan = _aap_plan(api)
    text = json.dumps(plan)
    assert "lookup" not in text and "{{" not in text
    assert ("exec1.example.com", "mesh-node") in {(e["host"], r) for e in plan["endpoints"] for r in e["roles"].values()}
    assert "lookup" not in "\n".join(_aap_lines(plan))


def test_aap_every_planned_endpoint_is_a_row_read_or_unreadable():
    lines = _aap_lines()
    tls = {l.split("|")[1]: l.split("|")[2] for l in lines if l.startswith("tls|")}
    assert tls == {
        "gateway:aap.example.com:443": "X25519MLKEM768",
        "controller:controller1.example.com:8443": "X25519", "controller:controller2.example.com:8443": "X25519",
        "mesh-control:controller1.example.com:27199": "X25519",
        "hub:hub1.example.com:8444": "unreadable",                  # the reader returned nothing for this host
        "eda:[2001:db8::45]:8445": "X25519",
        "mesh-hop:hop1.example.com:27199": "X25519", "mesh-execution:exec1.example.com:27199": "X25519",
        "mesh-execution:exec2.example.com:27200": "unreadable",     # no TCP connection
        "database:db.example.com:5432": "X25519",
        "gateway:gw1.example.com:8446": "plaintext",                # is_service_https false
        "mesh-execution:exec3.example.com:27199": "plaintext",      # receptor protocol ws
    }
    assert "not_read|endpoint|tls:hub:hub1.example.com:8444|the endpoint reader returned nothing for this host" in lines
    assert "not_read|endpoint|tls:mesh-execution:exec2.example.com:27200|no TCP connection from the execution environment" in lines
    assert "cert|tls:gateway:aap.example.com:443|rsaEncryption|4096||sha256WithRSAEncryption" in lines
    assert "tls13|tls:database:db.example.com:5432|yes" in lines
    assert ("tls:eda:[2001:db8::45]:8445", "symmetric", "AES-256-GCM") in _algs(lines)
    assert lines[-2:] == ["info|aap_endpoints|12 connection paths on record, 9 hosts to read, "
                          "7 hosts answered on at least one port", "end:ok"]
    assert lines.count("info|platform|aap") == 1 and "info|platform|endpoint" not in lines


def test_aap_with_no_endpoint_answering_gives_no_inventory():
    plan = _aap_plan(api=[])
    reads = [_aap_read(e["host"], e["ports"], down=tuple(p.split("/")[0] for p in e["ports"])) for e in plan["endpoints"]]
    lines = lines_for({"plan": plan, "reads": reads, "ssh_client": None}, "aap")
    assert lines[-1] == "end:unreachable"
    assert "not_read|aap|ssh_client|ssh -G did not run in the execution environment, package openssh-clients" in lines
    out = _render(lines, _attested("general"), host="aap-control-plane")
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []


def test_aap_ssh_client_settings_are_filed_by_usage_with_the_kex_rename():
    algs = _algs(_aap_lines())
    assert ("ssh_client:kex", "key_establishment", "mlkem768x25519-sha256") in algs
    assert ("ssh_client:kex", "key_establishment", "DH-group14-sha256") in algs
    assert not any(a[2].startswith("diffie-hellman") for a in algs)
    assert ("ssh_client:encryption", "symmetric", "aes256-gcm@openssh.com") in algs
    assert ("ssh_client:mac", "hashing", "hmac-sha2-256") in algs
    assert ("ssh_client:hostkey_algorithms", "signature", "ssh-ed25519") in algs
    assert ("ssh_client:pubkey_algorithms", "signature", "rsa-sha2-512") in algs
    # an older client prints pubkeyacceptedkeytypes; a keyword it does not print is a note
    old = lines_for({"plan": _aap_plan(api=[]), "reads": [], "ssh_client": [
        "kexalgorithms curve25519-sha256,diffie-hellman-group14-sha1", "pubkeyacceptedkeytypes ssh-rsa"]}, "aap")
    assert ("ssh_client:pubkey_algorithms", "signature", "ssh-rsa") in _algs(old)
    assert "not_printed|ssh -G|ssh_client:mac" in old and old[-1] == "end:unreachable"


def test_aap_rows_reach_the_mapper_and_the_policy_decides(tmp_path):
    out = _render(_aap_lines(), _attested("federal"), host="aap-control-plane")
    rows = out["pqc"]["crypto_inventory"]
    by = {(r["asset"], r["usage"], r["algorithm"]): r for r in rows}
    gw = by[("aap-control-plane:tls:gateway:aap.example.com:443", "key_establishment", "X25519MLKEM768")]
    assert gw["protocol"] == "tls" and gw["client_offered_pqc"] is True
    bad = by[("aap-control-plane:tls:mesh-execution:exec2.example.com:27200", "key_establishment", "unreadable")]
    assert "client_offered_pqc" not in bad                           # nothing was measured, so nothing is claimed
    assert ("aap-control-plane:tls:database:db.example.com:5432", "signature", "RSA-4096") in by
    assert by[("aap-control-plane:ssh_client:kex", "key_establishment", "curve25519-sha256")]["protocol"] == "ssh"
    assert out["system_info"]["platform"] == "aap" and "host" not in out["pqc"]
    assert out["system_info"]["collector_info"]["aap_controller"] == "version 4.7.2, ha True"
    # the four endpoints not read are rows here; the two credentials are read on the managed nodes
    assert len([n for n in out["system_info"]["collector_notes"] if n.startswith("not_read|endpoint|")]) == 4
    assert len([n for n in out["system_info"]["collector_notes"] if n.startswith("read_elsewhere|aap|credential:")]) == 2
    # a path with no TLS is a row the policy evaluates: it reports each one, by name
    for asset in ("gateway:gw1.example.com:8446", "mesh-execution:exec3.example.com:27199"):
        row = by[("aap-control-plane:tls:" + asset, "key_establishment", "plaintext")]
        assert row["protocol"] == "tls" and "client_offered_pqc" not in row
    report = _evaluate(out, tmp_path)
    assert report["inventory_assets_total"] == len(rows)
    # the two endpoints that were not read are the policy's to report, and it does
    text = json.dumps(report)
    assert "'aap-control-plane:tls:hub:hub1.example.com:8444' uses 'unreadable'" in text
    assert "'aap-control-plane:tls:mesh-execution:exec2.example.com:27200' uses 'unreadable'" in text
    assert "'aap-control-plane:tls:gateway:gw1.example.com:8446' uses 'plaintext'" in text
    assert "'aap-control-plane:tls:mesh-execution:exec3.example.com:27199' uses 'plaintext'" in text
    # 2 unreadable endpoints + 2 plaintext paths + the four webauthn-sk-* names the OpenSSH 10 client lists
    assert len(rows) == 108 and report["inventory_assets_unrecognised"] == 8
    assert report["inventory_assets_quantum_vulnerable"] == 56 and report["inventory_assets_pqc"] == 2
    assert report["compliant"] is False


def test_aap_task_files_run_on_the_controller_without_escalation_and_hide_the_token():
    yaml = pytest.importorskip("yaml")
    tasks = yaml.safe_load((REPO / "ansible" / "tasks" / "collect_pqc_aap_facts.yml").read_text())
    local = [t for t in tasks if t.get("delegate_to") == "localhost"]
    assert len(local) == 2 and [t["name"] for t in local if t.get("become") is not False] == []
    api = [t for t in tasks if "ansible.builtin.uri" in t]
    assert len(api) == 1 and "aap_token" in api[0]["ansible.builtin.uri"]["headers"]["Authorization"]
    # the token leaves only when pqc_aap_token_target says so, over https, and follows no redirect
    assert api[0]["ansible.builtin.uri"]["follow_redirects"] == "none"
    assert api[0]["when"] == ["_pqc_aap_have_token | bool", "_pqc_aap_token_target.send | bool",
                              "_pqc_aap_url is match('^https://')"]
    assert "aac.pqc.pqc_aap_token_target" in tasks[0]["vars"]["_pqc_aap_token_target"]
    assert "lookup('env', 'JOB_ID')" in tasks[0]["vars"]["_pqc_aap_token_target"]
    url_rule = tasks[0]["ansible.builtin.assert"]["that"][0]
    assert "@" not in url_rule and "[A-Za-z0-9.-]+" in url_rule and url_rule.endswith("?$')")
    assert "no_log" in api[0] and api[0]["ansible.builtin.uri"]["method"] == "GET"
    text = (REPO / "ansible" / "tasks" / "collect_pqc_aap_facts.yml").read_text()
    # the token is sent by that one task and by no other
    assert [t["name"] for t in tasks if "Bearer" in json.dumps(t)] == [api[0]["name"]]
    # the TLS reading is the endpoint collector's, not a copy
    assert "openssl" not in "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    one = yaml.safe_load((REPO / "ansible" / "tasks" / "collect_pqc_aap_endpoint.yml").read_text())
    assert one[0]["ansible.builtin.include_tasks"] == "collect_pqc_endpoint_facts.yml"
    assert one[0]["vars"]["pqc_endpoint_ssh_port"] == 0
    play = yaml.safe_load((REPO / "ansible" / "playbooks" / "pqc_readiness_assessment.yml").read_text())[0]
    inc = [t for t in play["tasks"] if t.get("ansible.builtin.include_tasks") == "../tasks/collect_pqc_aap_facts.yml"]
    assert len(inc) == 1 and inc[0]["when"] == "pqc_platform_resolved == 'aap'"


# ── the token goes to one place; what the API names is not connected to blindly ──

@pytest.mark.parametrize("url, job, own, send", [
    ("https://aap.example.com", "", "", True),                                   # outside a job: https is enough
    ("http://aap.example.com", "", "", False),                                   # never in clear
    ("http://aap.example.com", "17", "http://aap.example.com", False),           # not even to the job's own controller
    ("https://aap.example.com", "17", "https://aap.example.com", True),
    ("https://AAP.example.com:443", "17", "https://aap.example.com/", True),     # same host and port
    ("https://aap.example.com", "17", "aap.example.com", True),
    ("https://collector.example.net", "17", "https://aap.example.com", False),   # an inventory names another host
    ("https://aap.example.com:8443", "17", "https://aap.example.com", False),    # another port is another service
    ("https://aap.example.com.example.net", "17", "https://aap.example.com", False),
    ("https://aap.example.com", "17", "", False),                                # nothing to compare with
    ("https://user:pw@aap.example.com", "", "", False),
    ("https://aap.example.com@collector.example.net", "", "", False),
    ("https://aap.example.com/?next=x", "", "", False),
    ("https://aap.example.com#x", "", "", False),
    ("https://aap.example.com/api", "", "", False),
    ("ftp://aap.example.com", "", "", False),
    ("", "", "", False),
])
def test_aap_token_is_sent_over_https_and_inside_a_job_only_to_its_own_controller(url, job, own, send):
    got = plugin.pqc_aap_token_target(url, job, own)
    assert got["send"] is send and bool(got["why"]) is (not send)


def test_aap_withheld_token_is_a_note_and_the_api_is_not_read():
    why = plugin.pqc_aap_token_target("https://collector.example.net", "17", "https://aap.example.com")["why"]
    skipped = [{"item": r["item"], "skipped": True, "changed": False} for r in _aap_api()]   # what the loop registers
    plan = _aap_plan(api=skipped, url="https://collector.example.net", have_token=False, token_note=why)
    assert not [l for l in plan["lines"] if "HTTP status" in l]
    assert ("not_read|aap|api|the token was not sent: the platform URL is not the controller this job runs in and "
            "the token is sent to that one only. Endpoints come from the URL and the variables only") in plan["lines"]
    # an http platform URL: no token, no connection, and a row that says what the path is
    http = _aap_plan(api=[], url="http://aap.example.com", have_token=False,
                     token_note=plugin.pqc_aap_token_target("http://aap.example.com", "", "")["why"])
    assert "tls|gateway:aap.example.com:80|plaintext|none" in http["lines"]
    assert "not_read|endpoint|tls:gateway:aap.example.com:80|the platform URL given is http" in http["lines"]
    assert "aap.example.com" not in [e["host"] for e in http["endpoints"]]
    assert any(l.startswith("not_read|aap|api|the token was not sent: the platform URL given is http") for l in http["lines"])


def _aap_with_nodes(addresses, port=8443):
    api = _aap_api()
    for r in api:
        if r["item"]["key"] == "gateway_service_nodes":
            r["json"]["results"] = [{"id": 100 + n, "name": "n%d" % n, "address": a, "service_cluster": 2}
                                    for n, a in enumerate(addresses)]
        if r["item"]["key"] == "controller_instances":
            r["json"]["results"] = []
    return api


def _planned_hosts(plan):
    return [e["host"] for e in plan["endpoints"]]


def test_aap_default_allowlist_is_the_exact_platform_host_and_what_the_operator_named():
    # nothing is inferred: not a parent domain, not a sibling, not a subdomain of the platform host
    api = _aap_with_nodes(["controller1.example.com", "sub.aap.example.com", "controller.example.net", "192.0.2.40",
                           "db.example.com", "aap.example.com", "aap.example.com.example.net"])
    plan = _aap_plan(api, allowed_endpoints=[])
    assert [(e["host"], e["ports"]) for e in plan["endpoints"]] == [
        ("aap.example.com", ["443", "8443"]), ("db.example.com", ["8443", "5432/postgres"])]
    for host in ("controller1.example.com", "sub.aap.example.com", "controller.example.net", "192.0.2.40",
                 "aap.example.com.example.net"):
        assert ("not_read|endpoint|tls:controller:%s:8443|refused: the API names it and it is not inside "
                "pqc_aap_allowed_endpoints" % host) in plan["lines"]
        assert "tls|controller:%s:8443|unreadable|unknown" % host in plan["lines"]   # refused, and on record as a row
    info = dict(l.split("|")[1:3] for l in plan["lines"] if l.startswith("info|"))
    assert info["aap_allowed_endpoints"] == "aap.example.com, db.example.com"
    assert not hasattr(plugin, "_aap_default_domains")
    # the shipped fixture, with no allowlist: every node outside it is an unreadable row, never silence
    plan = _aap_plan(allowed_endpoints=[])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    lines = _aap_lines(plan, skip=())
    assert len([l for l in lines if l.endswith("|unreadable|unknown")]) == 8
    assert lines[-2] == "info|aap_endpoints|12 connection paths on record, 2 hosts to read, 2 hosts answered on at least one port"


def test_aap_the_address_checked_is_the_address_connected_to():
    yaml = pytest.importorskip("yaml")
    plan = _aap_plan(_aap_with_nodes(["controller1.example.com", "192.0.2.40", "2001:db8::45"]),
                     allowed_endpoints=["example.com", "192.0.2.0/24", "2001:db8::/32"])
    by = {e["host"]: e for e in plan["endpoints"]}
    assert (by["controller1.example.com"]["connect"], by["controller1.example.com"]["servername"]) == (
        "192.0.2.250", "controller1.example.com")
    assert (by["192.0.2.40"]["connect"], by["192.0.2.40"]["servername"]) == ("192.0.2.40", "")
    assert (by["[2001:db8::45]"]["connect"], by["[2001:db8::45]"]["servername"]) == ("[2001:db8::45]", "")
    # no endpoint leaves the plan with a name for the reader to resolve
    import ipaddress
    for e in _aap_plan()["endpoints"] + plan["endpoints"]:
        ipaddress.ip_address(e["connect"].strip("[]"))
    one = yaml.safe_load((REPO / "ansible" / "tasks" / "collect_pqc_aap_endpoint.yml").read_text())
    assert one[0]["vars"]["pqc_endpoint_host"] == "{{ pqc_aap_ep.connect }}"
    assert one[0]["vars"]["pqc_endpoint_servername"] == "{{ pqc_aap_ep.servername }}"
    # the asset keeps the name
    lines = lines_for({"plan": plan, "reads": [_aap_read("controller1.example.com", ["8443"])], "ssh_client": None}, "aap")
    assert "tls|controller:controller1.example.com:8443|X25519|TLSv1.3|refused" in lines


def test_aap_name_that_does_not_resolve_is_refused_and_on_record():
    api = _aap_with_nodes(["gone.example.com"])
    plan = _aap_plan(api, database_host="gone.example.net",
                     extra_endpoints=[{"role": "hub", "host": "gone.hub.example.com", "port": 443}])
    assert _planned_hosts(plan) == ["aap.example.com"]
    why = "refused: the name does not resolve from the execution environment, so there is no checked address to read"
    for asset in ("controller:gone.example.com:8443", "database:gone.example.net:5432", "hub:gone.hub.example.com:443"):
        assert "not_read|endpoint|tls:%s|%s" % (asset, why) in plan["lines"]
        assert "tls|%s|unreadable|unknown" % asset in plan["lines"]
    # every address a name resolves to is checked, not only the one that would be used
    plan = _aap_plan(_aap_with_nodes(["mixed.example.com", "nat64.example.com"]))
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    assert len([l for l in plan["lines"] if l.endswith("cloud metadata address is never read")]) == 1
    assert len([l for l in plan["lines"] if l.endswith("not listed in pqc_aap_nat64_prefixes")]) == 1


@pytest.mark.parametrize("address, carried", [
    ("2002:7f00:1::1", "127.0.0.1"), ("2002:a9fe:a9fe::", "169.254.169.254"),             # 6to4
    ("2001:0:7f00:1::1", "127.0.0.1"), ("2001:0:c000:201:0:0:5601:5601", "169.254.169.254"),  # Teredo server, client
    ("::7f00:1", "127.0.0.1"), ("::a9fe:a9fe", "169.254.169.254"),                         # IPv4-compatible
    ("::ffff:6464:64c8", "100.100.100.200"), ("::ffff:c000:c0", "192.0.0.192"),
])
def test_aap_ipv6_forms_that_carry_a_refused_ipv4_address_are_refused(address, carried):
    import ipaddress
    assert ipaddress.ip_address(carried) in plugin._aap_embedded(ipaddress.ip_address(address))
    plan = _aap_plan(_aap_with_nodes([address]), allowed_endpoints=["::/0", "0.0.0.0/0"],
                     extra_endpoints=[{"role": "hub", "host": address, "port": 443}])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    assert len([l for l in plan["lines"] if l.endswith("cloud metadata address is never read")]) == 2
    # the same forms around an ordinary address are read
    assert _planned_hosts(_aap_plan(_aap_with_nodes(["::ffff:c000:228", "2002:c000:228::1"]),
                                    allowed_endpoints=["::/0"]))[1:3] == ["[::ffff:c000:228]", "[2002:c000:228::1]"]


def test_aap_operator_allowlist_takes_domains_and_address_ranges():
    api = _aap_with_nodes(["controller.example.net", "192.0.2.40", "198.51.100.7", "inside.example.net",
                           "split.example.net", "controller1.example.com", "2001:db8::45"])
    plan = _aap_plan(api, allowed_endpoints=[".example.net", "192.0.2.0/26", "2001:db8::/32", "not a range!"])
    # example.com is no longer implied; split.example.net is allowed by its domain
    assert _planned_hosts(plan) == ["aap.example.com", "controller.example.net", "192.0.2.40", "inside.example.net",
                                    "split.example.net", "[2001:db8::45]", "db.example.com"]
    assert "tls|controller:198.51.100.7:8443|unreadable|unknown" in plan["lines"]
    assert "tls|controller:controller1.example.com:8443|unreadable|unknown" in plan["lines"]
    assert "unparsed|aap|pqc_aap_allowed_endpoints|an entry is neither a domain name nor an address range" in plan["lines"]
    # a name is allowed by an address range only when every address it resolves to is inside it
    by_range = _aap_plan(api, allowed_endpoints=["192.0.2.0/24"])
    assert "inside.example.net" in _planned_hosts(by_range) and "split.example.net" not in _planned_hosts(by_range)


@pytest.mark.parametrize("address", [
    "127.0.0.1", "127.8.9.10", "::1", "localhost", "app.localhost", "169.254.169.254", "169.254.10.10", "fe80::1",
    "fd00:ec2::254", "100.100.100.200", "192.0.0.192", "::ffff:7f00:1", "::ffff:a9fe:a9fe",
    "metadata.google.internal", "rebind.example.com", "meta.example.com",
])
def test_aap_loopback_link_local_and_metadata_addresses_are_never_read(address):
    refused = "refused: a loopback, link-local or cloud metadata address is never read"
    # named by the API, even when the operator's allowlist would cover it
    plan = _aap_plan(_aap_with_nodes([address]), allowed_endpoints=["0.0.0.0/0", "::/0", "example.com", "localhost",
                                                                    "internal"])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    assert [l for l in plan["lines"] if l.endswith(refused)] and [l for l in plan["lines"] if l.endswith("|unreadable|unknown")]
    # named by the operator, as an extra endpoint, as the database, and as the platform URL
    plan = _aap_plan(api=[], have_token=False, database_host=address,
                     extra_endpoints=[{"role": "hub", "host": address, "port": 443}])
    assert _planned_hosts(plan) == ["aap.example.com"]
    assert len([l for l in plan["lines"] if l.endswith(refused)]) == 2
    if "::" not in address:
        plan = _aap_plan(api=[], have_token=False, url="https://%s" % address, database_host="")
        assert plan["endpoints"] == [] and [l for l in plan["lines"] if l.endswith(refused)]


def test_aap_ipv4_mapped_address_in_dotted_form_is_not_a_host_the_reader_accepts():
    plan = _aap_plan(_aap_with_nodes(["::ffff:127.0.0.1"]), allowed_endpoints=["::/0"])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    assert ("not_read|aap|controller endpoint|the host, port or STARTTLS protocol on record is not one the reader "
            "accepts") in plan["lines"]


def test_aap_endpoints_taken_from_the_api_are_capped_and_the_rest_are_on_record():
    api = _aap_with_nodes(["n%d.example.com" % n for n in range(200)])
    plan = _aap_plan(api, max_endpoints=5)
    assert _planned_hosts(plan) == ["aap.example.com"] + ["n%d.example.com" % n for n in range(5)] + ["db.example.com"]
    over = [l for l in plan["lines"] if "over the limit of 5 endpoints taken from the API, pqc_aap_max_endpoints" in l]
    assert len(over) == 5 and len([l for l in plan["lines"] if l.endswith("|unreadable|unknown")]) == 5
    assert "truncated|aap|endpoints|190 more endpoints from the API are over the limit and are not listed" in plan["lines"]
    assert len(plan["lines"]) < 40                                   # 200 records do not become 200 notes
    # the default, and a setting that is not a number
    assert len(_aap_plan(api)["endpoints"]) == 64 + 2
    assert len(_aap_plan(api, max_endpoints="many")["endpoints"]) == 64 + 2
    # what the operator names is not counted against what the API names
    plan = _aap_plan(api, max_endpoints=0, extra_endpoints=[{"role": "hub", "host": "hub9.example.com", "port": 443}])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com", "hub9.example.com"]


def test_aap_paths_with_no_tls_alone_are_evidence_and_refusals_alone_are_not(tmp_path):
    api = _aap_with_nodes([])
    for r in api:
        if r["item"]["key"] == "controller_instances":
            r["json"]["results"] = [{"id": 6, "hostname": "exec3.example.com", "node_type": "execution",
                                     "listener_port": 27199, "protocol": "ws"}]
    plan = _aap_plan(api, url="http://aap.example.com", database_host="")
    client = (CAPTURED / "ssh_client_openssh_10.txt").read_text().splitlines()
    lines = lines_for({"plan": plan, "reads": [], "ssh_client": client}, "aap")
    assert plan["endpoints"] == [] and lines[-1] == "end:ok"
    out = _render(lines, _attested("general"), host="aap-control-plane")
    assert [(r["asset"], r["algorithm"]) for r in out["pqc"]["crypto_inventory"] if ":tls:" in r["asset"]] == [
        ("aap-control-plane:tls:gateway:aap.example.com:80", "plaintext"),
        ("aap-control-plane:tls:mesh-execution:exec3.example.com:27199", "plaintext")]
    assert out["system_info"]["collector_ok"] is True
    report = _evaluate(out, tmp_path)
    unrecognised = {c["asset"] for c in report["inventory_classification"] if c["class"] == "unrecognised"}
    assert report["compliant"] is False and {"aap-control-plane:tls:gateway:aap.example.com:80",
                                             "aap-control-plane:tls:mesh-execution:exec3.example.com:27199"} <= unrecognised
    # only refusals: nothing was read and nothing is stated, so there is no result to store
    plan = _aap_plan(_aap_with_nodes(["127.0.0.1"]), url="https://localhost", database_host="")
    lines = lines_for({"plan": plan, "reads": [], "ssh_client": None}, "aap")
    assert lines[-1] == "end:unreachable"


# ── NAT64: refused unless the site's prefix is listed; under a listed prefix the IPv4 inside is checked ──

def _nat64(prefix, ipv4):
    """The RFC 6052 address for an IPv4 address under a prefix, built independently of the plugin:
    the table of section 2.2, octet by octet (u, octet 8, is zero)."""
    import ipaddress
    net = ipaddress.ip_network(prefix)
    o = list(net.network_address.packed)
    v = list(ipaddress.ip_address(ipv4).packed)
    at = {32: [4, 5, 6, 7], 40: [5, 6, 7, 9], 48: [6, 7, 9, 10], 56: [7, 9, 10, 11], 64: [9, 10, 11, 12],
          96: [12, 13, 14, 15]}[net.prefixlen]
    for i, pos in enumerate(at):
        o[pos] = v[i]
    return str(ipaddress.ip_address(bytes(o)))


def test_rfc6052_example_addresses_decode_to_192_0_2_33():
    import ipaddress
    # RFC 6052 section 2.4, the text representation examples
    for address, length in (("2001:db8:c000:221::", 32), ("2001:db8:1c0:2:21::", 40), ("2001:db8:122:c000:2:2100::", 48),
                            ("2001:db8:122:3c0:0:221::", 56), ("2001:db8:122:344:c0:2:2100::", 64),
                            ("2001:db8:122:344::192.0.2.33", 96), ("64:ff9b::192.0.2.33", 96)):
        assert str(plugin._aap_nat64_ipv4(ipaddress.ip_address(address), length)) == "192.0.2.33", address


@pytest.mark.parametrize("address", ["64:ff9b::c000:228", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::c000:228",
                                     "64:ff9b:1:a9fe:a9:fe00::", "64:ff9b:1:7f:0:100::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"])
def test_aap_nat64_addresses_are_refused_unless_their_prefix_is_listed(address):
    plan = _aap_plan(_aap_with_nodes([address]), allowed_endpoints=["::/0"],
                     extra_endpoints=[{"role": "hub", "host": address, "port": 443}])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    host = "[%s]" % address
    for asset in ("controller:%s:8443" % host, "hub:%s:443" % host):
        assert ("not_read|endpoint|tls:%s|refused: the address is a NAT64 form of an IPv4 address and its prefix is "
                "not listed in pqc_aap_nat64_prefixes" % asset) in plan["lines"]
        assert "tls|%s|unreadable|unknown" % asset in plan["lines"]


@pytest.mark.parametrize("prefix", ["64:ff9b:1::/48", "64:ff9b:1:ab00::/56", "64:ff9b:1:abcd::/64", "64:ff9b::/96",
                                    "64:ff9b:1:abcd:0:1::/96", "2001:db8::/32", "2001:db8:100::/40", "2001:db8:122::/48",
                                    "2001:db8:122:300::/56", "2001:db8:122:344::/64", "2001:db8:122:344::/96"])
def test_aap_listed_nat64_prefix_is_decoded_for_its_length_and_held_to_the_refuse_list(prefix):
    refused = "refused: a loopback, link-local or cloud metadata address is never read"
    for inner in ("127.0.0.1", "169.254.169.254", "100.100.100.200", "0.0.0.0", "169.254.7.7"):
        address = _nat64(prefix, inner)
        plan = _aap_plan(_aap_with_nodes([address]), allowed_endpoints=["::/0"], nat64_prefixes=[prefix],
                         database_host="")
        assert _planned_hosts(plan) == ["aap.example.com"], (address, inner)
        assert "not_read|endpoint|tls:controller:[%s]:8443|%s" % (address, refused) in plan["lines"]
    # an ordinary address behind the same prefix is read, at that address
    address = _nat64(prefix, "192.0.2.40")
    plan = _aap_plan(_aap_with_nodes([address]), allowed_endpoints=["::/0"], nat64_prefixes=[prefix], database_host="")
    assert [(e["host"], e["connect"]) for e in plan["endpoints"]][1] == ("[%s]" % address, "[%s]" % address)


def test_aap_nat64_prefix_setting_is_checked_and_the_wrong_length_does_not_open_the_range():
    # a loopback address laid out for /48, with the site listing /56: decoded for /56 it is another address,
    # so the listing must be the site's real prefix; an entry that is not an RFC 6052 prefix is a note and opens nothing
    plan = _aap_plan(_aap_with_nodes(["64:ff9b:1::c000:228"]), allowed_endpoints=["::/0"],
                     nat64_prefixes=["64:ff9b:1::/50", "192.0.2.0/24", "not a prefix", "64:ff9b:1::1/48"])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    assert plan["lines"].count("unparsed|aap|pqc_aap_nat64_prefixes|an entry is not an IPv6 prefix of length 32, 40, 48, "
                               "56, 64 or 96") == 1
    assert [l for l in plan["lines"] if l.endswith("not listed in pqc_aap_nat64_prefixes")]
    # a name that resolves into a listed prefix is decoded too
    AAP_DNS["via64.example.com"] = [_nat64("2001:db8:122::/48", "169.254.169.254")]
    plan = _aap_plan(_aap_with_nodes(["via64.example.com"]), nat64_prefixes=["2001:db8:122::/48"])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]


# ── found on the first AAP job: no openssl in the execution environment; a wildcard bind address ──

def test_aap_reader_with_no_openssl_is_reported_as_that_and_not_as_a_network_fault(tmp_path):
    plan = _aap_plan()
    # what collect_pqc_endpoint_facts.yml printed in an execution environment with no openssl command
    reader = lines_for(["missing_cmd|openssl", "end:skipped"], "endpoint")
    reads = [{"host": e["host"], "lines": reader} for e in plan["endpoints"]]
    client = (CAPTURED / "ssh_client_openssh_10.txt").read_text().splitlines()
    lines = lines_for({"plan": plan, "reads": reads, "ssh_client": client}, "aap")
    why = ("the endpoint reader did not run: the execution environment has no openssl command. "
           "Nothing was sent to this port")
    assert "not_read|endpoint|tls:gateway:aap.example.com:443|" + why in lines
    assert "not_read|endpoint|tls:database:db.example.com:5432|" + why in lines
    assert len([l for l in lines if l.endswith(why)]) == 10 and "missing_cmd|openssl" in lines
    assert not [l for l in lines if "returned no handshake" in l or "returned nothing" in l]
    assert ("info|aap_endpoints|12 connection paths on record, 9 hosts to read, 0 hosts answered on at least one port, "
            "9 hosts not read because the execution environment has no openssl command") in lines
    out = _render(lines, _attested("general"), host="aap-control-plane")
    info = out["system_info"]["collector_info"]
    assert info["aap_reader"] == ("the execution environment has no openssl command: no TLS endpoint could be read from "
                                  "it. Add the package to the execution environment, this is not a network fault")
    assert "missing_cmd|openssl" in out["system_info"]["collector_notes"]
    # the plaintext paths are still evidence, and every unread endpoint is a row the policy reports
    rows = [r for r in out["pqc"]["crypto_inventory"] if r["algorithm"] == "unreadable"]
    assert out["system_info"]["collector_ok"] is True and len(rows) == 10
    assert _evaluate(out, tmp_path)["compliant"] is False
    # with nothing else on record the run is refused, and the reason is in the notes
    bare = _aap_plan(api=[])
    lines = lines_for({"plan": bare, "reads": [{"host": e["host"], "lines": reader} for e in bare["endpoints"]],
                       "ssh_client": None}, "aap")
    assert lines[-1] == "end:unreachable" and [l for l in lines if l.endswith(why)]
    # a reader that ran, with one command missing for a part it did not need here, changes nothing
    ok = _aap_read("aap.example.com", ["443"])
    ok["lines"] = ["missing_cmd|ssh-keyscan"] + ok["lines"]
    lines = lines_for({"plan": bare, "reads": [ok], "ssh_client": None}, "aap")
    assert "info|aap_reader" not in "\n".join(lines) and not [l for l in lines if "reader did not run" in l]


def test_aap_wildcard_bind_address_is_labelled_with_the_record_name_and_never_read():
    api = _aap_api()
    for r in api:
        if r["item"]["key"] == "gateway_service_nodes":
            r["json"]["results"] = [{"id": 1, "name": "gateway 1", "address": "0.0.0.0", "service_cluster": 1},
                                    {"id": 2, "name": "controller 1", "address": "::", "service_cluster": 2},
                                    {"id": 4, "name": "hub 1", "address": "0.0.0.0", "service_cluster": 3}]
        if r["item"]["key"] == "gateway_services":
            r["json"]["results"][2].pop("name")                      # the hub service has no name: the node's is used
        if r["item"]["key"] == "controller_instances":
            r["json"]["results"] = [{"id": 9, "hostname": "0.0.0.0", "node_type": "hop", "listener_port": 27199}]
    plan = _aap_plan(api, allowed_endpoints=["0.0.0.0/0", "::/0"])
    assert _planned_hosts(plan) == ["aap.example.com", "db.example.com"]
    says = "the record gives the wildcard bind address %s, not an address the service is reached at"
    assert [l for l in plan["lines"] if l.startswith(("not_read|endpoint|", "tls|"))] == [
        "not_read|endpoint|tls:gateway:gateway-api:8446|recorded by the gateway as is_service_https: false. "
        "The connection itself was not observed. " + says % "0.0.0.0",
        "tls|gateway:gateway-api:8446|plaintext|none",
        "not_read|endpoint|tls:controller:controller-api:8443|" + says % "[::]",
        "tls|controller:controller-api:8443|unreadable|unknown",
        "not_read|endpoint|tls:hub:hub-1:8444|" + says % "0.0.0.0",
        "tls|hub:hub-1:8444|unreadable|unknown",
        # a record with no name keeps the address as its label
        "not_read|endpoint|tls:mesh-hop:0.0.0.0:27199|" + says % "0.0.0.0",
        "tls|mesh-hop:0.0.0.0:27199|unreadable|unknown",
    ]


def test_execution_environments_that_run_the_pqc_readers_install_openssl():
    yaml = pytest.importorskip("yaml")
    ee = yaml.safe_load((REPO / "ansible" / "execution-environments" / "aac-compliance-ee"
                         / "execution-environment.yml").read_text())
    steps = " ".join(ee["additional_build_steps"]["append_final"])
    # this definition does not read bindep.txt, so the packages must be in a build step
    assert "system" not in ee["dependencies"]
    assert re.search(r"microdnf install -y[^&]*\bopenssl\b", steps) and re.search(r"microdnf install -y[^&]*\bopenssh-clients\b", steps)
    ext = REPO / "install" / "existing-aap" / "extended" / "ee"
    assert yaml.safe_load((ext / "execution-environment.yml").read_text())["dependencies"]["system"] == "bindep.txt"
    listed = [l.split()[0] for l in (ext / "bindep.txt").read_text().splitlines() if l.strip() and not l.startswith("#")]
    assert "openssl" in listed and "openssh-clients" in listed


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
    assert any(l.startswith("unrenamed|ltm profile client-ssl ciphers|DEFAULT|") for l in lines)   # a row, as printed: not a drop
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


# ── what the mapper's header and PQC_READINESS.md say about OpenSSH's sntrup761x25519 hybrid ──

@pytest.mark.parametrize("profile,fails", [("general", False), ("federal", True), ("nss", True)])
def test_policy_class_of_the_sntrup761_hybrid_is_what_the_mapper_header_says(profile, fails, tmp_path):
    base = json.loads((HERE / "fixture_pqc_raw.json").read_text())["pqc_raw"]["stdout_lines"]
    lines = [l for l in base if l != "end:ok"] + ["kex|sntrup761x25519-sha512@openssh.com", "end:ok"]
    report = _evaluate(_render(lines, _attested(profile), host="web-01"), tmp_path)
    classes = {(c["asset"], c["algorithm"]): c["class"] for c in report["inventory_classification"]}
    assert classes[("web-01:sshd", "sntrup761x25519-sha512@openssh.com")] == "hybrid_non_nist"
    named = [v for v in report["violations"] if "sntrup761x25519-sha512@openssh.com" in str(v) and "not NIST-approved" in str(v)]
    assert bool(named) is fails
    header = MAPPER.read_text()
    assert "class hybrid_non_nist" in header and "neither vulnerable nor" not in header

