"""PQC Readiness: CycloneDX 1.6 CBOM export and import, without a target.

    collector fixture -> mapper -> opa_input            (what AAC's collectors read)
      -> aac.pqc.pqc_cbom_export                        CycloneDX 1.6 CBOM
      -> aac.pqc.pqc_cbom_import -> mapper -> opa_input  the same policy input
      -> OPA, policies/frameworks/federal/pqc            the same decision

The exported document is validated against the CycloneDX 1.6 JSON schema
(tests/pqc_mapper/schema/, copied from the CycloneDX specification repository)
when `jsonschema` is importable; the structure the schema requires is asserted
by hand either way, so the test never skips.

`fixtures/cbom_other_tool.json` was written from the CycloneDX 1.6 schema and
`fixtures/pqc_ansible_snapshot.json` from the pqc.ansible role's task files.
Neither was produced by a tool or captured from a host.

The policy tests need `opa` and the Rego library (see test_pqc_collectors.py).
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import yaml

import test_pqc_collectors as base

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIX = HERE / "fixtures"
SCHEMA = HERE / "schema"

cbom = base._load("pqc_cbom", REPO / "collections" / "ansible_collections" / "aac" / "pqc"
                  / "plugins" / "filter" / "pqc_cbom.py")
NS = "aac:pqc:"
HOST = "fixture-target"


def _plain(value):
    return json.loads(json.dumps(value))


def _linux_fixture():
    data = json.loads((HERE / "fixture_pqc_raw.json").read_text())
    lines = data.pop("pqc_raw")["stdout_lines"]
    host = data.pop("opa_hostname")
    return lines, data, host


def _case(name):
    """(collector lines, site variables, host) of a collector fixture."""
    if name == "linux_fixture":
        return _linux_fixture()
    if name.startswith("linux_"):
        return base._linux(name), base._attested("federal"), HOST
    return base._lines(name), base._attested("federal"), HOST


CASES = ("linux_fixture", "linux_rhel9", "linux_rhel10", "windows_legacy", "windows_cnsa", "ios_legacy", "ios_cnsa")


def _collected(name):
    lines, site, host = _case(name)
    return base._render(lines, site, host=host), site, host


def _reimport(document, site, host):
    imp = _plain(cbom.pqc_cbom_import(document, host))
    extra = dict(site)
    extra["pqc_imported_rows"] = imp["rows"]
    if imp["assessment_date"] and "pqc_assessment_date" not in extra:
        extra["pqc_assessment_date"] = imp["assessment_date"]
    return base._render(imp["lines"], extra, host=host), imp


def _props(component):
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def _validator():
    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        return None
    registry, schemas = Registry(), {}
    for f in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        schemas[f] = json.loads((SCHEMA / f).read_text())
        registry = registry.with_resource(schemas[f]["$id"], Resource.from_contents(schemas[f]))
    return jsonschema.Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry,
                                      format_checker=jsonschema.Draft7Validator.FORMAT_CHECKER)


def _assert_cyclonedx_1_6(doc):
    """What bom-1.6.schema.json requires of the parts this export writes, asserted by hand."""
    schema = json.loads((SCHEMA / "bom-1.6.schema.json").read_text())["definitions"]
    crypto = schema["cryptoProperties"]["properties"]
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", doc["serialNumber"])
    assert isinstance(doc["version"], int) and doc["version"] >= 1
    assert set(doc) <= {"bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies"}
    assert set(doc["metadata"]) <= set(schema["metadata"]["properties"])
    refs = [doc["metadata"]["component"]["bom-ref"]] + [c["bom-ref"] for c in doc["components"]]
    assert len(refs) == len(set(refs)), "bom-ref values must be unique"
    kinds = {"algorithm": "algorithmProperties", "certificate": "certificateProperties",
             "protocol": "protocolProperties", "related-crypto-material": "relatedCryptoMaterialProperties"}
    for c in [doc["metadata"]["component"]] + doc["components"] + doc["metadata"]["tools"]["components"]:
        assert c["type"] in schema["component"]["properties"]["type"]["enum"] and c["name"]
        assert set(c) <= set(schema["component"]["properties"])
        for p in c.get("properties", []):
            assert set(p) == {"name", "value"} and isinstance(p["value"], str)
    for c in doc["components"]:
        assert c["type"] == "cryptographic-asset"
        cp = c["cryptoProperties"]
        key = kinds[cp["assetType"]]
        assert set(cp) == {"assetType", key}
        allowed = crypto[key]["properties"]
        assert set(cp[key]) <= set(allowed), cp
        for field, value in cp[key].items():
            if "enum" in allowed[field]:
                assert value in allowed[field]["enum"], (field, value)
        for fn in cp[key].get("cryptoFunctions", []):
            assert fn in allowed["cryptoFunctions"]["items"]["enum"]
    for d in doc["dependencies"]:
        assert set(d) <= {"ref", "dependsOn"} and d["ref"] in refs
        assert all(r in refs for r in d.get("dependsOn", []))
        assert len(d.get("dependsOn", [])) == len(set(d.get("dependsOn", [])))


def _export(name="linux_fixture", report=None):
    out, site, host = _collected(name)
    return _plain(cbom.pqc_cbom_export(out, report, "2026-12-04T10:00:00Z", "0.0.0")), out, site, host


# ── export ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", CASES)
def test_export_is_a_valid_cyclonedx_1_6_cbom(name):
    doc, out, _site, _host = _export(name)
    _assert_cyclonedx_1_6(doc)
    validator = _validator()
    if validator is not None:
        errors = [e.message[:300] for e in validator.iter_errors(doc)]
        assert errors == []
    algorithms = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    assert len(algorithms) == len(out["pqc"]["crypto_inventory"]) > 0


def test_export_shape_host_assets_algorithms_and_dependencies():
    doc, out, _site, host = _export()
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    subject = doc["metadata"]["component"]
    assert subject == {"type": "device", "bom-ref": "aac:host:" + host, "name": host}
    deps = {d["ref"]: d.get("dependsOn", []) for d in doc["dependencies"]}
    # the target depends on its assets; an asset on its algorithms
    assets = deps[subject["bom-ref"]]
    assert assets and all(by_ref[r]["cryptoProperties"]["assetType"] in ("certificate", "protocol") for r in assets)
    cert = next(c for c in doc["components"] if c["name"] == "/etc/pki/tls/certs/server.pem"
                and c["cryptoProperties"]["assetType"] == "certificate")
    cp = cert["cryptoProperties"]["certificateProperties"]
    key = by_ref[cp["subjectPublicKeyRef"]]["cryptoProperties"]
    assert key["assetType"] == "related-crypto-material"
    assert key["relatedCryptoMaterialProperties"]["type"] == "public-key"
    assert by_ref[key["relatedCryptoMaterialProperties"]["algorithmRef"]]["name"] == "RSA-2048"
    assert by_ref[cp["signatureAlgorithmRef"]]["name"] == "SHA-256"
    sshd = next(c for c in doc["components"] if c["name"] == "sshd")
    pp = sshd["cryptoProperties"]["protocolProperties"]
    assert pp["type"] == "ssh"
    assert [by_ref[r]["name"] for r in pp["cryptoRefArray"]] == [
        r["algorithm"] for r in out["pqc"]["crypto_inventory"] if r["asset"] == host + ":sshd"]
    assert set(deps[sshd["bom-ref"]]) == set(pp["cryptoRefArray"])
    tls = next(c for c in doc["components"] if c["name"] == "tls:8443")
    assert tls["cryptoProperties"]["protocolProperties"]["type"] == "tls"
    # the unparsable certificate is evidence missing: no component, a note in the metadata
    assert not [c for c in doc["components"] if "broken.pem" in c["name"]]
    assert "unparsable|cert|/etc/pki/tls/certs/broken.pem" in [
        p["value"] for p in doc["metadata"]["properties"] if p["name"] == NS + "collector_note"]
    assert doc["metadata"]["timestamp"] == "2026-12-04T10:00:00Z"
    assert doc["metadata"]["tools"]["components"][0]["version"] == "0.0.0"


def test_export_is_deterministic():
    a, _o, _s, _h = _export()
    b, _o, _s, _h = _export()
    assert a == b


def test_export_computes_no_verdict_and_copies_the_one_it_is_given():
    doc, out, _site, _host = _export()
    blob = json.dumps(doc)
    assert NS + "policy:" not in blob
    assert "nistQuantumSecurityLevel" not in blob and "classicalSecurityLevel" not in blob
    # whatever the policy returned is copied as it is, including a class this code has never heard of
    rows = out["pqc"]["crypto_inventory"]
    report = {"version": "x", "compliant": False, "readiness_state": "made_up_state",
              "inventory_classification": [
                  {"asset": r["asset"], "algorithm": r["algorithm"], "class": "made_up_class_%d" % i,
                   "migration_state": "s", "migration_priority": 1, "not_nist_approved": True, "public_key_bits": [1, 2]}
                  for i, r in enumerate(rows)]}
    doc = _plain(cbom.pqc_cbom_export(out, report))
    algorithms = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    assert [_props(c)[NS + "policy:class"] for c in algorithms] == ["made_up_class_%d" % i for i in range(len(rows))]
    assert _props(algorithms[0])[NS + "policy:public_key_bits"] == "1,2"
    meta = _props(doc["metadata"])
    assert meta[NS + "policy:readiness_state"] == "made_up_state" and meta[NS + "policy:compliant"] == "false"


def test_primitive_names_the_mechanism_and_unknown_when_the_name_does_not_say():
    p = cbom._primitive
    assert p("signature", "RSA-2048")[0] == "signature"
    assert p("hashing", "SHA-256")[0] == "hash" and p("hashing", "hmac-sha2-256")[0] == "mac"
    assert p("symmetric", "AES-256-GCM")[::2] == ("ae", "gcm")
    assert p("symmetric", "AES-256-CBC")[::2] == ("block-cipher", "cbc")
    assert p("symmetric", "VendorCipher9")[0] == "unknown"
    assert p("key_establishment", "X25519MLKEM768")[0] == "combiner"
    assert p("key_establishment", "ML-KEM-768")[0] == "kem"
    assert p("key_establishment", "RSA")[0] == "pke"
    assert p("key_establishment", "X25519")[0] == "key-agree"
    assert p("no_such_usage", "X")[0] == "unknown"


@pytest.mark.parametrize("damage", ("collector", "inventory", "row", "host"))
def test_export_refuses_partial_evidence(damage):
    out, _site, _host = _collected("linux_fixture")
    if damage == "collector":
        out["system_info"]["collector_ok"] = False
    elif damage == "inventory":
        out["pqc"]["crypto_inventory"] = None
    elif damage == "row":
        del out["pqc"]["crypto_inventory"][0]["algorithm"]
    else:
        out["system_info"]["hostname"] = ""
    with pytest.raises(ValueError):
        cbom.pqc_cbom_export(out)


def test_export_of_a_collector_that_did_not_finish_is_refused():
    lines, site, host = _case("linux_fixture")
    out = base._render([l for l in lines if l != "end:ok"], site, host=host)
    with pytest.raises(ValueError, match="end:ok"):
        cbom.pqc_cbom_export(out)


# ── round trip ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", CASES)
def test_round_trip_gives_the_same_policy_input(name):
    doc, out, site, host = _export(name)
    again, imp = _reimport(doc, site, host)
    assert imp["lines"][-1] == "end:ok"
    assert not [l for l in imp["lines"] if l.startswith(("not_assessable", "unsafe_name"))]
    # everything the policy reads is the same, row for row and in the same order
    assert again["pqc"] == out["pqc"]
    # what does not come back: the collector's own notes and info, and the platform name
    differs = {k for k in out["system_info"] if out["system_info"][k] != again["system_info"].get(k)}
    assert differs <= {"platform", "collector_notes", "collector_info"}
    assert again["system_info"]["platform"] == "cbom"
    assert again["system_info"]["collector_info"]["cbom_subject"] == host


@pytest.mark.parametrize("name", ("linux_fixture", "windows_legacy", "ios_legacy"))
def test_round_trip_gives_the_same_decision(name, tmp_path):
    doc, out, site, host = _export(name)
    again, _imp = _reimport(doc, site, host)
    assert base._evaluate(again, tmp_path) == base._evaluate(out, tmp_path)


def test_the_policy_verdict_travels_with_each_row(tmp_path):
    out, site, host = _collected("linux_fixture")
    report = base._evaluate(out, tmp_path)
    doc = _plain(cbom.pqc_cbom_export(out, report, "2026-12-04T10:00:00Z"))
    algorithms = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    got = [(_props(c)[NS + "asset"], c["name"], _props(c)[NS + "policy:class"]) for c in algorithms]
    assert got == [(c["asset"], c["algorithm"], c["class"]) for c in report["inventory_classification"]]
    # and it is not read back: the importing run asks the policy again
    again, _imp = _reimport(doc, site, host)
    assert again["pqc"] == out["pqc"]


def _strip_aac_properties(doc):
    doc = copy.deepcopy(doc)
    for c in doc["components"] + [doc["metadata"]]:
        c.pop("properties", None)
    return doc


@pytest.mark.parametrize("name", CASES)
def test_what_the_cyclonedx_fields_alone_carry(name):
    """Without AAC's properties (as in a CBOM from another tool) the standard fields still give
    asset, algorithm, usage and protocol of every row. The rest is listed in the docs."""
    doc, out, site, host = _export(name)
    imp = _plain(cbom.pqc_cbom_import(_strip_aac_properties(doc), host))
    assert imp["lines"][-1] == "end:ok"
    assert not [l for l in imp["lines"] if l.startswith("not_assessable")]

    def native(r):
        protocol = r.get("protocol")
        return (r["asset"], r["algorithm"], r["usage"], "other" if protocol in ("code_signing", "s_mime") else protocol)

    assert sorted(map(native, imp["rows"]), key=repr) == sorted(map(native, out["pqc"]["crypto_inventory"]), key=repr)
    assert all(set(r) <= {"asset", "algorithm", "usage", "protocol"} for r in imp["rows"])
    assert imp["assessment_date"] == "2026-12-04"   # from metadata.timestamp


def test_declarations_in_a_document_are_not_read():
    """Migration plan, criticality, system and data lifetime are the importing site's to declare."""
    doc, out, site, host = _export()
    for c in doc["components"]:
        for p in c.get("properties", []):
            if p["name"] == NS + "pqc_migration_planned":
                p["value"] = "true"
            if p["name"] == NS + "criticality":
                p["value"] = "low"
    imp = _plain(cbom.pqc_cbom_import(doc, host))
    assert all(set(r) <= {"asset", "algorithm", "usage", "protocol", "client_offered_pqc"} for r in imp["rows"])
    again, _imp = _reimport(doc, site, host)
    assert again["pqc"]["crypto_inventory"] == out["pqc"]["crypto_inventory"]
    bare = dict(site, pqc_migration_planned_assets=[], pqc_migration_planned_default=False)
    for k in ("pqc_system_criticality", "pqc_system_id", "pqc_data_lifetime_years"):
        bare.pop(k, None)
    undeclared, _imp = _reimport(doc, bare, host)
    assert all(r["pqc_migration_planned"] is False and "criticality" not in r
               for r in undeclared["pqc"]["crypto_inventory"])


# ── import: a CBOM from another tool ─────────────────────────────────────────

def _other():
    return json.loads((FIX / "cbom_other_tool.json").read_text())


def test_other_tool_fixture_says_it_was_written_from_the_schema_and_is_valid():
    doc = _other()
    note = doc["metadata"]["properties"][0]["value"]
    assert "WRITTEN FROM" in note and "NOT CAPTURED FROM" in note
    validator = _validator()
    if validator is not None:
        assert [e.message[:300] for e in validator.iter_errors(doc)] == []


def test_import_reads_rows_from_another_tools_cbom():
    imp = _plain(cbom.pqc_cbom_import(_other(), "inv-host"))
    rows = imp["rows"]
    assert {"asset": "inv-host:tls-listener", "algorithm": "AES-256-GCM", "usage": "symmetric", "protocol": "tls"} in rows
    assert {"asset": "inv-host:tls-listener", "algorithm": "SHA-384", "usage": "hashing", "protocol": "tls"} in rows
    assert {"asset": "inv-host:tls-listener", "algorithm": "ML-KEM-768", "usage": "key_establishment", "protocol": "tls"} in rows
    assert {"asset": "inv-host:tls-listener", "algorithm": "ECDH-secp256r1", "usage": "key_establishment", "protocol": "tls"} in rows
    # the certificate's key is reached through its key material; the usage is the document's own
    assert {"asset": "inv-host:server-certificate", "algorithm": "RSA-2048", "usage": "key_establishment", "protocol": "x509"} in rows
    assert {"asset": "inv-host:server-certificate", "algorithm": "SHA256withRSA", "usage": "signature", "protocol": "x509"} in rows
    assert imp["assessment_date"] == "2026-11-20"
    assert "info|cbom_tool|fixture-discovery-tool 0.0.0" in imp["lines"] and imp["lines"][-1] == "end:ok"
    # a library is not a cryptographic asset and gives no row of its own
    assert not [r for r in rows if r.get("algorithm") == "fixture-tls-library"]


def test_import_keeps_what_it_cannot_assess_as_incomplete_rows_and_notes():
    imp = _plain(cbom.pqc_cbom_import(_other(), "inv-host"))
    rows = imp["rows"]
    assert {"asset": "inv-host:src/legacy/crypto.c", "algorithm": "VendorCipher9"} in rows   # primitive unknown
    assert {"asset": "inv-host:fixture-tls-library", "algorithm": "ML-DSA-65"} in rows       # no algorithmProperties
    assert {"asset": "inv-host:alg-noname", "usage": "signature"} in rows                    # no name
    assert {"asset": "inv-host:orphan-secret-key"} in rows                                   # key with no algorithm
    assert {"asset": "inv-host:bare-certificate", "protocol": "x509"} in rows                # certificate with no algorithm
    notes = [l for l in imp["lines"] if l.startswith("not_assessable|cbom|")]
    assert [n.split("|")[2] for n in notes] == ["alg-mystery", "alg-noprops", "alg-noname", "key-orphan", "bare-certificate"]
    # nothing a document says about security is copied into a row
    assert "nistQuantumSecurityLevel" not in json.dumps(rows)


def test_incomplete_rows_reach_the_policy_and_are_reported(tmp_path):
    imp = _plain(cbom.pqc_cbom_import(_other(), "inv-host"))
    site = dict(base._attested("general"), pqc_imported_rows=imp["rows"], pqc_assessment_date=imp["assessment_date"])
    out = base._render(imp["lines"], site, host="inv-host")
    assert len(out["pqc"]["crypto_inventory"]) == len(imp["rows"]) == 11
    assert len([n for n in out["system_info"]["collector_notes"] if n.startswith("not_assessable|")]) == 5
    report = base._evaluate(out, tmp_path)
    assert report["compliant"] is False
    malformed = [v for v in report["violations"] if "is malformed" in v]
    assert len(malformed) == 5
    assert "data.input_contract_and_inventory_evidence" in report["failed_control_ids"]
    # the six complete rows are classified by the policy, the vulnerable ones as vulnerable
    classes = {(c["algorithm"], c["class"]) for c in report["inventory_classification"]}
    assert ("RSA-2048", "quantum_vulnerable") in classes and ("ML-KEM-768", "post_quantum") in classes


def test_an_incomplete_asset_alone_is_never_compliant(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "cryptographic-asset", "bom-ref": "a", "name": "ML-KEM-768",
         "cryptoProperties": {"assetType": "algorithm"}}]}
    imp = _plain(cbom.pqc_cbom_import(doc, "inv-host"))
    assert imp["rows"] == [{"asset": "inv-host:a", "algorithm": "ML-KEM-768"}]
    site = dict(base._attested("general"), pqc_imported_rows=imp["rows"], pqc_assessment_date="2026-12-04")
    report = base._evaluate(base._render(imp["lines"], site, host="inv-host"), tmp_path)
    assert report["compliant"] is False


@pytest.mark.parametrize("doc", (
    None, [], "text",
    {"bomFormat": "SPDX", "specVersion": "1.6", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": {}},
))
def test_a_document_that_is_not_a_cyclonedx_1_6_bom_gives_no_inventory(doc):
    imp = _plain(cbom.pqc_cbom_import(doc, "inv-host"))
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]
    assert [l for l in imp["lines"] if l.startswith("not_read|cbom|document|")]
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=[{"asset": "x", "algorithm": "ML-KEM-768", "usage": "key_establishment"}]))
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    assert [n for n in out["system_info"]["collector_notes"] if n.startswith("not_read|cbom|")]


def test_an_empty_cbom_is_an_empty_inventory_which_the_policy_reports(tmp_path):
    imp = _plain(cbom.pqc_cbom_import({"bomFormat": "CycloneDX", "specVersion": "1.6"}, "inv-host"))
    assert imp["rows"] == [] and imp["lines"][-1] == "end:ok"
    assert "info|cbom_collected_at|not stated" in imp["lines"]
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=[]), host="inv-host")
    report = base._evaluate(out, tmp_path)
    assert report["compliant"] is False
    assert [v for v in report["violations"] if "crypto_inventory is empty" in v]


def test_import_without_a_host_name_is_refused():
    imp = _plain(cbom.pqc_cbom_import(_other(), ""))
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]


def test_hostile_text_in_a_document_is_hashed_and_never_evaluated():
    evil = "{{ lookup('pipe','id') }} {{ 7*7 }}"
    doc = _other()
    doc["components"].append({"type": "cryptographic-asset", "bom-ref": "evil", "name": evil,
                              "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
                              "evidence": {"occurrences": [{"location": "a|b"}]}})
    doc["metadata"]["tools"]["components"][0]["name"] = evil
    imp = _plain(cbom.pqc_cbom_import(doc, "inv-host"))
    row = next(r for r in imp["rows"] if r.get("algorithm", "").startswith("unsafe:"))
    assert row["algorithm"].startswith("unsafe:") and row["asset"].startswith("unsafe:") and row["usage"] == "hashing"
    assert "unsafe_name|cbom" in imp["lines"]
    assert "lookup" not in json.dumps(imp)
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=imp["rows"]), host="inv-host")
    blob = json.dumps(out)
    assert "uid=" not in blob and "lookup" not in blob


def test_mapper_copies_a_template_in_an_imported_row_without_evaluating_it():
    evil = "{{ 7*7 }}{{ lookup('pipe','id') }}"
    rows = [{"asset": "inv-host:" + evil, "algorithm": evil, "usage": "hashing"}]
    out = base._render(["end:ok"], dict(base._attested("general"), pqc_imported_rows=rows), host="inv-host")
    assert out["pqc"]["crypto_inventory"][0]["algorithm"] == evil
    assert "uid=" not in json.dumps(out)


def test_filter_output_is_marked_unsafe_for_ansible():
    pytest.importorskip("ansible", reason="ansible filter plugins unavailable")
    from ansible.utils.unsafe_proxy import AnsibleUnsafe
    imp = cbom.pqc_cbom_import(_other(), "inv-host")
    assert isinstance(imp["rows"][0]["algorithm"], AnsibleUnsafe)
    assert isinstance(imp["lines"][0], AnsibleUnsafe)
    out, _site, _host = _collected("linux_fixture")
    doc = cbom.pqc_cbom_export(out)
    assert isinstance(doc["components"][0]["name"], AnsibleUnsafe)


# ── import: pqc.ansible crypto_posture_snapshot ──────────────────────────────

def _snapshot():
    data = json.loads((FIX / "pqc_ansible_snapshot.json").read_text())
    comment = data.pop("_comment")
    assert "WRITTEN FROM" in comment and "NOT CAPTURED FROM" in comment
    return data


def _snapshot_lines(report):
    imp = _plain(cbom.pqc_snapshot_import(report))
    return list(base.lines_for(imp["lines"], "linux")), imp


def test_snapshot_becomes_the_linux_collectors_lines():
    lines, imp = _snapshot_lines(_snapshot())
    assert imp["rows"] == [] and imp["assessment_date"] == "2026-12-01" and lines[-1] == "end:ok"
    for want in (
        "info|platform|pqc_ansible_snapshot",
        "openssl|3.2.2", "mlkem_available|no", "crypto_policy|DEFAULT", "fips|0",
        "cert|/etc/pki/tls/certs/server.pem|rsaEncryption|2048||sha256WithRSAEncryption",
        "cert|/etc/pki/tls/certs/api.pem|ECDSA|||ecdsa-with-SHA256",   # the report has no curve
        "unsized|cert|/etc/pki/tls/certs/api.pem",
        "cert|/etc/pki/tls/certs/broken.pem|unparsable|||",
        "sshkey|/etc/ssh/ssh_host_rsa_key.pub|RSA|3072",
        "kex|diffie-hellman-group14-sha256",
        "tls|443|X25519|TLSv1.3", "tls|8443|X25519MLKEM768|TLSv1.3", "tls|9443|prime256v1|TLSv1.2",
        "tls13|tls:443|yes", "tls13|tls:9443|no",
    ):
        assert want in lines, want
    # the first list of each kind is sshd's effective one; the file's "-group1" change is not a list
    assert len([l for l in lines if l.startswith("kex|")]) == 3
    # the role's own risk / posture words are not read
    assert "classical" not in json.dumps(imp) and "posture" not in json.dumps(imp)


def test_snapshot_rows_through_the_mapper_and_the_policy(tmp_path):
    lines, imp = _snapshot_lines(_snapshot())
    site = dict(base._attested("federal"), pqc_assessment_date=imp["assessment_date"])
    out = base._render(lines, site, host="inv-host")
    rows = {(r["asset"].split(":", 1)[1], r["algorithm"], r["usage"], r["protocol"]) for r in out["pqc"]["crypto_inventory"]}
    for want in (
        ("/etc/pki/tls/certs/server.pem", "RSA-2048", "signature", "x509"),
        ("/etc/pki/tls/certs/server.pem", "SHA-256", "hashing", "x509"),
        ("/etc/pki/tls/certs/api.pem", "ECDSA", "signature", "x509"),
        ("/etc/ssh/ssh_host_rsa_key.pub", "RSA-3072", "signature", "ssh"),
        ("sshd", "DH-group14-sha256", "key_establishment", "ssh"),
        ("sshd", "mlkem768x25519-sha512", "key_establishment", "ssh"),
        ("ssh:mac", "hmac-sha1", "hashing", "ssh"),
        ("tls:443", "X25519", "key_establishment", "tls"),
        ("tls:8443", "X25519MLKEM768", "key_establishment", "tls"),
        ("tls:9443", "prime256v1", "key_establishment", "tls"),
        ("tls:9443", "AES256-GCM", "symmetric", "tls"),
    ):
        assert want in rows, want
    assert out["pqc"]["host"] == {"crypto_policy": "DEFAULT", "pqc_capable": False, "openssl_version": "3.2.2"}
    assert out["pqc"]["assessment_date"] == "2026-12-01"
    assert out["system_info"]["platform"] == "pqc_ansible_snapshot"
    assert "unparsable|cert|/etc/pki/tls/certs/broken.pem" in out["system_info"]["collector_notes"]
    # a measured endpoint without TLS 1.3 overrides the attestation, as for a collected one
    assert out["pqc"]["federal"]["tls_1_3_supported"] is False
    assert not any("client_offered_pqc" in r for r in out["pqc"]["crypto_inventory"])
    report = base._evaluate(out, tmp_path)
    assert report["inventory_assets_unrecognised"] == 0
    assert report["inventory_assets_quantum_vulnerable"] > 0 and report["compliant"] is False


@pytest.mark.parametrize("report", (None, [], {}, {"host": "h"}, {"host": "", "tls_services": []},
                                    {"collected_at": "2026-12-01T00:00:00Z", "ssh_host_keys": []}))
def test_something_that_is_not_a_snapshot_gives_no_inventory(report):
    lines, imp = _snapshot_lines(report)
    assert "end:ok" not in lines and [l for l in lines if l.startswith("not_read|snapshot|")]


def test_snapshot_entries_in_the_wrong_shape_are_notes_not_rows():
    lines, _imp = _snapshot_lines({
        "host": "h", "system_certificates": ["text", {"subject": "no path"}], "ssh_host_keys": [{"bits": 1}],
        "tls_services": [{"port": "https", "key_exchange": "X25519, 253 bits"}, {"port": 443, "key_exchange": "DH, 2048 bits", "cipher": "unknown"}],
        "sshd_crypto_lines": ["KexAlgorithms +sntrup761x25519-sha512", "Ciphers"]})
    assert lines.count("malformed|system_certificates") == 1 and "malformed|ssh_host_keys" in lines
    assert "malformed|tls_services" in lines and "tls|443|ffdhe2048|" in lines
    assert "unparsed|sshd|KexAlgorithms" in lines and "unparsed|sshd|Ciphers" in lines
    assert not [l for l in lines if l.startswith(("kex|", "alg|", "cert|", "sshkey|", "tlssuite|"))]
    assert "info|snapshot_collected_at|not stated" in lines and lines[-1] == "end:ok"


# ── wiring ───────────────────────────────────────────────────────────────────

def test_playbook_wires_the_import_and_the_optional_export():
    play = yaml.safe_load((REPO / "ansible" / "playbooks" / "pqc_readiness_assessment.yml").read_text())[0]
    tasks = {t["name"]: t for t in play["tasks"]}
    imp = next(t for t in play["tasks"] if "collect_pqc_import_facts.yml" in str(t.get("ansible.builtin.include_tasks")))
    assert imp["when"] == "pqc_platform_resolved in ['cbom', 'pqc_ansible_snapshot']"
    exp = tasks["Write the collected inventory as a CycloneDX 1.6 CBOM (optional)"]
    assert exp["when"] == "pqc_export_cbom | default(false) | bool"
    names = [t["name"] for t in play["tasks"]]
    # the export runs after the policy answered, so it can carry the verdict
    assert names.index(exp["name"]) > names.index("Extract report fields")
    for f in ("collect_pqc_import_facts.yml", "pqc_export_cbom.yml"):
        for t in yaml.safe_load((REPO / "ansible" / "tasks" / f).read_text()):
            if t.get("delegate_to") == "localhost":
                assert t.get("become") is False, t["name"]


def test_schema_files_are_the_cyclonedx_1_6_ones():
    schema = json.loads((SCHEMA / "bom-1.6.schema.json").read_text())
    assert schema["$id"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
    assert "cryptographic-asset" in schema["definitions"]["component"]["properties"]["type"]["enum"]
