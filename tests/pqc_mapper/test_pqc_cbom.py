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
TODAY = "2026-12-07"   # the controller's date in these tests; the fixtures are dated within 30 days of it


def _import(document, host="inv-host", today=TODAY, max_age_days=30):
    return _plain(cbom.pqc_cbom_import(document, host, today, max_age_days))


# The documents in the row-level tests below are not whole-host inventories (one component, or the
# pqc.ansible CBOM of a host with no certificate store in it). A CBOM states nothing about a class it holds
# no asset of, so by default such an import is incomplete (test_a_cbom_with_no_asset_of_a_required_class_
# is_incomplete). Here the site states that it requires no class of the document.
NO_CLASS_REQUIRED = {"pqc_required_sections": []}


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
    imp = _import(document, host)
    extra = dict(site)
    extra["pqc_imported_rows"] = imp["rows"]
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
        del out["pqc"]["crypto_inventory"][0]["asset"]
    else:
        out["system_info"]["hostname"] = ""
    with pytest.raises(ValueError):
        cbom.pqc_cbom_export(out)


def test_export_of_an_imported_inventory_keeps_its_incomplete_rows_on_record():
    """An imported row with no algorithm cannot be a component (a component needs a name). It is
    listed on the document, so the export of an imported inventory neither fails nor hides it."""
    imp = _import(_other())
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=imp["rows"]), host="inv-host")
    doc = _plain(cbom.pqc_cbom_export(out, None, "2026-12-07T00:00:00Z"))
    _assert_cyclonedx_1_6(doc)
    validator = _validator()
    if validator is not None:
        assert [e.message[:300] for e in validator.iter_errors(doc)] == []
    kept = [c for c in doc["components"] if _props(c).get(NS + "incomplete_row") == "true"]
    assert [c["name"] for c in kept] == ["alg-noname", "orphan-secret-key", "bare-certificate"]
    assert all(c["type"] == "cryptographic-asset" and c["cryptoProperties"] == {
        "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "unknown"}} for c in kept)
    assert _props(kept[0])[NS + "usage"] == "signature" and _props(kept[2])[NS + "protocol"] == "x509"
    algorithms = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    assert len(algorithms) == 8 and len(algorithms) + len(kept) == len(imp["rows"])
    assert _props(doc["metadata"])[NS + "inventory_rows"] == "11"
    assert NS + "incomplete_row" not in _props(doc["metadata"])
    assert len([p for p in doc["metadata"]["properties"] if p["name"] == NS + "collector_note"]) == 5


def _imported_then_exported():
    imp = _import(_other())
    site = dict(base._attested("general"), pqc_imported_rows=imp["rows"])
    out = base._render(imp["lines"], site, host="inv-host")
    return out, _plain(cbom.pqc_cbom_export(out, None, TODAY + "T00:00:00Z")), base._attested("general")


def test_an_incomplete_row_survives_export_then_import_and_the_policy_reports_it(tmp_path):
    """A malformed (non-compliant) row must not disappear across export then import."""
    out, doc, site = _imported_then_exported()
    assert len([r for r in out["pqc"]["crypto_inventory"] if "algorithm" not in r]) == 3
    again, imp = _reimport(doc, site, "inv-host")
    assert imp["lines"][-1] == "end:ok"
    assert again["pqc"] == out["pqc"]                      # all eleven rows, in order, the incomplete ones included
    first, second = base._evaluate(out, tmp_path), base._evaluate(again, tmp_path)
    assert second == first and second["compliant"] is False
    assert len([v for v in second["violations"] if "is malformed" in v]) == 5
    notes = [n for n in again["system_info"]["collector_notes"] if n.startswith("not_assessable|cbom|")]
    assert len([n for n in notes if "had no algorithm for this row" in n]) == 3
    # imported under another host name, the rows are that host's
    other, _imp = _reimport(doc, site, "second-host")
    assert len(other["pqc"]["crypto_inventory"]) == 11
    assert all(r["asset"].startswith("second-host:") for r in other["pqc"]["crypto_inventory"])


def test_incomplete_rows_survive_without_aac_properties_too(tmp_path):
    out, doc, site = _imported_then_exported()
    imp = _import(_strip_aac_properties(doc))
    bare = [r for r in imp["rows"] if "algorithm" not in r]
    assert bare == [{"asset": "inv-host:alg-noname"}, {"asset": "inv-host:orphan-secret-key"},
                    {"asset": "inv-host:bare-certificate"}]
    assert len(imp["rows"]) == 11 and imp["lines"][-1] == "end:ok"
    report = base._evaluate(base._render(imp["lines"], dict(site, pqc_imported_rows=imp["rows"]), host="inv-host"), tmp_path)
    assert report["compliant"] is False and [v for v in report["violations"] if "is malformed" in v]


def test_an_incomplete_row_marker_cannot_name_another_host_or_an_unknown_usage():
    _out, doc, _site = _imported_then_exported()
    for c in doc["components"]:
        for p in c.get("properties", []):
            if _props(c).get(NS + "incomplete_row") == "true" and p["name"] == NS + "asset":
                p["value"] = "victim-host:sshd"
            if _props(c).get(NS + "incomplete_row") == "true" and p["name"] == NS + "usage":
                p["value"] = "compliant"
    imp = _import(doc)
    bare = [r for r in imp["rows"] if "algorithm" not in r]
    assert bare == [{"asset": "inv-host:alg-noname"}, {"asset": "inv-host:orphan-secret-key"},
                    {"asset": "inv-host:bare-certificate", "protocol": "x509"}]
    assert "victim-host" not in json.dumps(imp["rows"])


@pytest.mark.parametrize("damage", ("algorithm removed", "incomplete row removed", "row added", "count changed",
                                    "count not a number"))
def test_a_row_count_that_disagrees_with_the_document_is_refused(damage):
    _out, doc, site = _imported_then_exported()
    assert _import(doc)["lines"][-1] == "end:ok"
    if damage == "algorithm removed":
        victim = next(c for c in doc["components"] if c["name"] == "RSA-2048")
        doc["components"].remove(victim)
    elif damage == "incomplete row removed":
        doc["components"] = [c for c in doc["components"] if _props(c).get(NS + "incomplete_row") != "true"]
    elif damage == "row added":
        doc["components"].append({"type": "cryptographic-asset", "bom-ref": "extra", "name": "ML-KEM-768",
                                  "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}}})
    else:
        for p in doc["metadata"]["properties"]:
            if p["name"] == NS + "inventory_rows":
                p["value"] = "8" if damage == "count changed" else "eleven"
    imp = _import(doc)
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]
    assert [l for l in imp["lines"] if l.startswith("not_read|cbom|document|the document states ")]
    assert not [l for l in imp["lines"] if l.startswith("not_assessable")]
    again = base._render(imp["lines"], dict(site, pqc_imported_rows=imp["rows"]), host="inv-host")
    assert again["system_info"]["collector_ok"] is False and again["pqc"]["crypto_inventory"] == []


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
    imp = _import(_strip_aac_properties(doc), host)
    assert imp["lines"][-1] == "end:ok"
    assert not [l for l in imp["lines"] if l.startswith("not_assessable")]

    def native(r):
        protocol = r.get("protocol")
        return (r["asset"], r["algorithm"], r["usage"], "other" if protocol in ("code_signing", "s_mime") else protocol)

    assert sorted(map(native, imp["rows"]), key=repr) == sorted(map(native, out["pqc"]["crypto_inventory"]), key=repr)
    assert all(set(r) <= {"asset", "algorithm", "usage", "protocol"} for r in imp["rows"])
    assert "info|cbom_collected_on|2026-12-04" in imp["lines"]   # metadata.timestamp, as information


def test_declarations_in_a_document_are_not_read():
    """Migration plan, criticality, system and data lifetime are the importing site's to declare."""
    doc, out, site, host = _export()
    for c in doc["components"]:
        for p in c.get("properties", []):
            if p["name"] == NS + "pqc_migration_planned":
                p["value"] = "true"
            if p["name"] == NS + "criticality":
                p["value"] = "low"
    imp = _import(doc, host)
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
    imp = _import(_other())
    rows = imp["rows"]
    assert {"asset": "inv-host:tls-listener", "algorithm": "AES-256-GCM", "usage": "symmetric", "protocol": "tls"} in rows
    assert {"asset": "inv-host:tls-listener", "algorithm": "SHA-384", "usage": "hashing", "protocol": "tls"} in rows
    assert {"asset": "inv-host:tls-listener", "algorithm": "ML-KEM-768", "usage": "key_establishment", "protocol": "tls"} in rows
    assert {"asset": "inv-host:tls-listener", "algorithm": "ECDH-secp256r1", "usage": "key_establishment", "protocol": "tls"} in rows
    # the certificate's key is reached through its key material; the usage is the document's own
    assert {"asset": "inv-host:server-certificate", "algorithm": "RSA-2048", "usage": "key_establishment", "protocol": "x509"} in rows
    assert {"asset": "inv-host:server-certificate", "algorithm": "SHA256withRSA", "usage": "signature", "protocol": "x509"} in rows
    assert "info|cbom_collected_on|2026-11-20" in imp["lines"]
    assert "info|cbom_tool|fixture-discovery-tool 0.0.0" in imp["lines"] and imp["lines"][-1] == "end:ok"
    # a library is not a cryptographic asset and gives no row of its own
    assert not [r for r in rows if r.get("algorithm") == "fixture-tls-library"]


def test_import_keeps_what_it_cannot_assess_as_incomplete_rows_and_notes():
    imp = _import(_other())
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
    imp = _import(_other())
    site = dict(base._attested("general"), pqc_imported_rows=imp["rows"])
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
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": TODAY}, "components": [
        {"type": "cryptographic-asset", "bom-ref": "a", "name": "ML-KEM-768",
         "cryptoProperties": {"assetType": "algorithm"}}]}
    imp = _import(doc)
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
    imp = _import(doc)
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]
    assert [l for l in imp["lines"] if l.startswith("not_read|cbom|document|")]
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=[{"asset": "x", "algorithm": "ML-KEM-768", "usage": "key_establishment"}]))
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    assert [n for n in out["system_info"]["collector_notes"] if n.startswith("not_read|cbom|")]


def test_an_empty_cbom_is_an_empty_inventory_which_the_policy_reports(tmp_path):
    imp = _import({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": TODAY + "T00:00:00Z"}})
    assert imp["rows"] == [] and imp["lines"][-1] == "end:ok"
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=[]), host="inv-host")
    report = base._evaluate(out, tmp_path)
    assert report["compliant"] is False
    assert [v for v in report["violations"] if "crypto_inventory is empty" in v]


def test_import_without_a_host_name_is_refused():
    imp = _import(_other(), "")
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]


def test_hostile_text_in_a_document_is_hashed_and_never_evaluated():
    evil = "$(id);`id` <b>'x'"          # no template opening: a document that has one is refused whole
    doc = _other()
    doc["components"].append({"type": "cryptographic-asset", "bom-ref": "evil", "name": evil,
                              "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
                              "evidence": {"occurrences": [{"location": "a|b"}]}})
    doc["metadata"]["tools"]["components"][0]["name"] = evil
    imp = _import(doc)
    row = next(r for r in imp["rows"] if r.get("algorithm", "").startswith("unsafe:"))
    assert row["algorithm"].startswith("unsafe:") and row["asset"] == "inv-host:a_b" and row["usage"] == "hashing"
    assert "unsafe_name|cbom" in imp["lines"]
    assert "(id)" not in json.dumps(imp) and "<b>" not in json.dumps(imp)
    out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=imp["rows"]), host="inv-host")
    blob = json.dumps(out)
    assert "uid=" not in blob and "(id)" not in blob


def test_mapper_copies_a_template_in_an_imported_row_without_evaluating_it():
    evil = "{{ 7*7 }}{{ lookup('pipe','id') }}"
    rows = [{"asset": "inv-host:" + evil, "algorithm": evil, "usage": "hashing"}]
    out = base._render(["end:ok"], dict(base._attested("general"), pqc_imported_rows=rows), host="inv-host")
    assert out["pqc"]["crypto_inventory"][0]["algorithm"] == evil
    assert "uid=" not in json.dumps(out)


def test_filter_output_is_marked_unsafe_for_ansible():
    pytest.importorskip("ansible", reason="ansible filter plugins unavailable")
    imp = cbom.pqc_cbom_import(_other(), "inv-host", TODAY)
    assert base.never_a_template(imp["rows"][0]["algorithm"])
    assert base.never_a_template(imp["lines"][0])
    out, _site, _host = _collected("linux_fixture")
    doc = cbom.pqc_cbom_export(out)
    assert base.never_a_template(doc["components"][0]["name"])


# ── import: pqc.ansible crypto_posture_snapshot ──────────────────────────────

def _snapshot():
    data = json.loads((FIX / "pqc_ansible_snapshot.json").read_text())
    comment = data.pop("_comment")
    assert "WRITTEN FROM" in comment and "NOT CAPTURED FROM" in comment
    return data


def _snapshot_lines(report, today=TODAY, max_age_days=30):
    imp = _plain(cbom.pqc_snapshot_import(report, today, max_age_days))
    return list(base.lines_for(imp["lines"], "linux")), imp


def test_snapshot_becomes_the_linux_collectors_lines():
    lines, imp = _snapshot_lines(_snapshot())
    assert imp["rows"] == [] and lines[-1] == "end:ok"
    assert "info|snapshot_collected_on|2026-12-01" in lines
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
    out = base._render(lines, base._attested("federal"), host="inv-host")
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
    assert out["pqc"]["assessment_date"] == "2026-12-04"   # the site's, never the report's 2026-12-01
    assert out["system_info"]["collector_info"]["snapshot_collected_on"] == "2026-12-01"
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
        "host": "h", "collected_at": TODAY + "T08:00:00Z", "system_certificates": ["text", {"subject": "no path"}], "ssh_host_keys": [{"bits": 1}],
        "tls_services": [{"port": "https", "key_exchange": "X25519, 253 bits"}, {"port": 443, "key_exchange": "DH, 2048 bits", "cipher": "unknown"}],
        "sshd_crypto_lines": ["KexAlgorithms +sntrup761x25519-sha512", "Ciphers"]})
    assert lines.count("malformed|system_certificates") == 1 and "malformed|ssh_host_keys" in lines
    assert "malformed|tls_services" in lines and "tls|443|ffdhe2048|" in lines
    assert "unparsed|sshd|KexAlgorithms" in lines and "unparsed|sshd|Ciphers" in lines
    assert not [l for l in lines if l.startswith(("kex|", "alg|", "cert|", "sshkey|", "tlssuite|"))]
    assert lines[-1] == "end:ok"


# ── a document is untrusted input ────────────────────────────────────────────

def _dated(stamp):
    doc = _other()
    if stamp is None:
        del doc["metadata"]["timestamp"]
    else:
        doc["metadata"]["timestamp"] = stamp
    return doc


def test_a_document_cannot_move_the_deadline_clock():
    """Deadlines are evaluated against the controller's date; the document's date is information."""
    import datetime
    imp = _import(_other())
    assert "assessment_date" not in imp
    # no pqc_assessment_date from the site: the mapper's own default (the controller's clock) applies
    site = base._attested("federal")
    site.pop("pqc_assessment_date", None)
    before = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    out = base._render(imp["lines"], dict(site, pqc_imported_rows=imp["rows"]), host="inv-host")
    after = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    assert out["pqc"]["assessment_date"] in (before, after)
    assert out["pqc"]["assessment_date"] != "2026-11-20"
    assert out["system_info"]["collector_info"]["cbom_collected_on"] == "2026-11-20"
    # the task file does not set the assessment date from the document
    text = (REPO / "ansible" / "tasks" / "collect_pqc_import_facts.yml").read_text()
    tasks = yaml.safe_load(text)
    assert not [t for t in tasks if "pqc_assessment_date" in json.dumps(t)]
    assert "now(utc=true" in text and "pqc_import_max_age_days" in text


def test_the_aac_assessment_date_property_does_not_override_the_timestamp():
    doc = _dated("2020-01-01T00:00:00Z")
    doc["metadata"]["properties"].append({"name": NS + "assessment_date", "value": TODAY})
    imp = _import(doc)
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]
    assert [l for l in imp["lines"] if l.startswith("not_read|cbom|document|collected 2020-01-01")]
    # and a property cannot make a current document look like one from another day
    doc = _dated(TODAY + "T00:00:00Z")
    doc["metadata"]["properties"].append({"name": NS + "assessment_date", "value": "2031-01-01"})
    imp = _import(doc)
    assert imp["lines"][-1] == "end:ok" and "info|cbom_collected_on|" + TODAY in imp["lines"]
    assert "2031" not in json.dumps(imp)


@pytest.mark.parametrize("stamp, max_age, accepted", (
    ("2026-12-07T23:59:59Z", 30, True),          # today
    ("2026-12-08T00:00:00Z", 30, False),         # tomorrow: in the future
    ("2031-01-01T00:00:00Z", 30, False),
    ("2026-12-08T01:00:00+14:00", 30, True),     # still today in UTC
    ("2026-11-07T12:00:00Z", 30, True),          # exactly 30 days
    ("2026-11-06T12:00:00Z", 30, False),         # 31 days
    ("2026-11-06T12:00:00Z", 365, True),         # the site allows a year
    ("2026-12-06", 0, False),                    # the site allows nothing older than today
    ("2026-12-07", 0, True),
    (None, 30, False),                           # undated: its age is unknown
    ("", 30, False), ("last tuesday", 30, False), ("2026-13-45T00:00:00Z", 30, False), (20261207, 30, False),
))
def test_a_document_dated_in_the_future_or_too_old_is_refused(stamp, max_age, accepted):
    imp = _import(_dated(stamp), max_age_days=max_age)
    if accepted:
        assert imp["lines"][-1] == "end:ok" and len(imp["rows"]) == 11
    else:
        assert imp["rows"] == [] and "end:ok" not in imp["lines"]
        assert [l for l in imp["lines"] if l.startswith("not_read|cbom|document|")]
        assert "unsafe_name|not_read" not in imp["lines"]   # the reason is readable
        out = base._render(imp["lines"], dict(base._attested("general"), pqc_imported_rows=imp["rows"]))
        assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []


@pytest.mark.parametrize("today, max_age", ((None, 30), ("", 30), ("yesterday", 30), (TODAY, -1), (TODAY, "30"),
                                            (TODAY, True), (TODAY, None)))
def test_import_without_a_usable_clock_or_age_limit_is_refused(today, max_age):
    imp = _plain(cbom.pqc_cbom_import(_other(), "inv-host", today, max_age))
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]
    lines, _imp = _snapshot_lines(_snapshot(), today, max_age)
    assert "end:ok" not in lines


@pytest.mark.parametrize("stamp, accepted", (("2026-12-07T00:00:00Z", True), ("2026-12-08T00:00:00Z", False),
                                              ("2026-10-01T00:00:00Z", False), (None, False), ("soon", False)))
def test_a_snapshot_dated_in_the_future_or_too_old_is_refused(stamp, accepted):
    report = _snapshot()
    if stamp is None:
        del report["collected_at"]
    else:
        report["collected_at"] = stamp
    lines, imp = _snapshot_lines(report)
    assert "assessment_date" not in imp
    assert (lines[-1] == "end:ok") is accepted
    if not accepted:
        assert [l for l in lines if l.startswith("not_read|snapshot|report|")]
        assert not [l for l in lines if l.startswith(("cert|", "kex|", "tls|", "sshkey|", "alg|"))]


def _aac_algorithm(ref, name, **props):
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
            "properties": [{"name": NS + k, "value": v} for k, v in props.items()]}


def _doc(components, subject="exporting-host"):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"timestamp": TODAY + "T00:00:00Z",
                         "component": {"type": "device", "bom-ref": "subject", "name": subject}},
            "components": components}


def test_imported_assets_are_bound_to_the_importing_host():
    doc = _doc([
        _aac_algorithm("a", "RSA-2048", asset="inv-host:sshd", usage="signature", protocol="ssh"),
        _aac_algorithm("b", "RSA-2048", asset="exporting-host:/etc/pki/tls/certs/server.pem", usage="signature", protocol="x509"),
        _aac_algorithm("c", "RSA-2048", asset="other-host:sshd", usage="signature", protocol="ssh"),
        _aac_algorithm("d", "RSA-2048", asset="sshd", usage="signature", protocol="ssh"),
        _aac_algorithm("e", "RSA-2048", asset="inv-host:", usage="signature", protocol="ssh"),
        _aac_algorithm("f", "RSA-2048", asset="", usage="signature", protocol="ssh"),
    ])
    imp = _import(doc)
    rows = imp["rows"]
    assert rows[0] == {"asset": "inv-host:sshd", "algorithm": "RSA-2048", "usage": "signature", "protocol": "ssh"}
    # the document's own subject is rewritten to the importing host
    assert rows[1] == {"asset": "inv-host:/etc/pki/tls/certs/server.pem", "algorithm": "RSA-2048",
                       "usage": "signature", "protocol": "x509"}
    # any other host part is not accepted: the asset is built from the component, on the importing host
    assert rows[2:] == [{"asset": "inv-host:" + ref, "algorithm": "RSA-2048", "usage": "signature"} for ref in "cdef"]
    assert all(r["asset"].startswith("inv-host:") for r in rows)
    notes = [l for l in imp["lines"] if l.startswith("not_assessable|cbom|")]
    assert [n.split("|")[2] for n in notes] == ["c", "d", "e", "f"]
    assert all("does not name an asset of this host" in n for n in notes)


def test_a_document_cannot_claim_another_hosts_migration_plan(tmp_path):
    """The site planned migration for other-host:sshd. A document imported as inv-host that names
    that asset gets no plan: its row is inv-host's, not planned, and the policy reports it."""
    doc = _doc([_aac_algorithm("c", "RSA-2048", asset="other-host:sshd", usage="signature", protocol="ssh")])
    imp = _import(doc)
    site = dict(base._attested("general"), pqc_migration_planned_default=False,
                pqc_migration_planned_assets=["other-host:sshd"], pqc_imported_rows=imp["rows"], **NO_CLASS_REQUIRED)
    out = base._render(imp["lines"], site, host="inv-host")
    assert [(r["asset"], r["pqc_migration_planned"]) for r in out["pqc"]["crypto_inventory"]] == [("inv-host:c", False)]
    report = base._evaluate(out, tmp_path)
    assert report["compliant"] is False
    assert [c["migration_state"] for c in report["inventory_classification"]] == ["not_planned"]


@pytest.mark.parametrize("name", ("cbom_other_tool", "tampered"))
def test_no_imported_row_names_another_host(name):
    doc = _other()
    if name == "tampered":
        for c in doc["components"]:
            c.setdefault("properties", []).append({"name": NS + "asset", "value": "victim-host:sshd"})
    imp = _import(doc)
    assert imp["rows"] and all(r["asset"].startswith("inv-host:") for r in imp["rows"])
    assert "victim-host" not in json.dumps(imp["rows"])


def test_usage_and_protocol_from_a_document_are_accepted_only_when_known():
    doc = _doc([
        _aac_algorithm("a", "RSA-2048", asset="inv-host:x", usage="compliant", protocol="ssh"),
        _aac_algorithm("b", "RSA-2048", asset="inv-host:y", usage="signature", protocol="carrier-pigeon"),
        _aac_algorithm("c", "RSA-2048", asset="inv-host:z", usage="", protocol=""),
        _aac_algorithm("d", "RSA-2048", asset="inv-host:w", client_offered_pqc="maybe"),
    ])
    imp = _import(doc)
    assert imp["rows"] == [
        {"asset": "inv-host:x", "algorithm": "RSA-2048", "protocol": "ssh"},     # no usage: the policy reports it
        {"asset": "inv-host:y", "algorithm": "RSA-2048", "usage": "signature"},  # no protocol
        {"asset": "inv-host:z", "algorithm": "RSA-2048"},
        {"asset": "inv-host:w", "algorithm": "RSA-2048", "usage": "signature"},  # from the primitive; no flag
    ]
    notes = "\n".join(l for l in imp["lines"] if l.startswith("not_assessable|cbom|"))
    assert "a|the aac:pqc:usage property is not a usage the policy knows" in notes
    assert "b|the aac:pqc:protocol property is not a protocol the policy knows" in notes
    assert "not_assessable|cbom|c|" in notes and "not_assessable|cbom|d|" not in notes


NEVER_DROPPED = (
    # (component, the row it must give, a phrase of its note)
    ({"type": "cryptographic-asset", "bom-ref": "pw", "name": "db-password",
      "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "password"}}},
     {"asset": "inv-host:db-password"}, "key material names no algorithm"),
    ({"type": "cryptographic-asset", "bom-ref": "dangling", "name": "dangling-key",
      "cryptoProperties": {"assetType": "related-crypto-material",
                           "relatedCryptoMaterialProperties": {"type": "private-key", "algorithmRef": "no-such-ref"}}},
     {"asset": "inv-host:dangling-key"}, "key material names no algorithm"),
    ({"type": "cryptographic-asset", "bom-ref": "bare-material", "name": "bare-material",
      "cryptoProperties": {"assetType": "related-crypto-material"}},
     {"asset": "inv-host:bare-material"}, "key material names no algorithm"),
    ({"type": "cryptographic-asset", "bom-ref": "noprops", "name": "no-crypto-properties"},
     {"asset": "inv-host:no-crypto-properties"}, "assetType is missing"),
    ({"type": "cryptographic-asset", "bom-ref": "future", "name": "future-thing",
      "cryptoProperties": {"assetType": "quantum-key-distribution"}},
     {"asset": "inv-host:future-thing"}, "assetType is missing"),
    ({"type": "cryptographic-asset", "bom-ref": "notdict", "name": "props-not-an-object", "cryptoProperties": "RSA"},
     {"asset": "inv-host:props-not-an-object"}, "assetType is missing"),
    ({"type": "library", "name": "no-ref-no-type", "cryptoProperties": {}},
     {"asset": "inv-host:no-ref-no-type"}, "assetType is missing"),
    ({"type": "library", "bom-ref": "libalg", "name": "RSA-1024",
      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}},
     {"asset": "inv-host:libalg", "algorithm": "RSA-1024", "usage": "signature"}, None),
    ({"type": "cryptographic-asset", "bom-ref": "proto-empty", "name": "empty-protocol",
      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["no-such-ref"]}}},
     {"asset": "inv-host:empty-protocol", "protocol": "tls"}, "names no algorithm"),
)


@pytest.mark.parametrize("component, row, why", NEVER_DROPPED, ids=[c[0]["name"] for c in NEVER_DROPPED])
def test_every_cryptographic_component_gives_a_row(component, row, why, tmp_path):
    for doc in (_doc([component]),
                _doc([{"type": "application", "name": "wrapper", "components": [component]}]),   # nested
                dict(_doc([]), metadata={"timestamp": TODAY, "component": {
                    "type": "application", "name": "subject", "components": [component]}})):       # under the subject
        imp = _import(doc)
        assert imp["rows"] == [row], doc
        assert imp["lines"][-1] == "end:ok"
        notes = [l for l in imp["lines"] if l.startswith("not_assessable|cbom|")]
        if why:
            assert len(notes) == 1 and why in notes[0]
    site = dict(base._attested("general"), pqc_imported_rows=imp["rows"], **NO_CLASS_REQUIRED)
    report = base._evaluate(base._render(imp["lines"], site, host="inv-host"), tmp_path)
    assert report["compliant"] is False
    if why:
        assert [v for v in report["violations"] if "is malformed" in v]


def test_the_documents_subject_and_entries_that_are_not_objects_are_not_skipped():
    subject = {"type": "cryptographic-asset", "bom-ref": "subject", "name": "hsm-key",
               "cryptoProperties": {"assetType": "related-crypto-material",
                                    "relatedCryptoMaterialProperties": {"type": "secret-key"}}}
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": TODAY, "component": subject},
           "components": ["RSA-2048", None, {"type": "library", "name": "plain-library"}]}
    imp = _import(doc)
    assert imp["rows"] == [{"asset": "inv-host:components[0]"}, {"asset": "inv-host:components[1]"},
                           {"asset": "inv-host:hsm-key"}]
    assert len([l for l in imp["lines"] if l.startswith("not_assessable|cbom|")]) == 3


def test_every_cryptographic_component_of_the_fixture_is_accounted_for():
    """Each component with cryptoProperties is an algorithm with a row, a group or key whose
    algorithm has a row on it, or an incomplete row of its own."""
    doc = _other()
    imp = _import(doc)
    assets = {r["asset"].split(":", 1)[1] for r in imp["rows"]}
    for c in doc["components"]:
        if "cryptoProperties" not in c:
            continue
        kind = c["cryptoProperties"]["assetType"]
        if kind == "algorithm":
            name = c["name"].strip()
            assert [r for r in imp["rows"]
                    if (name and r.get("algorithm", "").startswith(name)) or r["asset"].endswith(":" + c["bom-ref"])], c
        elif c["bom-ref"] == "key-server":
            assert "server-certificate" in assets     # its algorithm's row is on the certificate that holds it
        else:
            assert c["name"] in assets, c


# ── real documents: pqc.ansible on a RHEL 10.2 host ──────────────────────────

CAPTURED = HERE / "captured"
REAL_DAY = "2026-12-07"


def _real_report():
    data = json.loads((CAPTURED / "pqc_ansible_crypto_report_rhel10.json").read_text())
    comment = data.pop("_comment")
    assert comment.startswith("REAL OUTPUT, SANITISED") and "c3f4051c" in comment
    return data


def _real_cbom():
    doc = json.loads((CAPTURED / "pqc_ansible_cbom_rhel10.json").read_text())
    note = doc["properties"][0]
    assert note["name"] == "fixture:note" and note["value"].startswith("REAL OUTPUT, SANITISED") and "c3f4051c" in note["value"]
    return doc


def test_real_documents_are_sanitised():
    text = (CAPTURED / "pqc_ansible_crypto_report_rhel10.json").read_text() + (CAPTURED / "pqc_ansible_cbom_rhel10.json").read_text()
    report, doc = _real_report(), _real_cbom()
    assert report["host"] == "host.example.com" and doc["metadata"]["component"]["name"] == "host.example.com"
    assert [k["fingerprint"][:22] for k in report["ssh_host_keys"]] == ["SHA256:FAKEFINGERPRINT"] * 3
    assert doc["serialNumber"] == "urn:uuid:00000000-0000-4000-8000-000000000001"
    # every bom-ref that is not the hash of an algorithm name was renumbered
    refs = [c["bom-ref"] for c in doc["components"]] + [doc["metadata"]["component"]["bom-ref"]]
    assert all(r.startswith("algo-") or re.fullmatch(r"[a-z]+-0{11}[1-9]", r) for r in refs), refs
    assert not re.search(r"(?i)\blab\b|-lab-|192\.168\.|10\.\d+\.\d+\.\d+\b(?!\))", text)


# every key of the real report: what the importer reads, and what it does not
SNAPSHOT_READ = {"host", "collected_at", "openssl_version", "openssl_kem_algorithms", "openssl_kem_algorithms_rc",
                 "crypto_policy", "ssh_host_keys", "system_certificates", "nss_certificates", "java_certificates",
                 "nginx_certificates", "tls_services", "tls13_probes", "sshd_crypto_lines"}
SNAPSHOT_NOT_READ = {"openssl_packages", "openssl_version_rc", "openssl_tls1_3_groups", "openssl_tls1_3_groups_rc",
                     "openssl_providers", "openssl_providers_rc", "os_release", "web_servers", "rpm_pq", "sshd_first_kex",
                     "nginx_present", "sshd_crypto_lines_commented"}


def test_real_snapshot_keys_are_all_accounted_for():
    """A key the role adds later shows up here, not as a silent gap."""
    assert set(_real_report()) == SNAPSHOT_READ | SNAPSHOT_NOT_READ


def test_real_snapshot_through_the_parser_the_mapper_and_the_policy(tmp_path):
    lines, imp = _snapshot_lines(_real_report(), REAL_DAY)
    assert lines[-1] == "end:ok" and imp["rows"] == []
    for want in ("openssl|3.5.5", "mlkem_available|yes", "crypto_policy|DEFAULT", "fips|0",
                 "sshkey|/etc/ssh/ssh_host_rsa_key.pub|RSA|3072", "sshkey|/etc/ssh/ssh_host_ecdsa_key.pub|ECDSA|256",
                 "tls|8443|X25519MLKEM768|TLSv1.3",           # port and rc values are strings in the real fact
                 "alg|tls:8443|signature|mldsa65|tls",        # peer_signature: the listener signs with ML-DSA-65
                 "tls13|tls:8443|yes", "kex|diffie-hellman-group-exchange-sha256"):
        assert want in lines, want
    assert not [l for l in lines if l.startswith(("cert|", "not_read", "malformed", "unparsed", "unsafe_name"))]
    assert "FAKEFINGERPRINT" not in json.dumps(lines) and "hybrid" not in json.dumps(lines)   # fingerprints, posture: not read
    out = base._render(lines, base._attested("federal"), host="host.example.com")
    rows = out["pqc"]["crypto_inventory"]
    assert len(rows) == 48 and all(r["asset"].startswith("host.example.com:") for r in rows)
    assert out["pqc"]["host"] == {"crypto_policy": "DEFAULT", "pqc_capable": True, "openssl_version": "3.5.5"}
    assert out["system_info"]["tls_1_3_measured"]["supported"] == ["host.example.com:tls:8443"]
    assert out["system_info"]["collector_notes"] == []
    report = base._evaluate(out, tmp_path)
    assert report["inventory_assets_unrecognised"] == 0 and report["inventory_assets_total"] == 48
    classes = {(c["asset"].split(":", 1)[1], c["algorithm"]): c["class"] for c in report["inventory_classification"]}
    assert classes[("tls:8443", "X25519MLKEM768")] == "hybrid"
    assert classes[("tls:8443", "mldsa65")] == "post_quantum"
    assert classes[("/etc/ssh/ssh_host_rsa_key.pub", "RSA-3072")] == "quantum_vulnerable"
    assert classes[("sshd", "mlkem768x25519-sha256")] == "hybrid"
    assert not [v for v in report["violations"] if "is malformed" in v]


def test_real_cbom_is_valid_and_gives_a_row_for_every_algorithm_use(tmp_path):
    doc = _real_cbom()
    validator = _validator()
    if validator is not None:
        assert [e.message[:300] for e in validator.iter_errors(doc)] == []
    imp = _import(doc, "host.example.com", REAL_DAY)
    rows = imp["rows"]
    assert imp["lines"][-1] == "end:ok" and len(rows) == 31
    assert "info|cbom_tool|pqc.ansible 1.0.0" in imp["lines"]
    assets = [r["asset"] for r in rows]
    # 3 host keys, 3 rows on the TLS listener, 25 on sshd; the host component repeats none of them
    assert assets.count("host.example.com:TLS service on port 8443") == 3
    assert assets.count("host.example.com:SSH service _sshd_") == 25      # "(sshd)": the brackets become "_"
    assert {a for a in assets if "host key" in a} == {"host.example.com:SSH host key: " + k for k in ("RSA", "ECDSA", "ED25519")}
    assert "unsafe_name|cbom" in imp["lines"] and not [a for a in assets if "unsafe:" in a]
    by = {(r["asset"].split(":", 1)[1], r.get("algorithm")): r for r in rows}
    assert by[("SSH host key: RSA", "RSA-3072")]["usage"] == "key_establishment"    # the document says pke
    assert ("SSH host key: ED25519", "ED25519") in by                               # not ED25519-256
    assert ("SSH host key: ECDSA", "ECDSA-256") in by                               # its key size is in the parameter set
    assert by[("TLS service on port 8443", "mldsa65")] == {
        "asset": "host.example.com:TLS service on port 8443", "algorithm": "mldsa65", "usage": "signature", "protocol": "tls"}
    assert by[("SSH service _sshd_", "ecdh-sha2-nistp256")]["usage"] == "key_establishment"   # not ...-2
    # six MACs carry primitive "unknown" and no function: rows without a usage, with a note each
    no_usage = [r["algorithm"] for r in rows if "usage" not in r]
    assert no_usage == ["hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                        "hmac-sha2-256", "umac-128@openssh.com", "hmac-sha2-512"]
    assert len([l for l in imp["lines"] if l.startswith("not_assessable|cbom|")]) == 6
    assert "protocol" not in by[("SSH host key: RSA", "RSA-3072")]

    out = base._render(imp["lines"], dict(base._attested("federal"), pqc_imported_rows=rows, **NO_CLASS_REQUIRED),
                       host="host.example.com")
    assert "host" not in out["pqc"]                              # the CBOM carries no host evidence AAC reads
    report = base._evaluate(out, tmp_path)
    assert report["compliant"] is False
    assert len([v for v in report["violations"] if "is malformed" in v]) == 6
    classes = {(c["asset"].split(":", 1)[1], c["algorithm"]): c["class"] for c in report["inventory_classification"]}
    assert classes[("TLS service on port 8443", "mldsa65")] == "post_quantum"
    assert classes[("TLS service on port 8443", "X25519MLKEM768")] == "hybrid"
    assert classes[("SSH host key: RSA", "RSA-3072")] == "quantum_vulnerable"
    assert classes[("SSH host key: ED25519", "ED25519")] == "quantum_vulnerable"
    assert classes[("SSH host key: ECDSA", "ECDSA-256")] == "unrecognised"           # reported, never passed
    assert classes[("SSH service _sshd_", "curve25519-sha256")] == "quantum_vulnerable"


def test_security_levels_and_classes_in_a_document_are_not_trusted(tmp_path):
    """The real CBOM says nistQuantumSecurityLevel 0 for mldsa65 and marks classes of its own.
    Nothing of that is read: turning every claim upside down changes no row and no decision."""
    doc = _real_cbom()
    levels = {c["name"]: c["cryptoProperties"]["algorithmProperties"].get("nistQuantumSecurityLevel")
              for c in doc["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    assert levels["mldsa65"] == 0 and levels["RSA"] == 0 and levels["X25519MLKEM768"] == 3
    before = _import(doc, "host.example.com", REAL_DAY)
    lied = _real_cbom()
    for c in lied["components"]:
        alg = c.get("cryptoProperties", {}).get("algorithmProperties")
        if alg is not None:
            alg["nistQuantumSecurityLevel"] = 6
            alg["classicalSecurityLevel"] = 256
            alg["certificationLevel"] = ["fips140-3-l4"]
            c["properties"] = [{"name": "pqc:algorithm-class", "value": "pqc"}]
    lied["properties"].append({"name": "ssh:first-kex:posture", "value": "pqc"})
    after = _import(lied, "host.example.com", REAL_DAY)
    assert after["rows"] == before["rows"]
    blob = json.dumps(after)
    assert "SecurityLevel" not in blob and "fips140" not in blob and "algorithm-class" not in blob
    site = dict(base._attested("federal"), pqc_imported_rows=after["rows"], **NO_CLASS_REQUIRED)
    report = base._evaluate(base._render(after["lines"], site, host="host.example.com"), tmp_path)
    classes = {c["algorithm"]: c["class"] for c in report["inventory_classification"]}
    assert classes["RSA-3072"] == "quantum_vulnerable" and classes["mldsa65"] == "post_quantum"
    assert report["compliant"] is False


def test_what_the_real_cbom_does_not_carry_that_the_real_snapshot_does():
    """Same host, same run: the role's report gives 48 rows, its CBOM 31."""
    lines, _imp = _snapshot_lines(_real_report(), REAL_DAY)
    snapshot = base._render(lines, base._attested("federal"), host="host.example.com")["pqc"]["crypto_inventory"]
    cbom_rows = _import(_real_cbom(), "host.example.com", REAL_DAY)["rows"]
    in_cbom = {r.get("algorithm") for r in cbom_rows}
    missing = [r for r in snapshot if r["algorithm"] not in in_cbom
               and not (r["algorithm"].startswith("DH-") or r["asset"].endswith(("key.pub", ":tls:8443")))]
    # the sixteen host-key algorithms sshd accepts are not in the CBOM at all
    assert len(missing) == 16 and {r["asset"] for r in missing} == {"host.example.com:ssh:hostkey_algorithms"}


# ── names, text and JSON input ───────────────────────────────────────────────

@pytest.mark.parametrize("name, props, want", (
    ("RSA", {"parameterSetIdentifier": "3072"}, "RSA-3072"),
    ("AES", {"parameterSetIdentifier": "256", "mode": "gcm"}, "AES-256-GCM"),
    ("ED25519", {"parameterSetIdentifier": "256"}, "ED25519"),
    ("ecdh-sha2-nistp256", {"parameterSetIdentifier": "2"}, "ecdh-sha2-nistp256"),
    ("mlkem768x25519-sha256", {"parameterSetIdentifier": "768"}, "mlkem768x25519-sha256"),
    ("ECDSA", {"parameterSetIdentifier": "256"}, "ECDSA-256"),
    ("ECDSA", {"curve": "secp256r1"}, "ECDSA-secp256r1"),
    ("aes256-ctr", {"mode": "ctr"}, "aes256-ctr"),
))
def test_parameter_set_is_added_only_to_a_name_that_states_no_number(name, props, want):
    c = {"name": name, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}}
    assert cbom._algorithm_name(c) == want


@pytest.mark.parametrize("where", ("component name", "property value", "dict key", "nested"))
def test_a_document_that_holds_template_text_is_refused(where):
    doc, report = _other(), _snapshot()
    evil = "{{ lookup('pipe', 'id') }}"
    if where == "component name":
        doc["components"][1]["name"] = evil
        report["ssh_host_keys"][0]["path"] = evil
    elif where == "property value":
        doc["metadata"]["properties"].append({"name": "x", "value": "a {% if x %}"})
        report["crypto_policy"]["fips_output"] = "a {% if x %}"
    elif where == "dict key":
        doc["metadata"][evil] = 1
        report[evil] = 1
    else:
        doc["components"].append({"type": "library", "name": "x", "components": [{"type": "library", "name": "{# c #}"}]})
        report["openssl_packages"] = {"openssl": [{"name": "{# c #}"}]}
    imp = _import(doc)
    assert imp["rows"] == [] and "end:ok" not in imp["lines"]
    assert "not_read|cbom|document|the document holds template text and is refused without being evaluated" in imp["lines"]
    assert "lookup" not in json.dumps(imp)
    lines, _imp = _snapshot_lines(report)
    assert "end:ok" not in lines and "lookup" not in json.dumps(lines)
    assert [l for l in lines if l.startswith("not_read|snapshot|report|the report holds template text")]


def test_json_text_is_parsed_by_the_filter_and_anything_else_is_refused():
    """The task hands a file's content, or a variable through aac.pqc.raw_var, over as JSON text."""
    text = (FIX / "cbom_other_tool.json").read_text()
    assert _plain(cbom.pqc_cbom_import(text, "inv-host", TODAY)) == _import(_other())
    assert _plain(cbom.pqc_cbom_import(text.encode(), "inv-host", TODAY)) == _import(_other())
    for bad in ("not json", "", "[1, 2]", '"text"', b"\xff\xfe"):
        imp = _plain(cbom.pqc_cbom_import(bad, "inv-host", TODAY))
        assert imp["rows"] == [] and "end:ok" not in imp["lines"]
        lines, _imp = _snapshot_lines(bad)
        assert "end:ok" not in lines
    report = json.loads((FIX / "pqc_ansible_snapshot.json").read_text())
    report.pop("_comment")
    assert _plain(cbom.pqc_snapshot_import(json.dumps(report), TODAY)) == _plain(cbom.pqc_snapshot_import(report, TODAY))


# ── the task file, run by Ansible on localhost with fixtures only ────────────

PLAY = """
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    pqc_platform_resolved: "{{ plat }}"
    pqc_profile: general
  tasks:
    - ansible.builtin.set_fact:
        pqc_crypto_report: "{{ lookup('ansible.builtin.file', fact_file) | from_json }}"
      when: fact_file is defined
    - ansible.builtin.include_tasks: %(tasks)s/collect_pqc_import_facts.yml
    - ansible.builtin.include_tasks: %(tasks)s/pqc_build_opa_input.yml
      vars: {opa_hostname: "{{ inventory_hostname }}"}
    - ansible.builtin.copy:
        content: "{{ opa_input | to_json }}"
        dest: "{{ out_file }}"
"""


def _run_task(tmp_path, plat, extra=None, document=None):
    """Run collect_pqc_import_facts.yml + the mapper with ansible-playbook, in its own process."""
    import subprocess
    import sys
    play = tmp_path / "play.yml"
    play.write_text(PLAY % {"tasks": REPO / "ansible" / "tasks"})
    out = tmp_path / "opa_input.json"
    args = {"plat": plat, "out_file": str(out)}
    args.update(extra or {})
    if document is not None:
        args["pqc_import_document"] = document
    (tmp_path / "extra.json").write_text(json.dumps(args))
    env = dict(__import__("os").environ, ANSIBLE_COLLECTIONS_PATH=str(REPO / "collections"),
               ANSIBLE_LOCALHOST_WARNING="false", ANSIBLE_DEPRECATION_WARNINGS="false", ANSIBLE_NOCOLOR="1")
    res = subprocess.run([sys.executable, "-m", "ansible", "playbook", str(play), "-e", "@" + str(tmp_path / "extra.json")],
                         capture_output=True, text=True, cwd=tmp_path, env=env)
    return res, (json.loads(out.read_text()) if out.exists() else None)


def test_inline_document_is_imported_like_a_file(tmp_path):
    """pqc_import_document: how an AAP workflow hands the document to the assessment node."""
    doc = _real_cbom()
    doc["metadata"]["timestamp"] = _now_utc()          # the task uses the real clock
    res, inline = _run_task(tmp_path, "cbom", document=doc, extra=NO_CLASS_REQUIRED)
    assert res.returncode == 0, res.stdout[-1500:]
    path = tmp_path / "doc.json"
    path.write_text(json.dumps(doc))
    (tmp_path / "second").mkdir()
    res, from_file = _run_task(tmp_path / "second", "cbom", extra=dict(NO_CLASS_REQUIRED, pqc_import_path=str(path)))
    assert res.returncode == 0, res.stdout[-1500:]
    assert inline == from_file
    assert inline["system_info"]["collector_ok"] is True and len(inline["pqc"]["crypto_inventory"]) == 31
    assert all(r["asset"].startswith("localhost:") for r in inline["pqc"]["crypto_inventory"])
    assert inline["pqc"]["assessment_date"] == _now_utc()[:10]


def test_inline_snapshot_and_the_fact_set_earlier_in_the_job(tmp_path):
    report = _real_report()
    report["collected_at"] = _now_utc()
    res, inline = _run_task(tmp_path, "pqc_ansible_snapshot", document=report)
    assert res.returncode == 0, res.stdout[-1500:]
    assert len(inline["pqc"]["crypto_inventory"]) == 48 and inline["system_info"]["platform"] == "pqc_ansible_snapshot"
    fact = tmp_path / "fact.json"
    fact.write_text(json.dumps(report))
    (tmp_path / "second").mkdir()
    res, from_fact = _run_task(tmp_path / "second", "pqc_ansible_snapshot", extra={"fact_file": str(fact)})
    assert res.returncode == 0, res.stdout[-1500:]
    assert from_fact == inline


def test_inline_document_is_never_evaluated_as_a_template(tmp_path):
    """Ansible templates a variable when a playbook names it. A hostile document handed over as
    an extra var must not run anything on the controller: it is read raw and refused."""
    marker = tmp_path / "PWNED"
    doc = _real_cbom()
    doc["metadata"]["timestamp"] = _now_utc()
    doc["components"][0]["name"] = "{{ lookup('pipe', 'touch %s') }}{{ 7*7 }}" % marker
    res, out = _run_task(tmp_path, "cbom", document=doc)
    assert not marker.exists(), "the document was evaluated as a template"
    assert res.returncode == 0, res.stdout[-1500:]
    assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
    assert [n for n in out["system_info"]["collector_notes"] if "template text" in n]
    assert "49" not in json.dumps(out)
    report = _real_report()
    report["collected_at"] = _now_utc()
    report["ssh_host_keys"][0]["path"] = "{{ lookup('pipe', 'touch %s') }}" % marker
    (tmp_path / "second").mkdir()
    res, out = _run_task(tmp_path / "second", "pqc_ansible_snapshot", document=report)
    assert not marker.exists(), "the report was evaluated as a template"
    assert out["system_info"]["collector_ok"] is False


@pytest.mark.parametrize("case", ("none", "path and document", "snapshot fact and document", "not a mapping", "stale"))
def test_exactly_one_source_and_the_same_checks_for_an_inline_document(case, tmp_path):
    doc = _real_cbom()
    doc["metadata"]["timestamp"] = _now_utc()
    path = tmp_path / "doc.json"
    path.write_text(json.dumps(doc))
    if case == "none":
        res, out = _run_task(tmp_path, "cbom")
    elif case == "path and document":
        res, out = _run_task(tmp_path, "cbom", extra={"pqc_import_path": str(path)}, document=doc)
    elif case == "snapshot fact and document":
        report = _real_report()
        report["collected_at"] = _now_utc()
        fact = tmp_path / "fact.json"
        fact.write_text(json.dumps(report))
        res, out = _run_task(tmp_path, "pqc_ansible_snapshot", extra={"fact_file": str(fact)}, document=report)
    elif case == "not a mapping":
        res, out = _run_task(tmp_path, "cbom", document="a string, not a document")
        assert res.returncode == 0 and out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == []
        return
    else:
        doc["metadata"]["timestamp"] = "2020-01-01T00:00:00Z"      # the age rule applies to an inline document too
        res, out = _run_task(tmp_path, "cbom", document=doc)
        assert res.returncode == 0 and out["system_info"]["collector_ok"] is False
        assert [n for n in out["system_info"]["collector_notes"] if "older than the 30 days allowed" in n]
        return
    assert res.returncode != 0 and out is None
    assert "needs exactly one of" in res.stdout


def test_the_task_never_names_the_document_variable_in_an_expression():
    """`x is defined`, `vars['x']` and `{{ x }}` all template x. The document is reached only
    through aac.pqc.raw_var, by name, as a quoted string."""
    tasks = yaml.safe_load((REPO / "ansible" / "tasks" / "collect_pqc_import_facts.yml").read_text())
    for t in tasks:
        for module in ("ansible.builtin.assert",):
            t.get(module, {}).pop("fail_msg", None)      # prose for the operator, no expression on the variable
    code = json.dumps(tasks)
    assert "vars[" not in code and "hostvars" not in code
    for var in ("pqc_import_document", "pqc_crypto_report"):
        assert code.count(var) >= 2
        assert code.count(var) == code.count("'%s'" % var), "the variable is named outside a quoted string"
    assert code.count("aac.pqc.raw_var") >= 4


def _now_utc():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def test_a_cbom_with_no_asset_of_a_required_class_is_incomplete():
    """A CycloneDX CBOM has no way to say "this class was read and holds nothing", so a required section
    (pqc_required_sections, default all four) counts as read only when the document holds an asset of its
    class: x509 for certificates, ssh signature for host keys, ssh key establishment for sshd, tls for
    listeners. The pqc.ansible CBOM holds no certificate and no host key with a protocol."""
    imp = _import(_real_cbom(), "host.example.com", REAL_DAY)
    site = dict(base._attested("federal"), pqc_imported_rows=imp["rows"])
    site.pop("pqc_accepted_gaps")
    out = base._render(imp["lines"], site, host="host.example.com")
    gaps = [g.split("|")[2] for g in out["system_info"]["collector_incomplete"]]
    assert gaps == ["certificates", "ssh_host_keys"] and out["pqc"]["crypto_inventory"] == []
    assert all(g.startswith("not_read|cbom|") for g in out["system_info"]["collector_incomplete"])
    # the site accepts one of them, or states the sections it requires of this document
    out = base._render(imp["lines"], dict(site, pqc_accepted_gaps={"cbom": ["cbom|certificates"]}), host="host.example.com")
    assert [g.split("|")[2] for g in out["system_info"]["collector_incomplete"]] == ["ssh_host_keys"]
    out = base._render(imp["lines"], dict(site, pqc_required_sections=["ssh_kex", "tls_listeners"]), host="host.example.com")
    assert out["system_info"]["collector_ok"] is True and len(out["pqc"]["crypto_inventory"]) == 31


def test_a_snapshot_section_the_report_does_not_hold_was_not_read():
    """An empty list in the report is a reading that found nothing; a section that is absent (or not a
    list) was not read, and makes the collection incomplete when its section is required."""
    report = _real_report()
    lines = base.lines_for(cbom.pqc_snapshot_import(report, REAL_DAY)["lines"], "linux")
    assert not [l for l in lines if l.startswith("not_read")]
    for key, section in (("tls_services", "tls_listeners"), ("nginx_certificates", "certificates"),
                         ("ssh_host_keys", "ssh_host_keys"), ("sshd_crypto_lines", "ssh_kex")):
        broken = dict(report)
        broken.pop(key)
        lines = base.lines_for(_plain(cbom.pqc_snapshot_import(broken, REAL_DAY))["lines"], "linux")
        assert "not_read|snapshot|%s|%s is not a list in the report" % (section, key) in lines
        out = base._render(lines, base._attested("federal"), host="host.example.com")
        assert out["system_info"]["collector_ok"] is False and out["pqc"]["crypto_inventory"] == [], key
        out = base._render(lines, dict(base._attested("federal"),
                                       pqc_accepted_gaps={"pqc_ansible_snapshot": ["snapshot|" + section]}), host="host.example.com")
        assert out["system_info"]["collector_ok"] is True, key
    broken = dict(report, sshd_crypto_lines=[l for l in report["sshd_crypto_lines"] if not str(l).lower().startswith("kexalgorithms")])
    lines = base.lines_for(_plain(cbom.pqc_snapshot_import(broken, REAL_DAY))["lines"], "linux")
    assert "not_read|snapshot|ssh_kex|sshd_crypto_lines holds no KexAlgorithms list" in lines
