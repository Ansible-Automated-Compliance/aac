"""Tests for scripts/pqc_cmdb_join.py: the CMDB-to-scan join, with no ServiceNow.

The fixtures are constructed in the shape of the Table API result and of the
stored PQC rows; they were not captured from an instance.
"""
import copy
import csv
import importlib.util
import io
import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "pqc_cmdb_join.py"
spec = importlib.util.spec_from_file_location("pqc_cmdb_join", SCRIPT)
pj = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pj)

CMDB = json.loads((ROOT / "tests/fixtures/servicenow_cmdb_ci_server.json").read_text())["records"]
ROWS = json.loads((ROOT / "tests/fixtures/pqc_compliance_results_rows.json").read_text())["rows"]


@pytest.fixture()
def report():
    return pj.join(copy.deepcopy(CMDB), copy.deepcopy(ROWS), generated_at="2026-12-01T00:00:00Z")


def _host(report, name):
    return next(h for h in report["hosts"] if h["hostname"].lower() == name.lower())


def test_summary_counts_every_host_and_record(report):
    assert report["summary"] == {
        "scanned_hosts": 4, "cmdb_records": 5, "matched": 2,
        "ambiguous": 1, "scan_only": 1, "cmdb_only": 1,
    }
    # nothing dropped: every CMDB record is matched, a candidate, or cmdb_only
    assert report["summary"]["matched"] + 2 + report["summary"]["cmdb_only"] == len(CMDB)


def test_match_is_case_insensitive_on_fqdn(report):
    host = _host(report, "app01.example.com")
    assert host["match_status"] == "matched" and host["matched_on"] == "fqdn"
    assert host["cmdb"]["identity"]["sys_id"].endswith("01")
    assert host["cmdb"]["ownership"]["support_group"] == "Platform Operations"


def test_latest_scan_row_wins_and_case_variants_are_one_host(report):
    host = _host(report, "app01.example.com")
    assert host["scan"]["evaluated_at"] == "2026-12-01 10:00:00"
    assert host["scan"]["assets_quantum_vulnerable"] == 9


def test_falls_through_to_the_next_key(report):
    host = _host(report, "DB01")
    assert host["match_status"] == "matched" and host["matched_on"] == "name"


def test_scan_numbers_come_from_the_scan_row_including_json_text(report):
    scan = _host(report, "DB01")["scan"]
    assert (scan["assets_total"], scan["assets_quantum_vulnerable"], scan["assets_pqc"]) == (7, 7, 0)
    assert scan["violation_entries"] == 2
    assert scan["mlkem_available"] is False


def test_missing_lifecycle_fields_are_unknown_never_a_value(report):
    cmdb = _host(report, "DB01")["cmdb"]
    assert cmdb["lifecycle"]["install_status"] == "Installed"
    for name in ("operational_status", "life_cycle_stage", "life_cycle_stage_status",
                 "install_date", "warranty_expiration"):
        assert cmdb["lifecycle"][name] == "unknown"
    assert cmdb["lifecycle_fields_unknown"] == [
        "operational_status", "life_cycle_stage", "life_cycle_stage_status",
        "install_date", "warranty_expiration"]
    assert cmdb["ownership"]["environment"] == "unknown"
    # no field anywhere claims the host is supported or in life
    assert "supported" not in json.dumps(report).lower()


def test_two_cmdb_records_for_one_host_is_reported_not_guessed(report):
    host = _host(report, "web01.example.com")
    assert host["match_status"] == "ambiguous" and host["cmdb"] is None
    amb = report["ambiguous"]
    assert len(amb) == 1 and amb[0]["hostname"] == "web01.example.com"
    assert sorted(c["sys_id"][-2:] for c in amb[0]["candidates"]) == ["03", "04"]
    # the scan numbers are still reported for an ambiguous host
    assert host["scan"]["assets_quantum_vulnerable"] == 2
    # candidates of an ambiguity are not also listed as "no scan"
    assert all(b["identity"]["sys_id"][-2:] not in ("03", "04") for b in report["cmdb_only"])


def test_scanned_host_missing_from_the_cmdb_is_listed(report):
    assert [h["hostname"] for h in report["scan_only"]] == ["newhost.example.com"]
    host = _host(report, "newhost.example.com")
    assert host["match_status"] == "not_in_cmdb" and host["cmdb"] is None
    # an empty metadata block is unknown, not zero
    assert host["scan"]["assets_total"] == "unknown"
    assert host["scan"]["assets_quantum_vulnerable"] == "unknown"
    assert host["scan"]["route"] == "unknown"


def test_cmdb_record_with_no_scan_is_listed(report):
    assert [b["identity"]["name"] for b in report["cmdb_only"]] == ["legacy01"]
    # a reference field returned as an object is read by its display value
    assert report["cmdb_only"][0]["descriptive"]["model_id"] == "Example Vendor Model D"


def test_one_cmdb_record_claimed_by_two_hosts_is_ambiguous():
    rows = [{"hostname": "web01.example.com", "metadata": {}, "evaluation_timestamp": "2026-12-01"},
            {"hostname": "web01.other.example.com", "metadata": {}, "evaluation_timestamp": "2026-12-01"}]
    cmdb = [{"sys_id": "x1", "name": "WEB01", "fqdn": ""}]
    report = pj.join(cmdb, rows, match_keys=["short_name"])
    assert report["summary"]["matched"] == 0 and report["summary"]["ambiguous"] == 2
    assert report["ambiguous"][0]["scanned_hosts"] == ["web01.example.com", "web01.other.example.com"]
    assert report["cmdb_only"] == []


def test_serial_key_matches_only_when_the_scan_stored_a_serial():
    cmdb = [{"sys_id": "x1", "name": "other", "serial_number": "sn-0009"}]
    with_serial = [{"hostname": "h1", "metadata": {"serial_number": "SN-0009"}}]
    without = [{"hostname": "h1", "metadata": {}}]
    assert pj.join(cmdb, with_serial, match_keys=["serial_number"])["summary"]["matched"] == 1
    out = pj.join(cmdb, without, match_keys=["serial_number"])
    assert out["summary"]["matched"] == 0 and out["summary"]["scan_only"] == 1 and out["summary"]["cmdb_only"] == 1


def test_empty_identifiers_never_match_each_other():
    cmdb = [{"sys_id": "x1", "name": "", "fqdn": ""}, {"sys_id": "x2", "name": None}]
    out = pj.join(cmdb, [{"hostname": "h1", "metadata": {}}])
    assert out["summary"]["matched"] == 0 and out["summary"]["cmdb_only"] == 2


def test_cryptographic_fields_are_never_read_from_the_cmdb():
    cmdb = [{"sys_id": "x1", "name": "h1", "inventory_assets_quantum_vulnerable": 0,
             "assets_quantum_vulnerable": 0, "openssl_version": "9.9", "route": "from-cmdb"}]
    out = pj.join(cmdb, [{"hostname": "h1", "metadata": {"inventory_assets_quantum_vulnerable": 4}}])
    host = out["hosts"][0]
    assert host["match_status"] == "matched"
    assert host["scan"]["assets_quantum_vulnerable"] == 4
    assert host["scan"]["openssl_version"] == "unknown" and host["scan"]["route"] == "unknown"
    assert "9.9" not in json.dumps(out) and "from-cmdb" not in json.dumps(out)
    assert not set(pj.CMDB_FIELDS) & {"openssl_version", "crypto_policy", "ssh_version", "algorithms"}


@pytest.mark.parametrize("keys", [["hostname"], ["fqdn", "ip_address"], [""]])
def test_unknown_match_key_is_refused(keys):
    with pytest.raises(pj.JoinInputError):
        pj.join(CMDB, ROWS, match_keys=keys)


@pytest.mark.parametrize("cmdb,rows", [(None, []), ([], None), (["x"], []), ([], [{"metadata": {}}]), ([], ["x"])])
def test_malformed_input_is_refused(cmdb, rows):
    with pytest.raises(pj.JoinInputError):
        pj.join(cmdb, rows)


def test_csv_has_one_row_per_scanned_host_and_per_unscanned_record(report):
    rows = list(csv.DictReader(io.StringIO(pj.to_csv(report))))
    assert sorted(r["side"] for r in rows) == ["ambiguous", "both", "both", "cmdb_only", "scan_only"]
    both = next(r for r in rows if r["hostname"] == "DB01")
    assert both["scan_assets_quantum_vulnerable"] == "7" and both["cmdb_operational_status"] == "unknown"
    assert next(r for r in rows if r["side"] == "ambiguous")["cmdb_sys_id"] == ""


def test_csv_cells_cannot_start_a_formula():
    cmdb = [{"sys_id": "x1", "name": "h1", "owned_by": "=HYPERLINK(\"http://192.0.2.1\")"}]
    text = pj.to_csv(pj.join(cmdb, [{"hostname": "h1", "metadata": {}}]))
    assert "'=HYPERLINK" in text


def _run(payload, *args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], input=payload,
                          capture_output=True, text=True, check=False)


def test_cli_reads_stdin_and_writes_both_formats():
    payload = json.dumps({"cmdb_records": CMDB, "pqc_rows": ROWS, "match_keys": ["fqdn", "name"]})
    out = _run(payload, "--format", "json", "--generated-at", "2026-12-01T00:00:00Z")
    assert out.returncode == 0 and json.loads(out.stdout)["summary"]["matched"] == 2
    assert "always comes from the AAC scan" in json.loads(out.stdout)["design_rule"]
    assert _run(payload, "--format", "csv").stdout.startswith("side,hostname,matched_on,")


@pytest.mark.parametrize("payload", ["not json", "[]", json.dumps({"cmdb_records": [], "pqc_rows": [], "match_keys": ["x"]}),
                                     json.dumps({"pqc_rows": []})])
def test_cli_fails_on_input_it_cannot_join(payload):
    out = _run(payload)
    assert out.returncode == 2 and out.stdout == "" and "pqc_cmdb_join:" in out.stderr
