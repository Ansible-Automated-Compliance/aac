#!/usr/bin/env python3
"""Join ServiceNow CMDB records to the latest PQC scan result per host.

Design rule: the CMDB supplies ownership and lifecycle; the cryptographic
inventory always comes from AAC's own scan. A CMDB does not record which SSH
version or which algorithms a host runs, so nothing in the `scan` block of the
output is ever read from the CMDB, and nothing in the `cmdb` block is ever
read from the scan.

Pure Python, standard library only, no network: it is unit-tested without a
ServiceNow instance (tests/test_pqc_cmdb_join.py). The playbook
ansible/playbooks/pqc_cmdb_join_report.yml feeds it on stdin:

    {"cmdb_records": [...],   # servicenow.itsm.configuration_item_info records
     "pqc_rows":     [...],   # compliance_results rows, framework = 'pqc'
     "match_keys":   ["fqdn", "name"]}

It makes no compliance decision. Whether a host needs a change, a waiver or a
hardware refresh is policy and belongs in OPA.

Matching rules
  * Keys are tried in the order given. The first key that finds any CMDB
    record for a host settles that host.
  * Comparison is case-insensitive, ignores surrounding space and one trailing
    dot.
  * Two or more CMDB records for one host is AMBIGUOUS: it is reported with
    every candidate and no record is chosen.
  * One CMDB record claimed by two or more scanned hosts is also ambiguous.
  * A scanned host with no CMDB record and a CMDB record with no scan are both
    listed. Nothing is dropped.
  * An empty CMDB field is reported as "unknown". It is never read as a value.
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import io
import json
import sys

DESIGN_RULE = (
    "The CMDB supplies ownership and lifecycle. The cryptographic inventory "
    "always comes from the AAC scan; a CMDB does not record which SSH version "
    "or algorithms a host runs."
)

UNKNOWN = "unknown"

# cmdb_ci columns, as documented in the RETURN block of
# servicenow.itsm.configuration_item_info (collection 2.17.0).
IDENTITY_FIELDS = ("sys_id", "name", "fqdn", "serial_number", "sys_class_name")
OWNERSHIP_FIELDS = ("owned_by", "managed_by", "support_group", "assigned_to", "environment")
LIFECYCLE_FIELDS = (
    "install_status",
    "operational_status",
    "life_cycle_stage",
    "life_cycle_stage_status",
    "install_date",
    "warranty_expiration",
)
DESCRIPTIVE_FIELDS = ("model_id", "manufacturer", "asset_tag")
CMDB_FIELDS = IDENTITY_FIELDS + OWNERSHIP_FIELDS + LIFECYCLE_FIELDS + DESCRIPTIVE_FIELDS

MATCH_KEYS = ("fqdn", "name", "serial_number", "short_name")
DEFAULT_MATCH_KEYS = ("fqdn", "name")

# Scan numbers stored by pqc_readiness_assessment.yml in compliance_results.metadata.
SCAN_METADATA_FIELDS = (
    "inventory_assets_total",
    "inventory_assets_quantum_vulnerable",
    "inventory_assets_pqc",
    "mlkem_available",
    "openssl_version",
    "crypto_policy",
    "profile",
    "route",
)


class JoinInputError(ValueError):
    """The input cannot be joined safely. The caller must fail, not guess."""


def field_value(raw):
    """A ServiceNow field as plain text, or None when the record has no value.

    The Table API returns a string, or {"display_value", "value", "link"} for
    display_value=all and for reference fields.
    """
    if isinstance(raw, dict):
        raw = raw.get("display_value") or raw.get("value")
    if raw is None:
        return None
    text = str(raw).strip()
    return text or None


def norm(raw):
    """Comparison form of an identifier: lower case, no trailing dot."""
    value = field_value(raw)
    if value is None:
        return None
    value = value.lower().rstrip(".")
    return value or None


def short(raw):
    value = norm(raw)
    if value is None:
        return None
    return value.split(".")[0] or None


def _as_mapping(raw):
    """compliance_results.metadata arrives as a dict, or as JSON text."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _as_list(raw):
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except ValueError:
            return None
        return parsed if isinstance(parsed, list) else None
    return None


def _when(raw):
    """Sort key for evaluation_timestamp; unparseable sorts first."""
    text = "" if raw is None else str(raw).strip()
    try:
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(_dt.timezone.utc).replace(tzinfo=None)
        return (1, parsed.isoformat())
    except ValueError:
        return (0, text)


def latest_per_host(pqc_rows):
    """The newest PQC row per host; host names differing only in case are one host."""
    latest = {}
    for row in pqc_rows:
        if not isinstance(row, dict):
            raise JoinInputError("a PQC row is not an object")
        key = norm(row.get("hostname"))
        if key is None:
            raise JoinInputError("a PQC row has no hostname")
        if key not in latest or _when(row.get("evaluation_timestamp")) > _when(
            latest[key].get("evaluation_timestamp")
        ):
            latest[key] = row
    return [latest[key] for key in sorted(latest)]


def scan_block(row):
    """What the AAC scan found. Read only from the stored result row."""
    metadata = _as_mapping(row.get("metadata"))
    violations = _as_list(row.get("violations"))
    block = {
        "evaluated_at": field_value(row.get("evaluation_timestamp")) or UNKNOWN,
        "compliant": row.get("compliant") if isinstance(row.get("compliant"), bool) else UNKNOWN,
        "compliance_percentage": row.get("compliance_percentage")
        if row.get("compliance_percentage") is not None
        else UNKNOWN,
        "violation_entries": len(violations) if violations is not None else UNKNOWN,
    }
    for name in SCAN_METADATA_FIELDS:
        value = metadata.get(name)
        block[name.replace("inventory_", "")] = UNKNOWN if value is None or value == "" else value
    return block


def cmdb_block(record):
    """What the CMDB says. Empty fields are 'unknown', never a value."""
    def pick(names):
        return {name: field_value(record.get(name)) or UNKNOWN for name in names}

    lifecycle = pick(LIFECYCLE_FIELDS)
    return {
        "identity": pick(IDENTITY_FIELDS),
        "ownership": pick(OWNERSHIP_FIELDS),
        "lifecycle": lifecycle,
        "lifecycle_fields_unknown": [n for n in LIFECYCLE_FIELDS if lifecycle[n] == UNKNOWN],
        "descriptive": pick(DESCRIPTIVE_FIELDS),
    }


def _candidate(record):
    return {name: field_value(record.get(name)) or UNKNOWN for name in IDENTITY_FIELDS}


def _host_identifiers(row):
    metadata = _as_mapping(row.get("metadata"))
    hostname = row.get("hostname")
    return {
        "fqdn": norm(hostname),
        "name": norm(hostname),
        "short_name": short(hostname),
        # Present only when the scan stored it; never taken from the CMDB.
        "serial_number": norm(metadata.get("serial_number")),
    }


def _record_identifiers(record):
    return {
        "fqdn": {norm(record.get("fqdn"))},
        "name": {norm(record.get("name"))},
        "short_name": {short(record.get("fqdn")), short(record.get("name"))},
        "serial_number": {norm(record.get("serial_number"))},
    }


def join(cmdb_records, pqc_rows, match_keys=DEFAULT_MATCH_KEYS, generated_at=None):
    match_keys = list(match_keys or DEFAULT_MATCH_KEYS)
    bad = [key for key in match_keys if key not in MATCH_KEYS]
    if bad or not match_keys:
        raise JoinInputError(
            "match_keys must be a non-empty list drawn from %s (got %s)" % (list(MATCH_KEYS), match_keys)
        )
    if not isinstance(cmdb_records, list) or not isinstance(pqc_rows, list):
        raise JoinInputError("cmdb_records and pqc_rows must both be lists")
    for record in cmdb_records:
        if not isinstance(record, dict):
            raise JoinInputError("a CMDB record is not an object")

    record_ids = [_record_identifiers(record) for record in cmdb_records]
    rows = latest_per_host(pqc_rows)

    # Pass 1: candidates per scanned host, first key that finds anything wins.
    found = []
    for row in rows:
        ids = _host_identifiers(row)
        matched_on, candidates = None, []
        for key in match_keys:
            wanted = ids[key]
            if wanted is None:
                continue
            candidates = [i for i, rid in enumerate(record_ids) if wanted in rid[key]]
            if candidates:
                matched_on = key
                break
        found.append((row, matched_on, candidates))

    # Pass 2: a CMDB record claimed by more than one host is not a match for any.
    claims = {}
    for row, _key, candidates in found:
        if len(candidates) == 1:
            claims.setdefault(candidates[0], []).append(field_value(row.get("hostname")))

    hosts, ambiguous, scan_only = [], [], []
    touched = set()
    for row, matched_on, candidates in found:
        hostname = field_value(row.get("hostname"))
        entry = {"hostname": hostname, "matched_on": matched_on, "scan": scan_block(row), "cmdb": None}
        touched.update(candidates)
        if not candidates:
            entry["match_status"] = "not_in_cmdb"
            scan_only.append({"hostname": hostname, "scan": entry["scan"]})
        elif len(candidates) > 1:
            entry["match_status"] = "ambiguous"
            ambiguous.append({
                "hostname": hostname,
                "matched_on": matched_on,
                "reason": "more than one CMDB record matches this host",
                "candidates": [_candidate(cmdb_records[i]) for i in candidates],
            })
        elif len(claims[candidates[0]]) > 1:
            entry["match_status"] = "ambiguous"
            ambiguous.append({
                "hostname": hostname,
                "matched_on": matched_on,
                "reason": "one CMDB record matches more than one scanned host",
                "scanned_hosts": sorted(claims[candidates[0]]),
                "candidates": [_candidate(cmdb_records[candidates[0]])],
            })
        else:
            entry["match_status"] = "matched"
            entry["cmdb"] = cmdb_block(cmdb_records[candidates[0]])
        hosts.append(entry)

    cmdb_only = [cmdb_block(record) for i, record in enumerate(cmdb_records) if i not in touched]

    return {
        "design_rule": DESIGN_RULE,
        "generated_at": generated_at
        or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "match_keys": match_keys,
        "summary": {
            "scanned_hosts": len(hosts),
            "cmdb_records": len(cmdb_records),
            "matched": sum(1 for h in hosts if h["match_status"] == "matched"),
            "ambiguous": len(ambiguous),
            "scan_only": len(scan_only),
            "cmdb_only": len(cmdb_only),
        },
        "hosts": hosts,
        "ambiguous": ambiguous,
        "scan_only": scan_only,
        "cmdb_only": cmdb_only,
    }


CSV_COLUMNS = (
    ["side", "hostname", "matched_on"]
    + ["scan_" + c for c in (
        "evaluated_at", "assets_total", "assets_quantum_vulnerable", "assets_pqc",
        "violation_entries", "compliance_percentage", "mlkem_available",
        "openssl_version", "crypto_policy", "route")]
    + ["cmdb_" + c for c in CMDB_FIELDS]
)


def _cell(value):
    """A CSV cell that a spreadsheet will not run as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(report):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)

    def cmdb_cells(block):
        if block is None:
            return [""] * len(CMDB_FIELDS)
        flat = {}
        for part in ("identity", "ownership", "lifecycle", "descriptive"):
            flat.update(block[part])
        return [flat[name] for name in CMDB_FIELDS]

    side = {"matched": "both", "ambiguous": "ambiguous", "not_in_cmdb": "scan_only"}
    for host in report["hosts"]:
        scan = host["scan"]
        writer.writerow([_cell(v) for v in (
            [side[host["match_status"]], host["hostname"], host["matched_on"] or ""]
            + [scan[c[len("scan_"):]] for c in CSV_COLUMNS[3:13]]
            + cmdb_cells(host["cmdb"])
        )])
    for block in report["cmdb_only"]:
        name = block["identity"]["fqdn"] if block["identity"]["fqdn"] != UNKNOWN else block["identity"]["name"]
        writer.writerow([_cell(v) for v in (["cmdb_only", name, ""] + [""] * 10 + cmdb_cells(block))])
    return out.getvalue()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--generated-at", default=None)
    args = parser.parse_args(argv)
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            raise JoinInputError("input must be a JSON object")
        report = join(
            payload.get("cmdb_records"),
            payload.get("pqc_rows"),
            payload.get("match_keys") or DEFAULT_MATCH_KEYS,
            generated_at=args.generated_at,
        )
    except (ValueError, JoinInputError) as exc:
        print("pqc_cmdb_join: %s" % exc, file=sys.stderr)
        return 2
    if args.format == "csv":
        sys.stdout.write(to_csv(report))
    else:
        json.dump(report, sys.stdout, indent=2, sort_keys=True, default=str)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
