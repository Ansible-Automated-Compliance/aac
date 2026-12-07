# aac.pqc

Controller-side parsers for the PQC Readiness cryptographic inventory
(`ansible/playbooks/pqc_readiness_assessment.yml`, policy
`policies/frameworks/federal/pqc`).

One filter, one parser per platform:

```yaml
stdout_lines: "{{ by_command | aac.pqc.pqc_collector_lines('ios') }}"       # {show command: output}
stdout_lines: "{{ collector_lines | aac.pqc.pqc_collector_lines('windows') }}"
```

Each parser returns lines in the protocol `ansible/tasks/pqc_build_opa_input.yml`
maps to `input.pqc.crypto_inventory` (`alg|<asset>|<usage>|<algorithm>|<protocol>`,
`cert|…`, `tls13|<asset>|yes|no|unknown`, `info|…`, collector notes, `end:ok`).

Rules the parsers keep:

- **Renames only.** A vendor spelling becomes the spelling the policy tokenises
  (`AES-CBC-256` → `AES-256-CBC`, IKE group `14` → `MODP-2048`, `esp-sha256-hmac`
  → `HMAC-SHA-256`). A parser never decides whether an algorithm is acceptable.
- **Nothing is guessed.** A name with no rename is emitted as printed and the
  policy reports it as unrecognised; a size the target did not print is left
  out and a collector note says so.
- **Usage per row.** Key exchange → `key_establishment`; host keys, certificate
  keys and signature algorithms → `signature`; ciphers → `symmetric`; MACs,
  hashes and PRFs → `hashing`.

## CycloneDX 1.6 CBOM

`plugins/filter/pqc_cbom.py` (see `docs/frameworks/PQC_READINESS.md`):

```yaml
content: "{{ opa_input | aac.pqc.pqc_cbom_export(compliance_result, assessment_timestamp) | to_nice_json }}"
imported: "{{ cbom_document | aac.pqc.pqc_cbom_import(inventory_hostname, today, max_age_days) }}"   # rows, lines
imported: "{{ pqc_crypto_report | aac.pqc.pqc_snapshot_import(today, max_age_days) }}"               # pqc.ansible crypto_posture_snapshot
```

`plugins/lookup/raw_var.py` returns a variable as JSON text without templating it. The import task
uses it for a document handed over as a variable (`pqc_import_document`, a workflow artifact), so
text inside an untrusted document is never evaluated.

The export writes the inventory AAC's collectors read, with the policy's
classification copied beside each row. The import returns the rows another
tool's CBOM describes, for the same mapper and policy; an asset it cannot read
in full stays an incomplete row, which the policy reports. Neither classifies.

## Adding a platform

NX-OS, ASA and Junos are read the same way: run the platform's command module
(`cisco.nxos.nxos_command`, `cisco.asa.asa_command`,
`junipernetworks.junos.junos_command`) from a task file beside
`ansible/tasks/collect_pqc_ios_facts.yml`, write `_parse_<platform>(raw)` in
`plugins/filter/pqc_collector_lines.py` returning the same lines, and register
it in `PARSERS`. The mapper and the policy do not change.

## Tested how

`tests/pqc_mapper/test_pqc_collectors.py` runs the parsers over fixtures
written from vendor documentation, renders the mapper and evaluates the result
with OPA. The parsers have not been run against a real Windows host or Cisco
device.
