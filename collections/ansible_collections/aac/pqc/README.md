# aac.pqc

Two things: the controller-side parsers for the PQC Readiness cryptographic
inventory (below), and the role `aac.pqc.issue_certificate`, which replaces a
TLS certificate on a managed host with one issued by the site's CA
(`roles/issue_certificate/README.md`, `docs/frameworks/PQC_CERTIFICATE_ISSUANCE.md`).

## Parsers

Controller-side parsers for the PQC Readiness cryptographic inventory
(`ansible/playbooks/pqc_readiness_assessment.yml`, policy
`policies/frameworks/federal/pqc`).

> AAC is an independent open-source project. It is not a Red Hat product and is not supported by
> Red Hat or by the Ansible project.

One filter, one parser per platform:

```yaml
stdout_lines: "{{ collector_lines | aac.pqc.pqc_collector_lines('linux') }}"   # the Linux collector's own lines
stdout_lines: "{{ by_command | aac.pqc.pqc_collector_lines('ios') }}"       # {show command: output}
stdout_lines: "{{ collector_lines | aac.pqc.pqc_collector_lines('windows') }}"
stdout_lines: "{{ {'plan': plan, 'reads': reads, 'ssh_client': lines} | aac.pqc.pqc_collector_lines('aap') }}"
stdout_lines: "{{ uri_results | aac.pqc.pqc_api_replies('json') | aac.pqc.pqc_collector_lines('bigip') }}"     # iControl REST
stdout_lines: "{{ uri_results | aac.pqc.pqc_api_replies('content') | aac.pqc.pqc_collector_lines('panos') }}"  # PAN-OS XML API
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

## Ansible Automation Platform

`aac.pqc.pqc_aap_plan` turns the platform's own API records (gateway services, service nodes and
service clusters; controller instances, instance groups, ping and machine credentials) and the
site's variables into the list of TLS endpoints to read, grouped by host. It discovers; it does
not judge. An endpoint the API names is planned only inside the operator's allowlist and under a
limit, never at a loopback, link-local or cloud metadata address, and each refusal is a note and
an `unreadable` row. Each name is resolved once and the reader is handed that address, so what was
checked is what is read; a path on record as having no TLS is a `plaintext` row.
`aac.pqc.pqc_aap_token_target` says whether the API token may be sent to a URL: over https only,
and inside a job only to the job's own controller. The `aap` parser then refiles what `collect_pqc_endpoint_facts.yml` read for each host
on `tls:<role>:<host>:<port>`, adds a row marked `unreadable` for a planned port that gave no
handshake, and files the `ssh -G` client lists by usage. See
`ansible/tasks/collect_pqc_aap_facts.yml`.

## Remediation roles

Two roles change a host, and only when asked (`pqc_remediation_apply: true`; `--check` never changes anything):

| Role | Does |
|---|---|
| `aac.pqc.remediate_crypto_policy` | Enables post-quantum algorithms in the RHEL 9.7+ / 10.1+ system-wide crypto-policy behind a rollback timer on the host |
| `aac.pqc.remediate_nginx_tls` | Sets nginx `ssl_protocols` and key-exchange groups through a drop-in; backup, `nginx -t`, reload, listener check, restore on failure |

They apply what they are asked to apply and never decide what is acceptable. Planning and parsing
are in `plugins/filter/pqc_remediation.py`. Variables: each role's `meta/argument_specs.yml`.
What was verified in vendor documentation, and that the roles have not yet run on a host:
`docs/frameworks/PQC_READINESS.md`, Remediation. Tests: `tests/pqc_remediation/`.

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
with OPA. The parsers have not been run against a real Windows host, Cisco
device, F5 BIG-IP or Palo Alto firewall. The `aap` plan and parser are tested against a fixture written from the
documented API fields; they have not been run against a deployment.
