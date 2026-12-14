# aac.pqc

Two things: the controller-side parsers for the PQC Readiness cryptographic
inventory (below), and the role `aac.pqc.issue_certificate`, which replaces a
TLS certificate on a managed host with one issued by the site's CA
(`roles/issue_certificate/README.md`, `docs/frameworks/PQC_CERTIFICATE_ISSUANCE.md`).

## Parsers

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
