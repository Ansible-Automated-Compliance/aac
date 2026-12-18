# PQC mapper unit harness

Renders `ansible/tasks/pqc_build_opa_input.yml` with Ansible's own templating
engine (no playbook run, no hosts) against a fixture in the shape
`collect_pqc_crypto_facts.yml` produces, then evaluates the result against the
Rego library's `frameworks/federal/pqc`. This is how "the playbook really sends
what the policy reads" is proven without an AAP job — the same method as
`tests/stig_mapper/` and `tests/cis_mapper/`.

F5 BIG-IP and Palo Alto PAN-OS are covered the same way:

```
fixtures/bigip_legacy/, fixtures/bigip_pqc/   one JSON file per iControl REST endpoint
fixtures/panos_legacy/, fixtures/panos_pqc/   show_config_running.xml, show_system_info.xml
```

These fixtures were built from the vendors' documented API output (F5's iControl REST API
reference; Palo Alto Networks' object specifications and CLI guide) and say so in their
`_comment` / first line. The two collectors have not run against a device. The certificates in
the PAN-OS fixtures are synthetic, generated for the fixture; their private keys were discarded.

```bash
PY=$(head -1 "$(command -v ansible-playbook)" | sed 's/^#!//')   # the interpreter that has ansible
$PY tests/pqc_mapper/render_pqc_mapper.py tests/pqc_mapper/fixture_pqc_raw.json /tmp/pqc_input.json
opa eval -f pretty -d policies/frameworks/federal/pqc -i /tmp/pqc_input.json 'data.pqc.main.compliance_report'
```

Expected with the shipped fixture (measured at library module v1.1 on 2026-12-04 and again at module v1.2, pin 847596d7, on 2026-12-14; the counts are the same):
profile `federal`, 22 controls evaluated, 17 inventory rows, 3 PQC assets, 10
quantum-vulnerable assets, 8 failed controls and 13 violations. The row for the
`X25519` TLS listener carries `client_offered_pqc: true` (the collector line
ends in `refused`), so `federal.tls_endpoints_support_pqc_kem` fails on
measured evidence although the fixture attests it true. Every row carries
`protocol`, and `criticality: high`, `system` and `data_lifetime_years` from the
fixture's site variables; the input carries `assessment_date` and the `host`
block. Migration priority tier 1 holds the three vulnerable sshd key-exchange
rows and the `X25519` listener. The unparsable certificate produces no row; it
appears in `system_info.collector_notes`.

Against a library pinned before module v1.1 the same input evaluates as before:
the added fields are ignored.

`test_partial_collection.py` (run by `pytest tests`) holds the completeness rule: the inventory is
complete only when the block ended in `end:ok` (once, last), nothing was truncated and every required
section was read. The Linux collector requires all four sections (`certificates`, `ssh_host_keys`,
`ssh_kex`, `tls_listeners`); a collector for another platform passes its own `pqc_required_sections`
and, for its own commands, `pqc_section_of_command`. An incomplete inventory has `collector_ok: false`,
its reasons in `system_info.collector_incomplete`, and no `crypto_inventory` row; the playbook refuses
the host. The policy contract has no way to mark one asset class as not collected, which is why the
whole inventory is withheld. A TLS listener whose group could not be read is `tls_unprobed|<port>`,
never a row with the algorithm `unknown`.

For the Windows and Cisco fixtures read the numbers from the `opa eval` output. What does not change: no row is
classified `unrecognised`, and a line a parser does not recognise is a collector note, not a row.

## Ansible Automation Platform control plane

`fixtures/aap_api_results.json` is the registered result of the API reads in
`ansible/tasks/collect_pqc_aap_facts.yml`, written from the documented field names (its `_comment`
names each source); it was not captured from a deployment. `captured/ssh_client_openssh_10.txt` is
real `ssh -G` output. The tests plan the endpoints, feed each one endpoint-reader lines in the
shape of `captured/endpoint_rhel9.txt`, and take the result through the mapper and the policy:
12 connection paths on 9 hosts read and 2 recorded as having no TLS, two endpoints not read, 108
inventory rows of which 64 are SSH client settings, 56 quantum-vulnerable and 8 unrecognised under
the federal profile (the two `unreadable` rows, the two `plaintext` rows and four `webauthn-sk-*`
names the OpenSSH 10 client lists). Further tests cover where the token may be sent, the endpoint
allowlist, the addresses that are never read and the limit on endpoints taken from the API; names
resolve from a table in the test module, not from DNS. The plan hands the reader the address it
checked, and the tests assert that no planned endpoint carries a name to resolve. The NAT64
decoding is checked against the example addresses of RFC 6052 section 2.4 for every prefix length,
and one test feeds the parser what the endpoint reader prints when the execution environment has
no `openssl` command (`missing_cmd|openssl`, `end:skipped`).

## Endpoint: TLS, STARTTLS and SSH read over the network

`captured/endpoint_rhel9.txt` is the endpoint collector's own shell block, run in one RHEL 9.8
container against a second one over the container network (first line of the file says what was
listening). As captured it holds one listed port nothing listened on (9999,
`not_read|endpoint|tls:9999`), so the collection is incomplete and the playbook refuses it; a test
holds exactly that. With that one line taken out (derived in the test, pinned to that difference),
through the mapper and the policy at the pinned library commit, federal profile: 44 inventory rows,
22 quantum-vulnerable, none unrecognised.

## Linux: sshd lists, authorised keys, NSS databases, key stores, TLS listeners

`captured/linux_rhel9.txt` and `captured/linux_rhel10.txt` are the collector's own shell block, run as root
in `ubi9` and `ubi10` containers (2026-12-05). Each container had sshd running, generated host keys,
`authorized_keys` files for root and one user, two certificates in `/etc/pki/nssdb`, four key stores (a
JKS, a PKCS#12 with no password and two that need a password), throwaway certificates, four
`openssl s_server` listeners (one of them on a port that is not listed and bound to the container's own
address), a plain HTTP server and a silent TCP listener. They are real
output, not written from documentation; the first line of each says how it was made. The tasks were also
run with `ansible-playbook` against `ubi9` and `ubi10` containers, and the Linux collector has since run
as an AAP job against a managed host. The key-store password path has not been run as an AAP job.

Measured through the parser, the mapper and the policy (federal profile, every attestation true).
"Before" is the same capture without the lines added on 2026-12-05:

| Capture | Rows before | Rows now | Quantum-vulnerable rows | Unrecognised |
|---|---|---|---|---|
| RHEL 9.8 | 17 | 77 | 15 → 46 | 1 → 0 |
| RHEL 10.3 | 20 | 76 | 14 → 42 | 1 → 1 |

Where the added rows come from: 29 sshd rows (5 ciphers, 8 MACs, 16 host-key algorithms); a cipher and a
hash row per listener that completed a handshake; a key row and a signature-hash row per served
certificate; the listener on 10443, which only discovery finds; 4 rows for the keys in the two
`authorized_keys` files; and two rows for each of the 2 NSS and 3 key-store certificates. The two
password-protected stores give no row and one `not_read` line each, which makes the collection
incomplete unless the site accepts it: the tests state that site (`pqc_accepted_gaps: {linux: ['keystore']}`,
`CAPTURE_SITE_ACCEPTED_GAPS` in test_pqc_collectors.py), and one test holds the capture without it to incomplete. The non-TLS listeners (22, 8080, 7000)
produce no row. The row still unrecognised on RHEL 10 is the listed port 9443, which offers only RSA key
transport: RHEL 10's DEFAULT policy will not negotiate it, so the probe saw no handshake. New findings on
both: sshd's default MAC list accepts `hmac-sha1` (IR 8547 Table 8), and `chacha20-poly1305` and `umac-128`
are reported as not NIST-approved.

The fixture is synthetic (no lab identifiers, no secrets, no key material).
The harness also proves a hostile payload (`{{ lookup('pipe','id') }}`) placed
in a certificate path, a key-exchange name and a TLS group survives verbatim
and nothing is evaluated.

## Windows and Cisco IOS / IOS-XE collectors

`test_pqc_collectors.py` covers the two collectors that have no shell on the
target to speak the line protocol for them:

```
fixtures/ios_legacy/, fixtures/ios_cnsa/     one file per show command
fixtures/windows_legacy.txt, windows_cnsa.txt  the lines collect_pqc_windows_facts.yml emits
  -> aac.pqc.pqc_collector_lines (parser)  -> the mapper (rendered by this harness)  -> OPA
```

**Every fixture was written from vendor documentation and says so on its first
line. None was captured from a device.** The collectors have not been run
against a real Windows host or Cisco device; the parsers are tested against
documentation-derived fixtures.

```bash
PY=$(head -1 "$(command -v ansible-playbook)" | sed 's/^#!//')
PQC_POLICY_DIR=policies/frameworks/federal/pqc OPA=$(command -v opa) \
  $PY -m pytest tests/pqc_mapper -q -rs
```

What is asserted: the renames (IKE group numbers against the IANA registry,
size-after-mode to size-first, ESP and IKE spellings), the usage of every row,
that no fixture name is classified `unrecognised` under any profile, that the
profile reaches the policy and that an unstated one is a finding, that the
`*_cnsa` fixtures are compliant under `nss` with every attestation true, that
the `*_legacy` fixtures (RSA-2048, group 14, AES-128) are not, and that a
measured endpoint without TLS 1.3 fails `federal.tls_1_3_supported` whatever
was attested.

The parser and mapper tests run in the repository's Python test workflow. The
policy tests need `opa` and a library checkout whose PQC policy carries the
required-profile / `tls_1_3_supported` contract; without them they are skipped
with that reason.

## CycloneDX 1.6 CBOM export and import

`test_pqc_cbom.py`: every collector fixture above is exported as a CBOM, validated, imported again
and rendered through the mapper; the policy input and the policy result must be the same.

```
collector fixture -> mapper -> aac.pqc.pqc_cbom_export -> CBOM
  -> aac.pqc.pqc_cbom_import -> mapper (pqc_imported_rows) -> OPA
```

- `schema/` holds `bom-1.6.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json`, copied
  unchanged from the CycloneDX specification repository (`github.com/CycloneDX/specification`,
  `schema/`, fetched 2026-12-07; Apache License 2.0, as the schema's own `$comment` states). With
  `jsonschema` installed the export is validated against them; without it the same tests assert
  the required structure by hand, so nothing is skipped.
- `fixtures/cbom_other_tool.json` stands for a CBOM from another tool. It was **written from the
  schema**, not produced by a tool. It holds complete assets and five the importer cannot assess.
- `fixtures/pqc_ansible_snapshot.json` is a `pqc_crypto_report` in the shape the pqc.ansible
  `crypto_posture_snapshot` role sets. It was **written from that role's task files** (commit
  `c3f4051c`), not captured from a host.

- `captured/pqc_ansible_crypto_report_rhel10.json` and `captured/pqc_ansible_cbom_rhel10.json` are
  **real output, sanitised**: the pqc.ansible role and its `generate_cbom` module (commit
  `c3f4051c`) run as an AAP job on a RHEL 10.2 host on 2026-12-07. The host name is
  `host.example.com`, the SSH key fingerprints are fake, the serial number is fixed and the
  bom-refs that are not hashes of an algorithm name are renumbered. Nothing else was changed.
  Through the mapper and the policy (federal profile): 48 rows from the report, none unrecognised;
  31 rows from the CBOM, 6 malformed and 1 unrecognised.
- Five tests run `ansible/tasks/collect_pqc_import_facts.yml` and the mapper with
  `python -m ansible playbook` on `localhost` (local connection, these documents only): the inline
  `pqc_import_document`, the fact, the one-source rule, and a hostile document whose template text
  must not run.

What is asserted: schema validity; that the export copies the policy's verdict and computes none;
that it refuses a collector that did not finish; the round trip (same `input.pqc`, same report);
what the CycloneDX fields alone carry; that declarations in a document are not read; that an
incomplete asset reaches the policy as a malformed row and the result is not compliant; that a
document that is not a CycloneDX 1.6 BOM gives no inventory; that hostile text is never
evaluated; that a document's date never becomes the assessment date and an undated, future or
too-old document is refused; that every imported asset is bound to the importing host; and that
every cryptographic component gives at least one row.
