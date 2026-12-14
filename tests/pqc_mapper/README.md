# PQC mapper unit harness

Renders `ansible/tasks/pqc_build_opa_input.yml` with Ansible's own templating
engine (no playbook run, no hosts) against a fixture in the shape
`collect_pqc_crypto_facts.yml` produces, then evaluates the result against the
Rego library's `frameworks/federal/pqc`. This is how "the playbook really sends
what the policy reads" is proven without an AAP job — the same method as
`tests/stig_mapper/` and `tests/cis_mapper/`.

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

The fixture is synthetic (no lab identifiers, no secrets, no key material).
The harness also proves a hostile payload (`{{ lookup('pipe','id') }}`) placed
in a certificate path, a key-exchange name and a TLS group survives verbatim
and nothing is evaluated.
