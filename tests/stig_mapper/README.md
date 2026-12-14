# STIG mapper unit harness

Renders `ansible/tasks/stig_linux_build_opa_input.yml` and
`ansible/tasks/oracle_db_build_opa_input.yml` with Ansible's own templating
engine (no playbook run, no hosts) against a fixture in the shape the
collectors produce, then evaluates the result against the Rego library. This is
how "the playbook really sends what the policy reads" is proven without an AAP
job — the same method as `tests/cis_mapper/`.

```bash
PY=$(head -1 "$(command -v ansible-playbook)" | sed 's/^#!//')   # the interpreter that has ansible

# Linux (RHEL 8/9, Oracle Linux 8/9 share one contract)
$PY tests/stig_mapper/render_stig_mapper.py ansible/tasks/stig_linux_build_opa_input.yml \
    tests/stig_mapper/fixture_ol9_facts.json /tmp/stig_input.json
for p in oracle_linux_9 rhel_9 oracle_linux_8 rhel_8; do
  opa eval -f raw -d policies/benchmarks/stig/$p -i /tmp/stig_input.json \
    "sprintf(\"$p %d/%d\", [data.stig.$p.main.compliance_report.passed_controls, data.stig.$p.main.compliance_report.total_controls])"
done

# Oracle Database 19c
$PY tests/stig_mapper/render_stig_mapper.py ansible/tasks/oracle_db_build_opa_input.yml \
    tests/stig_mapper/fixture_oracle19c_raw.json /tmp/ora_input.json
opa eval -f pretty -d policies/benchmarks/stig/oracle_database_19c -i /tmp/ora_input.json \
    'object.remove(data.stig.oracle_database_19c.main.compliance_report, {"open_findings"})'
```

`fixture_linux_min.json` is a small hand-made set of raw collector outputs (ssh, auditd, the two
audit-rule sources, one sysctl line): enough to prove the types and rule sources the mapper sends
(`test_mapper_typing.py`, run by `pytest tests`), not a full host, so it scores far below the
full-host figures below.

Expected with the shipped fixtures (2026-10-13): the Oracle Linux 9 fixture
scores 92/93 (the one Open is IPv6 not disabled, a real finding in the
fixture), RHEL 9 140/143, Oracle Linux 8 67/68, RHEL 8 71/73; the 19c fixture scores 43/96 (every attestation Open until
`oracle_stig_attestations` is supplied, plus the fixture's database link, admin
role, owner, component, option and patch until they are allowlisted) and 96/96
on the green path.
Both fixtures are synthetic (RFC 5737 addresses, no lab identifiers, no
secrets). The harness also proves a hostile payload (`{{ lookup('pipe','id') }}`)
placed in a banner, an sshd value, a sysctl value or the instance name survives
verbatim and nothing is evaluated.

## Missing evidence

`fixture_linux_collected.json` is a small hand-made host on which every "nothing found" source was
read and is clean. `test_mapper_missing_evidence.py` (run by `pytest tests`) removes sources from it
and holds the rule that missing evidence is never a passing value: a key whose passing answer is an
empty list or a `true` is sent only when the collector showed the source was read (section header,
`<name>_read:yes` sentinel, completed sweep). The same statement against the policies themselves needs
`opa` and the library, so it is a script, not a pytest test:

```bash
$PY tests/stig_mapper/check_no_pass_without_evidence.py            # policies/ by default, or pass the library root
```

It renders the mapper for a host that returned nothing and exits 1 if any control of the RHEL 9,
RHEL 8, Oracle Linux 9 or Oracle Linux 8 module is not Open (2026-12-06: 0 of 445 / 56 / 114 / 95 pass
at library `b8403ac4`, 0 of 104 / 53 / 114 / 95 at the pin `98c3291f`; before the fix 8 / 6 / 6 / 5 and
6 / 6 / 6 / 5 passed on no evidence).
