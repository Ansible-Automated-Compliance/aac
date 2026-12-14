# PQC Readiness — what is collected, what is attested, what the policy decides

**Version:** v1.2
**Date:** 2026-12-14
**Authors:** Tim Coulter · Claude (Anthropic)

The Rego library's `frameworks/federal/pqc` policy (v1.0, in the library since 2026-10-06) evaluates
post-quantum cryptography readiness against FIPS 203/204/205, NIST IR 8547, Executive Order 14412
with OMB M-26-15, and NSA CNSA 2.0. Until this release nothing in the product collected the facts
it reads. This page is the contract between the collector, the site and the policy.

## The division of labour

| Input | Comes from | Who can change it |
|---|---|---|
| `input.pqc.crypto_inventory` | the host, read by `ansible/tasks/collect_pqc_crypto_facts.yml` | nobody; it is what the host is running |
| `input.pqc.profile`, `inventory.*`, `agility.*`, `federal.*`, `nss.*` | the site, in `ansible/vars/pqc_attestations.yml` (gitignored; copy the `.example`) or extra_vars | a named person, recorded in `pqc_attested_by` |
| `pqc_migration_planned` per asset | the site, `pqc_migration_planned_assets` / `pqc_migration_planned_default` | the migration programme |

An attestation that is absent is absent in the input, and the policy reports it as a violation. The
collector ends every run with `end:ok`; without that marker no `crypto_inventory` is emitted and the
playbook refuses to store a result. Nothing is ever defaulted to a pass.

## What the collector reads on a Linux host

All read-only, as root, names and algorithms only. No private key, certificate body or key material
leaves the host.

| Line | Source | Becomes |
|---|---|---|
| `cert\|path\|alg\|bits\|curve\|sigalg` | every `*.crt` / `*.pem` in `/etc/pki/tls/certs` and `pqc_extra_cert_dirs`, through `openssl x509 -text` | one `signature` row (`RSA-2048`, `ECDSA-P-256`, `DSA-1024`, `ED25519`, `ML-DSA-65`, …) and one `hashing` row for the signature hash (`SHA-256`, `SHA-1`, `MD5`) |
| `sshkey\|path\|type\|bits` | `/etc/ssh/ssh_host_*_key.pub` through `ssh-keygen -lf` | one `signature` row (`RSA-3072`, `ECDSA-P256`, `ED25519`) |
| `kex\|alg` | sshd's effective list, `sshd -T` → `kexalgorithms` | one `key_establishment` row per algorithm on asset `<host>:sshd`; `diffie-hellman-group*` is renamed `DH-group*` so the policy's finite-field DH prefix matches |
| `tls\|port\|group\|protocol` | for each port in `pqc_tls_probe_ports` that is listening, the group `openssl s_client` negotiates with the listener: the curve from the `Server Temp Key` / `Peer Temp Key` line (OpenSSL 3.5 renamed it), or the `Negotiated TLS1.3 group` line for a KEM-based group | one `key_establishment` row on asset `<host>:tls:<port>` (`X25519`, `X25519MLKEM768`, `prime256v1`, `ffdhe2048`) |
| `openssl`, `mlkem_available`, `crypto_policy`, `fips` | `openssl version`, `openssl list -kem-algorithms`, `update-crypto-policies --show`, `/proc/sys/crypto/fips_enabled` | `system_info` in the stored evidence; informational |

The policy classifies each row itself: a quantum-vulnerable public-key algorithm with no migration
planned is a NIST IR 8547 violation, a broken hash is a FIPS 180-4 violation, a malformed row is an
input-contract violation, and anything carrying a FIPS PQC marker (ML-KEM, ML-DSA, SLH-DSA, LMS,
XMSS, Kyber hybrids) counts as protected. The mapper only renames; it never reclassifies.

## Scoring

The policy reports `controls_evaluated` (10 on the general profile, 14 federal, 18 nss) and a
violation list in which the data-driven checks produce one entry per offending asset. The stored
row caps `failed_controls` at `controls_evaluated`, so a host with twenty vulnerable assets scores
the control class as failed once rather than going negative; the asset counts
(`inventory_assets_total`, `inventory_assets_pqc`, `inventory_assets_quantum_vulnerable`) are stored
in the row's metadata and in the report file, and every violation entry is kept.

## Running it

1. Load the `pqc` loader key on the compliance engine ("AAC - Load OPA Policies").
2. Make sure `pqc: compliance` is in `opa_framework_map` (`site_config.yml.example` carries it).
3. Seed the template once: "AAC - Seed PQC Readiness Template".
4. Copy `ansible/vars/pqc_attestations.yml.example` to `pqc_attestations.yml` and have the
   programme owner set what is true, or pass the same keys as extra_vars.
5. Launch "AAC - PQC Readiness Assessment" with a LIMIT of the Linux hosts to assess.

Prove the contract without a host: `tests/pqc_mapper/README.md`.

## Row context, the assessment date and host evidence (policy module v1.1)

From library module v1.1 the policy evaluates deadlines, harvest-now-decrypt-later priority, measured
TLS key establishment and the host's cryptographic policy. The mapper sends what that needs, and
only what was collected or declared:

| Sent | Source | What the policy does with it |
|---|---|---|
| `assessment_date` | the UTC date of the collection | deadlines are evaluated against it; required under the federal and NSS profiles |
| `protocol` on every row | the kind of collector line: certificates `x509`, SSH host keys and sshd key exchange `ssh`, TLS listeners `tls` | required on public-key rows under federal and NSS |
| `criticality`, `system`, `data_lifetime_years` on every row | the site, per host or group: `pqc_system_criticality` (`hva`, `high`, `moderate`, `low`), `pqc_system_id`, `pqc_data_lifetime_years` | `criticality` is required on public-key rows under federal and NSS; all three set the migration priority |
| `client_offered_pqc` on a TLS row | a second probe that offers only `X25519MLKEM768` | a classical result from a probe that offered a post-quantum group fails the federal TLS control, whatever is attested |
| `host.crypto_policy`, `host.pqc_capable`, `host.openssl_version` | `update-crypto-policies --show`, `openssl list -kem-algorithms`, `openssl version` | a `NO-PQ` subpolicy (RHEL 10.1 and later) is a finding |

The second TLS probe has three results. `negotiated`: the listener accepted the hybrid group, and the
row carries that group. `refused`: the probe offered it and the listener would not negotiate it.
`no`: this host's `openssl` cannot offer the group, so nothing is proven about the listener and the
row is not used as evidence against it.

A host with no system-wide cryptographic policy mechanism sends no `host` block, and the host control
stays out of scope for it.

These fields are additive. A library pinned before module v1.1 ignores them.

## What module v1.2 changes in the report (library pin 847596d7)

The collector sends the same input; the report reads it more strictly. Control counts are unchanged
(general 14, federal 21, nss 20). A pre-standard post-quantum name (Kyber, Dilithium, SPHINCS+,
Falcon, HQC, and `sntrup761`) is no longer counted as post-quantum: its row has class
`post_quantum_not_nist_approved` (`hybrid_not_nist_approved` when combined with a classical
algorithm) and is counted in `inventory_assets_post_quantum_not_nist_approved`, so
`inventory_assets_pqc` can fall where such names are deployed. DSA is not NIST-approved and fails
the approved-only control under federal and nss. Under nss a hybrid is never a pass; it gets a
finding that it is not judged against CNSA 2.0. A consumer that reads `class` must accept the two
new values. Source: the library's CHANGELOG entry of 2026-12-10.

## Known limits (v1.2)

- Linux only. Windows (`certutil`, Schannel) and network devices are not collected yet.
- The TLS probe reports what a local `openssl s_client` negotiates with the listener, which is the
  server's preference against that client, plus whether the listener accepts `X25519MLKEM768`; it
  does not enumerate every group the listener offers.
- Only certificate files in the directories listed are read; certificates inside keystores (Java,
  NSS databases) and application-embedded certificates are not.
- OpenSSH's `sntrup761x25519-sha512` hybrid is quantum-resistant but not a NIST-approved algorithm,
  so module v1.2 gives it the class `hybrid_not_nist_approved` and does not count it as post-quantum. Under NIST IR 8547 the migration
  target is `mlkem768x25519-sha512` (OpenSSH 9.9 and later), which does count as protected.
- The inventory must be complete to be evaluated: the collector ran to `end:ok`, nothing was truncated, and every required section (certificates, SSH host keys, sshd key exchange, TLS listeners) was read. A missing `find`, `ssh-keygen`, `sshd` or `ss`, the certificate cap, an `sshd -T` that prints no key exchange, a listening TLS port whose group cannot be read (`tls_unprobed|<port>`) or an unreadable host key each make it incomplete: the job fails for that host and nothing is stored, because the policy cannot be told that one asset class is missing.
- A certificate file the host cannot parse is recorded in `system_info.collector_notes`
  and produces no inventory row; it is evidence missing, not a classification.
- The federal and NSS booleans are declarations. The collector gives the programme owner the
  evidence to decide them; it does not decide them.

---

*Co-authored by Claude (Anthropic).*
