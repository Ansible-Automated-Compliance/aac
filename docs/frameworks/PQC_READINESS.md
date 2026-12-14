# PQC Readiness — what is collected, what is attested, what the policy decides

**Version:** v1.3
**Date:** 2026-12-14
**Authors:** Tim Coulter · Claude (Anthropic)

The Rego library's `frameworks/federal/pqc` policy (v1.0, in the library since 2026-10-06) evaluates
post-quantum cryptography readiness against FIPS 203/204/205, NIST IR 8547, Executive Order 14412
with OMB M-26-15, and NSA CNSA 2.0. This page is the contract between the collectors, the site and
the policy.

AAC scans each target with Ansible fact gathering. Four collectors ship: one per platform that is
logged in to, and one that reads any endpoint over the network. All four emit the same line
protocol into the same mapper:

| Platform | Collector | Reads with |
|---|---|---|
| Linux | `ansible/tasks/collect_pqc_crypto_facts.yml` | a read-only shell block (`openssl`, `ssh-keygen`, `sshd -T`, `ss`) |
| Windows | `ansible/tasks/collect_pqc_windows_facts.yml` | `ansible.windows.win_powershell`: `Get-TlsCipherSuite`, `Get-TlsEccCurve`, the Schannel registry, the machine certificate store |
| Cisco IOS / IOS-XE | `ansible/tasks/collect_pqc_ios_facts.yml` | `cisco.ios.ios_command`, show commands only |
| Any endpoint that answers TLS or SSH | `ansible/tasks/collect_pqc_endpoint_facts.yml` | TLS, STARTTLS and SSH handshakes from the execution environment; no login, no credential |

**No collector per technology.** The policy, the mapper and the line protocol are shared. A platform
collector reads what is stored and configured on a target it can log in to. The endpoint collector
reads what any target shows on the network, whatever it is: an appliance, a mainframe, a load
balancer, a SaaS service. Set `pqc_platform: endpoint` on the host or group to select it.

The playbook picks the collector from the inventory: `ansible_network_os: cisco.ios.ios` selects
IOS (no setup module runs on a network device); otherwise `ansible_os_family` from a minimal fact
gather selects Windows or Linux. Other network operating systems are read the same way, with their
own command module (`cisco.nxos.nxos_command`, `cisco.asa.asa_command`,
`junipernetworks.junos.junos_command`) and a sibling parser in the `aac.pqc` collection; the mapper
and the policy do not change.

**Tested how.** The Windows and Cisco collectors have
not been run against a real Windows host or Cisco device; their parsers are tested against
documentation-derived fixtures (`tests/pqc_mapper/`), through the mapper and the policy.

## The division of labour

| Input | Comes from | Who can change it |
|---|---|---|
| `input.pqc.crypto_inventory` | the target, read by the collector for its platform | nobody; it is what the target is running |
| `input.pqc.profile` | the site: `pqc_profile` in the survey / extra vars, or `pqc_attestations.profile` | the programme owner; required, no default |
| `inventory.*`, `agility.*`, `federal.*`, `nss.*` | the site, in `ansible/vars/pqc_attestations.yml` (gitignored; copy the `.example`) or extra_vars | a named person, recorded in `pqc_attested_by` |
| `federal.tls_1_3_supported` | the site, with one measured override (below) | a named person; a measured endpoint without TLS 1.3 sets it false |
| `pqc_migration_planned` per asset | the site, `pqc_migration_planned_assets` / `pqc_migration_planned_default` | the migration programme |

An attestation that is absent is absent in the input, and the policy reports it as a violation. The
collector ends every run with `end:ok`; without that marker no `crypto_inventory` is emitted and the
playbook refuses to store a result. Nothing is ever defaulted to a pass.

## Two contract changes (v1.1)

**The profile is required.** The policy now treats an absent `input.pqc.profile` as a finding and
evaluates only the general checks when it is missing. The playbook therefore stops before reading
any target unless the profile is stated as `general`, `federal` or `nss`: in the job template's
survey (`pqc_profile`, no default), as an extra var, or as `pqc_attestations.profile`. Stated in two
places with different values, it also stops. The mapper has no default of its own.

**`federal.tls_1_3_supported`** (OMB M-26-15 section 4: TLS 1.3 or a successor on every endpoint,
not later than 2030-01-02) is a programme attestation with a measured override:

| Collector | What is measured | Line |
|---|---|---|
| Linux | each probed listening port: does `openssl s_client -tls1_3` complete a handshake | `tls13\|tls:<port>\|yes/no/unknown` |
| Windows | Schannel: TLS 1.3 not disabled in the registry, a TLS 1.3 suite enabled, and a build that has TLS 1.3 (Windows Server 2022 / Windows 11 or later) | `tls13\|schannel\|yes/no/unknown` |
| IOS | the HTTPS server's `TLS version` line lists `TLSv1.3` | `tls13\|https\|yes/no/unknown` |

A measured **no** on any endpoint sets the fact false for that target whatever was attested. A
measured **yes** proves that target only, so it never sets the fact true and never stands in for a
missing attestation; it is recorded in `system_info.tls_1_3_measured` beside
`system_info.tls_1_3_attested`.

## What the collector reads on a Linux host

All read-only, as root, names and algorithms only. No private key, certificate body or key material
leaves the host.

| Line | Source | Becomes |
|---|---|---|
| `cert\|path\|alg\|bits\|curve\|sigalg` | every `*.crt` / `*.pem` in `/etc/pki/tls/certs` and `pqc_extra_cert_dirs`, through `openssl x509 -text` | one `signature` row (`RSA-2048`, `ECDSA-P-256`, `DSA-1024`, `ED25519`, `ML-DSA-65`, …) and one `hashing` row for the signature hash (`SHA-256`, `SHA-1`, `MD5`) |
| `sshkey\|path\|type\|bits` | `/etc/ssh/ssh_host_*_key.pub` through `ssh-keygen -lf` | one `signature` row (`RSA-3072`, `ECDSA-P256`, `ED25519`) |
| `sshkey\|file\|type\|bits` (authorized keys) | each user's `authorized_keys` file, at the paths sshd's `AuthorizedKeysFile` setting names, through `ssh-keygen -lf` | one `signature` row per distinct key type and size in the file, on asset `<host>:<file>`. These are the keys that can log in to the host; only type and size are kept. The file belongs to its user and the collector runs as root, so each file is read with that user's privileges (`runuser`), up to 1 MB and for 10 seconds at most; a file that cannot be read that way, or holds no key, is a collector note |
| `cert\|nssdir#nickname\|…` | every certificate in an NSS database (`/etc/pki/nssdb`, `/etc/ipsec.d`, `/var/lib/ipsec/nss`, `/etc/httpd/alias`, `/etc/ipa/nssdb`, `/etc/dirsrv/slapd-*`, `pqc_extra_nss_db_dirs`), through `certutil -L`. Listing certificates needs no password | the same two rows as a certificate file, on asset `<host>:<directory>#<nickname>` |
| `cert\|keystore#n\|…` | Java and PKCS#12 key stores under `pqc_keystore_dirs` (default `/etc /opt /srv /usr/local`; files named `*.jks *.jceks *.p12 *.pfx *.keystore *.truststore`): every certificate, read with `openssl pkcs12` (then again with the legacy provider, for stores written with RC2 or 3DES) and then `keytool -list -rfc`. Each store is first read **without a password**: a JKS store lists without one, a PKCS#12 store usually does not. A store that stays closed is tried with the password in `pqc_keystore_passwords`, when one is set for its path or for `*` | the same two rows, on asset `<host>:<file>#<n>` (n = position in the store) |
| `not_read\|kind\|path\|why` | an NSS database or key store that exists and could not be read (password needed, `certutil` or `keytool` not installed) | a collector note in the stored evidence, so the store is on record as not assessed. The empty system database that ships with the `nss` package gives no note. No password is sent to a host unless `pqc_keystore_passwords` is set (see below) |
| `kex\|alg` | sshd's effective list, `sshd -T` → `kexalgorithms` | one `key_establishment` row per algorithm on asset `<host>:sshd`; `diffie-hellman-group*` is renamed `DH-group*` so the policy's finite-field DH prefix matches |
| `tls\|port\|group\|protocol` | for each port in `pqc_tls_probe_ports` that is listening, and for every other listening TCP port that answers a TLS handshake (discovery, below), the group `openssl s_client` negotiates with the listener: the curve from the `Server Temp Key` / `Peer Temp Key` line (OpenSSL 3.5 renamed it), or the `Negotiated TLS1.3 group` line for a KEM-based group | one `key_establishment` row on asset `<host>:tls:<port>` (`X25519`, `X25519MLKEM768`, `prime256v1`, `ffdhe2048`) |
| `sshcfg\|list\|alg` | sshd's effective `ciphers`, `macs` and `hostkeyalgorithms` lists, from the same `sshd -T` output | one row per algorithm, as on Windows: ciphers as `symmetric` on `<host>:ssh:encryption`, MACs as `hashing` on `<host>:ssh:mac`, host-key algorithms as `signature` on `<host>:ssh:hostkey_algorithms`. These are the lists sshd would negotiate from, so a host-key algorithm row says the algorithm is accepted, not that a key of that type exists (the `sshkey` rows say that) |
| `tlssuite\|port\|protocol\|suite` | the cipher suite of the same handshake that gave the `tls` line (`Ciphersuite:` in `openssl s_client -brief`) | on asset `<host>:tls:<port>`: the cipher as `symmetric` (`AES-256-GCM`, `CHACHA20-POLY1305`, `3DES-CBC`) and the hash the name states as `hashing`. The key exchange is not taken from the suite name; the `tls` row carries the negotiated group. One exception: a suite with no key-exchange part negotiated below TLS 1.3 is RSA key transport, which has no group, so that listener's `tls` row is named `RSA` instead of `unknown` |
| `cert\|tls:port\|alg\|bits\|curve\|sigalg` | the certificate the listener serves when asked without SNI (its default certificate), through `openssl s_client` and `openssl x509 -text` | on the listener's asset `<host>:tls:<port>`: one `signature` row for the key and one `hashing` row for the signature hash. The same certificate found as a file is a separate asset |
| `tls13\|tls:port\|yes/no/unknown` | a second handshake asking for TLS 1.3 only (`openssl s_client -tls1_3`) | the measured TLS 1.3 fact described below; no row |
| `openssl`, `mlkem_available`, `crypto_policy`, `fips` | `openssl version`, `openssl list -kem-algorithms`, `update-crypto-policies --show`, `/proc/sys/crypto/fips_enabled` | `system_info` in the stored evidence; informational |

**Listener discovery.** A TLS service is not always on a well-known port, so the collector does not
rely on the port list alone. It reads the listening TCP ports from `ss`, offers each port that is not
in `pqc_tls_probe_ports` one TLS handshake (4 seconds at most, 40 ports at most), and reads the ones
that answer exactly as it reads a listed port. A port that does not answer TLS produces no row. A
listed port is always reported, including when its handshake fails. The probe connects to loopback
when the port listens on a wildcard or loopback address, and otherwise to the address the port is
bound to. `system_info.collector_info.tls_discovery` records whether discovery ran, how many ports
were listening and how many were read. A service that does not speak TLS receives one connection it
cannot parse and may log it; set `pqc_tls_discover_listeners: false` to probe the listed ports only.
Services that start TLS inside another protocol (STARTTLS on SMTP, LDAP, PostgreSQL) are not read.

### Key stores that need a password

By default the collector sends no password to any host, and a protected store is on record as not
read. To read those stores, give their passwords from the vault, in host or group variables:

```yaml
# group_vars/java_hosts/vault.yml (ansible-vault encrypted), or an AAP credential that injects it
vault_pqc_keystore_passwords:
  /opt/app/conf/server.p12: "<store password>"
  "*": "<password tried on any other store that stays closed>"

# group_vars/java_hosts/vars.yml
pqc_keystore_passwords: "{{ vault_pqc_keystore_passwords }}"
```

- **Which host gets which password:** the collector first reads every store without a password.
  Only then is a host sent the password of each store that stayed closed on it: the entry for that
  path, else the `*` entry. A password for a path the host does not have, or for a store that
  opened without one, never leaves the controller. Prefer path entries; a `*` entry is sent to
  every host in the run that has a closed store with no entry of its own.
- **Where the password goes:** to the host on the standard input of a second task, then on a pipe
  to `openssl pkcs12 -passin stdin` or `keytool`. It is never in the task environment or on a
  command line. Ansible carries it in the module arguments like any task input: with
  pipelining on they stay in memory, otherwise they are in a temporary file in the remote user's
  private Ansible directory, removed when the task ends.
- **What is hidden:** that second task always runs with `no_log`, so the job output and the host's
  module log show nothing of it. The first pass stays visible. The inventory rows and notes are
  stored as usual.
- **What is read:** certificates only (`-nokeys`, `keytool -list`). Private keys are not exported.
- **What is recorded:** `collector_info.keystore_passwords` says for how many stores a password was
  sent and how many opened. A password that does not open its store leaves the note
  `not_read|keystore|<path>|the supplied store password did not open it`.
- A path must be absolute, and a password must be one line.

## What the collector reads on a Windows host

All read-only (`Get-*` cmdlets, registry reads, public certificate properties). Nothing is written,
no private key is opened or exported, and no certificate subject or issuer leaves the host: a
certificate is identified by its store path and thumbprint.

| Source | Becomes |
|---|---|
| `Get-TlsCipherSuite` | per suite, on asset `<host>:schannel:suite:<name>`: the key exchange the name states (`RSA` key transport, `DHE`) as `key_establishment`, the cipher (`AES-256-GCM`, `3DES-CBC`, `RC4`) as `symmetric`, the hash (`SHA384`, `SHA1`, `MD5`) as `hashing` |
| `Get-TlsEccCurve` | one `key_establishment` row per curve on `<host>:schannel:ecc_curves` (`NistP384`, `curve25519`). These rows carry ECDHE: with the curve list collected, a suite's bare `ECDHE` is not repeated per suite |
| Schannel `Protocols` registry keys, OS build | `system_info.collector_info.schannel_protocols`, and the TLS 1.3 measurement |
| `Cert:\LocalMachine\My` | per certificate: one `signature` row for the key (`RSA-2048`, `ECDSA-P-384`) and one `hashing` row for the signature hash |
| RDP listener (`Win32_TSGeneralSetting`), WinRM HTTPS listeners (`WSMan:\localhost\Listener`) | the same two rows for the listener's certificate, on `<host>:rdp-listener:<thumbprint>` / `<host>:winrm-https:<thumbprint>` |
| OpenSSH for Windows, when installed (`sshd -T`, `ssh-keygen -lf`) | key exchange, cipher, MAC and host-key algorithm rows on `<host>:sshd` / `<host>:ssh:*`, host keys as on Linux |

A suite's authentication part (`_RSA_`, `_ECDSA_`) is not a row: the key that signs is the
certificate's, and the certificate rows carry it with its size.

## What the collector reads on a Cisco IOS / IOS-XE device

Show commands only; the list is fixed in the task file and nothing enters configuration mode.
The text is parsed on the controller by `aac.pqc.pqc_collector_lines('ios')`.

| Command | Becomes |
|---|---|
| `show ip ssh` | the KEX, host-key, encryption and MAC algorithm lists as printed (`key_establishment`, `signature`, `symmetric`, `hashing`), and the RSA host key size |
| `show crypto key mypubkey all` | one row per key pair: `RSA-<bits>` / `ECDSA-P<curve>` (public part only; an `Encryption Key` is `key_establishment`, otherwise `signature`) |
| `show crypto ikev2 proposal` | encryption (`AES-CBC-256` → `AES-256-CBC`), integrity (`SHA96` → `HMAC-SHA1-96`), PRF, and DH groups by IANA number (`Group 14` → `MODP-2048`, `Group 20` → `ECP-384`) |
| `show crypto isakmp policy` | IKEv1 encryption, hash, RSA / ECDSA authentication and DH group, renamed the same way |
| `show crypto ipsec transform-set` | `esp-gcm 256` → `AES-256-GCM`, `esp-aes 256` / `esp-256-aes` → `AES-256`, `esp-sha256-hmac` → `HMAC-SHA-256`, `esp-3des` → `3DES` |
| `show crypto pki certificates verbose` | per certificate (trustpoint and serial number): key row and signature-hash row; subject and issuer are not read |
| `show ip http server secure status` | per HTTPS cipher suite, the parts its name states; the TLS versions, and the TLS 1.3 measurement |

The renames are spelling only. IKE group numbers follow the IANA IKEv2 Transform Type 4 registry;
a number that is not in it is emitted as printed (`group99`), which the policy reports as
unrecognised, with a collector note. A size the device did not print is never filled in:
`esp-aes` with no key size is emitted as `AES` with an `unsized` note, and a suite hash printed as
`sha2` produces a note and no row. A command the device refuses is recorded as `missing_cmd`; the
collector ends in `end:ok` when at least one command answered.

## What the collector reads from an endpoint (no login)

`pqc_platform: endpoint` reads a target from the outside. The handshakes run in the execution
environment (`delegate_to: localhost`) and connect to the inventory host. Nothing runs on the target
and no machine credential is used.

```yaml
# inventory: group_vars/appliances.yml
pqc_platform: endpoint
pqc_endpoint_tls_ports: [443, 8443, "25/smtp", "5432/postgres"]   # port, or port/protocol for STARTTLS
pqc_endpoint_ssh_port: 22                                         # 0 (the default) = no SSH read
# pqc_endpoint_host: name or address to connect to; default ansible_host, else the inventory name
```

| Line | Read from | Inventory rows |
|---|---|---|
| `tls`, `tlssuite`, `tls13`, `cert\|tls:<port>` | the same four handshakes the Linux collector makes against a local listener (the probe function is shared between the two task files, and a test keeps the copies identical): negotiated group, whether the ML-KEM hybrid is negotiated when offered, cipher suite, TLS 1.3, served certificate | as on Linux, on asset `<host>:tls:<port>` |
| the same, after STARTTLS | a `port/protocol` entry: `smtp lmtp pop3 imap ftp xmpp xmpp-server irc nntp sieve ldap postgres mysql` | the same |
| `kex`, `sshcfg\|ciphers/macs/hostkeyalgorithms` | the algorithm lists the SSH server sends in its key-exchange message, before any authentication | as on Linux: `<host>:sshd`, `<host>:ssh:encryption`, `<host>:ssh:mac`, `<host>:ssh:hostkey_algorithms` |
| `sshkey\|ssh:<port>:hostkey:<type>` | `ssh-keyscan`: the type and size of each host key | one signature row per key |
| `not_read\|endpoint\|<port>\|…` | a listed port that accepted no TCP connection from the execution environment | a collector note |

- **Fail closed.** When no listed port accepts a connection, the block ends in `end:unreachable` and
  the playbook refuses to store a result.
- **What the target sees.** A few TLS handshakes per port, and for SSH one connection that asks for
  no authentication method as user `pqc-readiness-probe`, plus the `ssh-keyscan` connections. An
  SSH server logs these as connections closed before authentication.
- **Settings are checked first.** The host must be a host name, an IPv4 address or a bracketed IPv6
  address, and the ports must be numbers, before anything reaches the shell.
- **The execution environment needs** `openssl` and, for SSH, `openssh-clients`
  (`aac-compliance-ee` lists both). Offering the ML-KEM hybrid needs OpenSSL 3.5 or later there;
  `collector_info.probed_from` records the version used. With an older OpenSSL the row carries no
  claim about the hybrid.
- **What it does not show:** certificates and keys at rest, client-side settings, and every group or
  suite an endpoint would accept (a handshake shows the one chosen for this client). A target with a
  platform collector is read more fully by it; both can be run against the same host under two
  inventory names.

## What the policy does with the rows

The policy classifies each row itself: a quantum-vulnerable public-key algorithm with no migration
planned is a NIST IR 8547 violation, a broken hash is a FIPS 180-4 violation, a malformed row is an
input-contract violation, and anything carrying a FIPS PQC marker (ML-KEM, ML-DSA, SLH-DSA, LMS,
XMSS, Kyber hybrids) counts as protected. The mapper only renames; it never reclassifies.

## Scoring

The policy reports `controls_evaluated` for the profile (the count depends on the library commit) and a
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
5. Launch "AAC - PQC Readiness Assessment" with a LIMIT, the credential for the platform in that
   LIMIT (SSH, WinRM or network), and the profile in the survey. One job reads one platform's
   credential: launch once per platform, or keep the connection variables per group in the
   inventory. IOS devices carry `ansible_connection: ansible.netcommon.network_cli` and
   `ansible_network_os: cisco.ios.ios`; the execution environment needs `cisco.ios`
   (`aac-compliance-ee/requirements.yml` carries it; rebuild an image that predates the line).

Prove the contract without a host: `tests/pqc_mapper/README.md`.

## Row context, the assessment date and host evidence (policy module v1.1)

From library module v1.1 the policy evaluates deadlines, harvest-now-decrypt-later priority, measured
TLS key establishment and the host's cryptographic policy. The mapper sends what that needs, and
only what was collected or declared:

| Sent | Source | What the policy does with it |
|---|---|---|
| `assessment_date` | the UTC date of the collection | deadlines are evaluated against it; required under the federal and NSS profiles |
| `protocol` on every row | the kind of collector line: certificates `x509`, SSH host keys and sshd key exchange `ssh`, TLS listeners `tls`; rows from the Windows and Cisco parsers carry `tls`, `ssh`, `ike` or `other` as the parser set it | required on public-key rows under federal and NSS |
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

## Remediation

Assessment is read-only. Remediation is a separate, approved step, and two roles of the `aac.pqc`
collection carry it. **Neither role has run on a host yet.** What follows was written from the
vendors' documentation and checked by tests of the task files (`tests/pqc_remediation/`); the first
run on a RHEL 9.7 and a RHEL 10.1 host is still to be done. The two roles were written independently
from vendor documentation; they share their names with roles in the `pqc.ansible` collection
(`github.com/ansible-tmm/pqc.ansible`) because they do the same job.

| Role | Entry point | Changes |
|---|---|---|
| `aac.pqc.remediate_crypto_policy` | `ansible/playbooks/pqc_remediate_crypto_policy.yml` | The RHEL system-wide crypto-policy |
| `aac.pqc.remediate_nginx_tls` | `ansible/playbooks/pqc_remediate_nginx_tls.yml` | nginx `ssl_protocols` and key-exchange groups, through one drop-in |

Rules both roles keep:

- **Read-only until asked.** `pqc_remediation_apply` defaults to `false`: the job reads the host
  and reports the plan. Job type Check (`--check`) does the same whatever the variable says
  (`docs/reference/CHECK_MODE.md`).
- **No compliance decision.** A role applies what it is asked to apply. Whether the result is
  acceptable is the OPA policy's decision at the next "AAC - PQC Readiness Assessment".
- **Blocked by platform is a failed job that changed nothing**, with the reason and the reference.
- **RHEL 9 and 10 only.** Any other distribution is refused before anything is read.
- **A measured result.** After the change the host is read again; a difference from what was
  asked restores the previous state and fails the job.
- **A structured result** as the host fact `pqc_remediation_result` and, through `set_stats`, as
  the job artifact `pqc_remediation_results` (`<host>:crypto_policy` / `<host>:nginx_tls`):
  `outcome` (`planned`, `applied`, `already_applied`, `blocked`, `rolled_back`), `before`, `after`,
  `restored`, what was requested and the platform. `apply_remediation.yml` records its audit with
  an insert keyed to a generated `remediation_actions` row; these roles have no such row and no
  storing role writes remediation evidence yet, so the result stays with the job until one does.

### The system-wide crypto-policy

| Release | What enables post-quantum algorithms | What the role does | Verified in |
|---|---|---|---|
| RHEL 9.0 to 9.6 | Nothing: the `PQ` subpolicy was introduced in RHEL 9.7 | Fails, blocked by platform | [RHEL 9 Security hardening, 4.1.2](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/security_hardening/index) |
| RHEL 9.7 and later | The `PQ` subpolicy on top of `LEGACY`, `DEFAULT`, `FUTURE` or `FIPS`: `update-crypto-policies --set DEFAULT:PQ`. It ships in `crypto-policies`; the documentation names no extra package | Sets `<current policy>:PQ`, keeping the subpolicies already applied | [RHEL 9 Security hardening, 4.1.2 and 4.6](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/security_hardening/index); [RHEL 9.7 release notes, New features, Security](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/9.7_release_notes/index) |
| RHEL 10.0 | A Technology Preview only: package `crypto-policies-pq-preview`, subpolicy `TEST-PQ` (`update-crypto-policies --set DEFAULT:TEST-PQ`) | Fails, blocked by platform: the role does not apply a Technology Preview, and from 10.1 `TEST-PQ` means something else | [RHEL 10.0 release notes, Technology Preview features, Security](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/whats_new-rhel_10_0_technology_preview_features_security) |
| RHEL 10.1 and later | Enabled by default in every predefined policy; the `NO-PQ` subpolicy turns it off | Nothing when `NO-PQ` is not applied; otherwise sets the current policy without `NO-PQ` | [RHEL 10.1 release notes, New features, Security](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/whats_new-rhel_10_1_new_features_and_enhancements_security); [Manage system-wide cryptographic policies](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/secure-manage_system_wide_cryptographic_policies); [Customize system-wide cryptographic policies](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/secure-customize_system_wide_cryptographic_policies) |

- **Reboot.** Both releases document `update-crypto-policies --set` followed by a restart of the
  system "to make your cryptographic settings effective for already running services and
  applications". The role does not reboot. It restarts the services in
  `pqc_crypto_policy_restart_services` (default `sshd`) and reports `reboot_required: true`; the
  reboot belongs to the operator's change window.
- **A custom base policy** (anything but the four predefined ones) is refused: the documentation
  states the behaviour for the predefined policies only.
- **Verification.** `update-crypto-policies --show` must print the policy that was set, and
  `/etc/crypto-policies/state/CURRENT.pol` (the file Red Hat's procedure checks) and the OpenSSL
  back-end `/etc/crypto-policies/back-ends/opensslcnf.config` must each list an ML-KEM name. The
  OpenSSH server back-end is read and recorded; it is required only with
  `pqc_crypto_policy_require_openssh_hybrid: true`, because the documentation read for RHEL 9.7
  does not state that its OpenSSH offers an ML-KEM key exchange.
- **Rollback.** A crypto-policy can remove the algorithms the controller logs in with. Before the
  change the role arms a timer on the host (`systemd-run --on-active`, default 300 seconds) that
  sets the previous policy and restarts the same services. The role then sets the policy,
  restarts `sshd`, drops its connection and must reach the host over a new one, verify, and only
  then disarm the timer. A failure the controller can see restores the previous policy at once; a
  host the controller can no longer reach restores itself when the timer fires. After a failure
  the timer is disarmed only when the restore command succeeded and the policy, read again, is the
  previous one. Otherwise it is left armed, and the failure message and the result
  (`restored.timer_left_armed`) say so.
- **Names that reach a root command** (the services, the timer unit) must start with a letter or
  digit, and every `systemctl` call ends its options with `--` before a name.

Red Hat's RHEL 9 procedure text in section 4.6 names "the TEST-PQ cryptographic subpolicy" while
its command and section 4.1.2 use `PQ`; the role follows the command and the release notes.

### nginx

| Subject | What the documentation states | Verified in |
|---|---|---|
| Key-exchange groups | `ssl_ecdh_curve` (http and server context) "sets the list of curves supported by the server"; a list of several needs nginx 1.11.0 and OpenSSL 1.0.2. The page names no ML-KEM group: which names are accepted is the OpenSSL library's matter | [ngx_http_ssl_module, ssl_ecdh_curve](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) |
| The alternative directive | `ssl_conf_command` (nginx 1.19.4, OpenSSL 1.0.2) passes any OpenSSL configuration command, `Groups` included. The role writes `ssl_ecdh_curve` and treats an existing `ssl_conf_command Groups` or `Curves` as a line that sets another value | [ngx_http_ssl_module, ssl_conf_command](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_conf_command) |
| Protocols | `ssl_protocols`; `TLSv1.3` needs nginx 1.13.0 and OpenSSL 1.1.1, and is in the default since 1.23.4 | [ngx_http_ssl_module, ssl_protocols](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols) |
| ML-KEM in OpenSSL | OpenSSL 3.5 adds ML-KEM, makes the default TLS group list "include and prefer hybrid PQC KEM groups" and offers `X25519MLKEM768` and `X25519` key shares by default | [OpenSSL 3.5 NEWS](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md) |
| What the host can do | `openssl list -tls-groups` prints the TLS groups the library implements | [openssl-list, OpenSSL 3.5](https://docs.openssl.org/3.5/man1/openssl-list/) |
| RHEL | OpenSSL is 3.5 in RHEL 9.7 and in RHEL 10.1 | The release notes linked in the table above |

- **Only what the host lists.** The requested groups (`pqc_nginx_tls_groups`, default
  `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1`) are cut down to the ones
  `openssl list -tls1_3 -tls-groups` prints, in the host's spelling. No post-quantum group left,
  an OpenSSL that cannot list groups, or an nginx that runs with another OpenSSL than the command:
  blocked.
- **One classical group stays** (`pqc_nginx_tls_keep_classical: true`) so clients without ML-KEM
  still connect. nginx's documentation also asks for the curves of ECDSA certificates to be in
  the list, which is why two NIST curves are in the default.
- **Paths.** The configuration root is `/etc/nginx` and is not a variable. The drop-in path
  (`pqc_nginx_tls_dropin`) must be a normalised path to a `.conf` file below it that an `include`
  of the http block matches (matched per path segment, as nginx's glob does); this is checked
  whatever the drop-in would carry. Whether a file is already there is read with a stat of the
  path. A file there that does not start with the role's own header, a symlink or a directory
  stops the job: the role overwrites and removes only the file it wrote, and backs it up first.
- **The `nginx -T` output is not trusted by itself.** It is the operator's files printed behind
  `# configuration file <path>:` lines, which a file body can imitate. A section is believed only
  when its path is plain and normalised, appears once and is reached from the main file through
  `include`; every path it names must exist on the host; and a file to be edited must be a
  regular file, not a symlink, whose real path (`realpath -e`) is the path itself below
  `/etc/nginx`. Anything else stops the job before a backup is made.
- **A drop-in, not a rewrite.** The role writes `/etc/nginx/conf.d/00-aac-pqc-tls.conf` in the
  http context. It reads `nginx -T` first and works out, per directive, where the operator's own
  files set it: a directive already set at http level is left out of the drop-in (nginx rejects a
  duplicate); a line at http or server level that sets another value would override the drop-in,
  so the job stops and names `file:line`. With `pqc_nginx_tls_override_existing: true` those
  directive lines, and nothing else in the file, are changed in place. `stream` and `mail` blocks
  are reported and left alone.
- **Order.** Back up every file that will be touched (`/var/lib/aac-pqc/nginx-tls-<time>/`,
  mode 0700), write, `nginx -t`, reload, read `nginx -T` again and require nothing left to change,
  then open TLS handshakes to the listener from the host itself (`pqc_nginx_tls_verify_host`,
  `_port`, `_servername`): offered only the post-quantum group the listener must negotiate it, and
  offered only a classical group it must negotiate that.
- **Rollback.** Any failure after the backup restores each file with its owner and mode, removes
  the drop-in if there was none, runs `nginx -t` and reloads. The backup directory is kept.

### Not yet done

- Neither role has run on a host or as an AAP job; no job template is seeded for them.
- Whether an explicit `ssl_ecdh_curve` list is narrowed by the system-wide crypto-policy on RHEL
  was not found in the documentation read; the listener reading after the change is what decides.
- Certificates are out of scope here: the roles change key exchange, not the signature algorithm
  of the certificate a listener serves.
- The result is a job artifact, not yet a row in the evidence database.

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

- The Windows and Cisco IOS / IOS-XE collectors have not been run against a real Windows host or
  Cisco device; their parsers are tested against documentation-derived fixtures. Output formats
  vary by release, and a line a parser does not recognise becomes a collector note, not a row.
- Windows: the certificate rows cover `Cert:\LocalMachine\My` and the RDP and WinRM HTTPS listener
  certificates. Other stores, IIS bindings and application keystores are read with the same
  cmdlets and are the next collector step. A `DHE` or `RSA` key-exchange row carries no size,
  because Schannel does not print one per suite; under the `nss` profile the policy reports that.
- IOS: the SSH algorithm lists are read as single lines; `show crypto pki certificates verbose`
  for an EC key is parsed by analogy with the RSA form. NX-OS, ASA and Junos need their sibling
  parser (see the `aac.pqc` README).
- Endpoint: tested against RHEL 9.8 containers over a container network (TLS 1.2, TLS 1.3, STARTTLS
  SMTP, OpenSSH). It has not been run against an appliance, a non-OpenSSH SSH server or as an AAP
  job. The other STARTTLS protocols rely on `openssl s_client -starttls` and were not exercised.
- One job template carries one machine credential, so a mixed LIMIT needs per-group connection
  variables or one launch per platform.
- Linux: the TLS probe reports what a local `openssl s_client` negotiates with the listener, which is the
  server's preference against that client, plus whether the listener accepts `X25519MLKEM768`; it
  does not enumerate every group the listener offers.
- The second TLS probe (`client_offered_pqc`) and the `host` block are Linux evidence. Windows and
  Cisco rows are configured algorithm lists, so they carry no `client_offered_pqc`.
- Linux: a key store or NSS database that needs a password is on record as not read unless its
  password is supplied (`pqc_keystore_passwords`, key stores only). NSS database passwords are not
  taken; `certutil -L` lists certificates without one.
- OpenSSH's `sntrup761x25519-sha512` hybrid is quantum-resistant but not a NIST-approved algorithm,
  so module v1.2 gives it the class `hybrid_not_nist_approved` and does not count it as post-quantum. Under NIST IR 8547 the migration
  target is `mlkem768x25519-sha512` (OpenSSH 9.9 and later), which does count as protected.
- A certificate or host key the host cannot parse is recorded in `system_info.collector_notes`
  and produces no inventory row; it is evidence missing, not a classification.
- The federal and NSS booleans are declarations. The collector gives the programme owner the
  evidence to decide them; it does not decide them.

---

*Co-authored by Claude (Anthropic).*
