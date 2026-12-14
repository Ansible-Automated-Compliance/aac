# PQC Readiness — what is collected, what is attested, what the policy decides

**Version:** v1.2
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

## CycloneDX CBOM: export and import

AAC discovers the cryptographic inventory itself, with the four collectors above. The inventory can
also leave AAC, and an inventory from another tool can enter it, as a CycloneDX 1.6 Cryptography
Bill of Materials (CBOM). Both directions are plain Python in the `aac.pqc` collection
(`plugins/filter/pqc_cbom.py`); neither makes a compliance decision.

### Export: the collected inventory as a CBOM

Set `pqc_export_cbom: true` (extra var, or host or group variable). After the policy has answered,
the job writes `<report_dir>/<host>_pqc_cbom_<timestamp>.json` beside the facts and report files
(`ansible/tasks/pqc_export_cbom.yml`).

| In the CBOM | Is |
|---|---|
| `metadata.component` (type `device`) | the assessed target |
| one `cryptographic-asset` per asset and protocol | `assetType: certificate` for `x509` rows (`certificateProperties.subjectPublicKeyRef` → a `related-crypto-material` public key → its algorithm; `signatureAlgorithmRef` → the hash of the certificate's signature); `assetType: protocol` for every other row (`protocolProperties.type` `tls`, `ssh`, `ike`, `other` or `unknown`, with `cryptoRefArray`) |
| one `cryptographic-asset` per inventory row | `assetType: algorithm`, named as the row is named, with `algorithmProperties.primitive`, `cryptoFunctions` and `mode` |
| `dependencies` | target → assets → algorithms |
| `aac:pqc:*` properties on each algorithm | the row as it was sent to the policy (`asset`, `usage`, `protocol`, `client_offered_pqc`, and the site's `pqc_migration_planned`, `criticality`, `system`, `data_lifetime_years`) |
| `aac:pqc:policy:*` properties | **the policy's verdict, copied**: per row `class`, `migration_state`, `migration_priority`, `not_nist_approved`, `public_key_bits`; on the document `version`, `profile`, `compliant`, `readiness_state`, `controls_evaluated`, `violation_count` |
| `aac:pqc:*` properties on `metadata` | profile, assessment date, platform, the host evidence, the TLS 1.3 measurements and the collector notes |

The export computes no verdict. It never sets `nistQuantumSecurityLevel` or
`classicalSecurityLevel`; `primitive` only names the kind of mechanism the row's usage and name
state (a hash, a MAC, a KEM) and is `unknown` when the name does not say. It refuses an input whose
collector did not end in `end:ok`. The same input always gives the same document, serial number
included. When the inventory was itself imported and holds rows with no algorithm, each of those
rows is still a component: a `cryptographic-asset` of unknown kind (`related-crypto-material`, type
`unknown`) named after its asset and marked `aac:pqc:incomplete_row`. An import turns it back into
the same algorithm-less row, which the policy reports again, so a non-compliant row cannot disappear
across an export and an import. The document also states how many rows it holds
(`aac:pqc:inventory_rows`).

### Import: a CBOM from another tool, evaluated by the same policy

An additional source beside the collectors: where another discovery tool already produced a CBOM
(an application build, a vendor, a code analysis), the PQC policy can evaluate it. One inventory
host stands for the document's subject:

```yaml
# inventory: host_vars/<name>.yml
pqc_platform: cbom
pqc_import_path: /path/on/the/controller/<name>.cdx.json
```

`ansible/tasks/collect_pqc_import_facts.yml` reads the file in the execution environment and
`aac.pqc.pqc_cbom_import` turns it into the rows the collectors produce. Nothing is read from a
target.

**In an AAP workflow, hand the document over as a variable.** An execution environment is gone when
its job ends, so a file written by one node is not there for the next. Give the document itself as
`pqc_import_document` (a mapping) in place of `pqc_import_path`; the checks are the same.

```yaml
# node 1: the discovery job (any tool). Its last task publishes the document as a job artifact:
- name: Hand the inventory to the next workflow node
  ansible.builtin.set_stats:
    data:
      pqc_import_document: "{{ cbom_document }}"      # or the pqc_crypto_report fact, for the snapshot
    per_host: false

# node 2: "AAC - PQC Readiness Assessment", LIMIT = the one host the document describes,
# extra variables (the artifact arrives as an extra variable by itself):
pqc_platform: cbom            # or pqc_ansible_snapshot
pqc_profile: federal
```

- Exactly one source is accepted: `pqc_import_path`, `pqc_import_document`, or (snapshot only) the
  `pqc_crypto_report` fact when the role ran earlier in the same job. Two at once, or none, stops
  the job.
- An extra variable reaches every host of the play, so with `pqc_import_document` the play must hold
  exactly one host. One document, one host, one launch.
- The document is never evaluated. Ansible templates a variable when a playbook names it, so a
  hostile document given as a variable could otherwise run commands on the controller. The task
  reads it through `aac.pqc.raw_var` (as JSON text, as it was given), and a document that holds
  template text (`{{`, `{%`, `{#`) anywhere is refused whole. Tested on ansible-core 2.15 and 2.22.

| Row field | Read from |
|---|---|
| `algorithm` | the algorithm component's `name`. `parameterSetIdentifier` is appended only to a name that states no number of its own (`RSA` + `2048` → `RSA-2048`; `ED25519` stays `ED25519`); `curve` and `mode` are appended when the name lacks them |
| `usage` | `primitive`: `signature` → `signature`; `hash`, `mac`, `kdf`, `xof` → `hashing`; `block-cipher`, `stream-cipher`, `ae` → `symmetric`; `kem`, `key-agree`, `pke` → `key_establishment`. For `combiner`, `other`, `unknown` or no primitive, `cryptoFunctions` when they point to one usage |
| `asset`, `protocol` | the certificate (`x509`) or protocol component that references the algorithm (`cryptoRefArray`, `cipherSuites`, `ikev2TransformTypes`, `signatureAlgorithmRef`, `subjectPublicKeyRef` through its key material, `dependencies`); `ipsec` is filed as `ike`. Otherwise the key material, the component that depends on it, `evidence.occurrences[].location`, or the component's own `bom-ref`. The asset is `<inventory host>:<that name>` |
| `asset`: the host part | always the importing inventory host. An `aac:pqc:asset` property (AAC's own export) is accepted only when it names an asset of the importing host or of the document's subject, which is rewritten to the importing host; any other value is set aside with a note and the asset is built from the component |

**A document is untrusted input.** Three rules follow from that:

- **It cannot move the deadline clock.** `assessment_date` is the controller's date on the day of
  the import, as for a collected inventory. The date in `metadata.timestamp` is recorded as
  `collector_info.cbom_collected_on` and nothing else; an `aac:pqc:assessment_date` property is
  not read.
- **It must be current.** A document with no `metadata.timestamp`, with one in the future, or with
  one older than `pqc_import_max_age_days` (default 30, host or extra var) is refused: the job
  stops before anything is stored, so a stale inventory is never evaluated as today's.
- **It cannot name another host's assets.** Every imported row is `<inventory host>:<name>`, so a
  document cannot match an entry another host has in `pqc_migration_planned_assets`.

**Fail closed.** A cryptographic asset the document describes incompletely is never dropped and
never counted as compliant:

- an algorithm with no name, or with no primitive or function that says what it is used for; key
  material and certificates that name no algorithm; a protocol with no algorithm: each becomes a row
  with that field missing. The policy reports the row as malformed, the result is not compliant, and
  a `not_assessable|cbom|<bom-ref>|<why>` note is stored with the evidence.
- **every** component that has `cryptoProperties` or is of type `cryptographic-asset` gives at least
  one row, wherever it sits (top level, nested, or under `metadata.component`): key material of any
  kind with no resolvable algorithm, an `assetType` this import does not read, a component with no
  `cryptoProperties` at all, and an entry that is not an object each become such an incomplete row.
  None is skipped.
- when a document states its row count (`aac:pqc:inventory_rows`, written by AAC's export) and a
  different number of rows is read from it, the document is refused: a row was lost or added on the
  way.
- a `usage` or `protocol` value AAC's own export wrote is accepted only when it is one the policy
  knows; otherwise the field is left out, with a note.
- a name the policy's vocabulary does not know is reported by the policy as unrecognised.
- a row with no protocol is reported under the federal and NSS profiles, as for any row.
- a file that is missing, is not JSON, is not a CycloneDX `1.6` BOM, or fails the date rule above
  stops the job before anything is stored. An empty CBOM is an empty inventory, which the policy
  reports.
- a document that holds template text is refused whole. Other characters that do not belong in a
  name (quotes, brackets, `$`, `;`) are replaced: an algorithm name by `unsafe:<hash>`, which the
  policy reports as unrecognised; in an asset name each such character by `_`. A note records it.

**Declarations are not read from a document.** Profile, attestations, migration plan, criticality,
system and data lifetime are the importing site's statements, made as for any collected row
(`pqc_attestations`, `pqc_migration_planned_assets`, `pqc_system_criticality`, …). A CBOM that says
an asset is planned for migration, or that carries a security level, changes nothing. From AAC's own
export only measured evidence is read back: `client_offered_pqc`, the host block and the TLS 1.3
measurements.

### Round trip, and what a CBOM cannot carry

Collector fixture → export → import → mapper gives the same `input.pqc` block, row for row, and the
same policy result (`tests/pqc_mapper/test_pqc_cbom.py`, on the Linux, Windows and Cisco fixtures),
when the importing site makes the same declarations and imports under the same host name on the
same assessment date. Three things do not come back into
`system_info`: the collector's notes and info (they stay in the CBOM as `aac:pqc:collector_note`
properties) and the platform name, which becomes `cbom`.

CycloneDX 1.6 has no field for the following. AAC's export writes them as `aac:pqc:*` properties; a
CBOM from another tool does not have them:

| Not in the CycloneDX fields | Effect on a CBOM from another tool |
|---|---|
| `client_offered_pqc` (the second TLS probe) | absent; the measured-TLS control has no evidence from that row |
| the host's cryptographic policy, `pqc_capable`, OpenSSL version, FIPS mode | no `host` block; the host control stays out of scope |
| the TLS 1.3 measurement per endpoint | no measured override of `federal.tls_1_3_supported` |
| `pqc_migration_planned`, `criticality`, `system`, `data_lifetime_years` | never read from a document; the importing site declares them |
| profile and attestations | never read from a document |
| the policy's classification | never read back; the policy is asked again |
| the exact `usage` and `protocol` words | recovered from `primitive` and the referencing component; `code_signing` and `s_mime` come back as `other` |
| collector notes (an unreadable certificate, a closed key store) | not rows in any CBOM; evidence that was missing is not visible to an importer |
| key size as a separate fact | AAC carries it in the algorithm name (`RSA-2048`) |

### Import: the pqc.ansible `crypto_posture_snapshot` report

The `pqc.ansible` collection (`github.com/ansible-tmm/pqc.ansible`, published as an unsupported
demo collection) has a discovery role, `crypto_posture_snapshot`, that sets a `pqc_crypto_report`
fact. Saved as JSON, AAC evaluates it the same way:

```yaml
pqc_platform: pqc_ansible_snapshot
pqc_import_path: /path/on/the/controller/<name>-crypto-report.json
```

`aac.pqc.pqc_snapshot_import` turns the report into the Linux collector's own lines (certificates
from the system, NSS, Java and nginx lists; SSH host keys; sshd's effective lists; TLS listeners with
group and suite; the TLS 1.3 probes; OpenSSL version, ML-KEM availability, crypto policy, FIPS), so
the Linux parser, the mapper and the policy treat them as collected lines. The format was read from
the role's task files at commit `c3f4051c` (2026-12-07). The role's own `risk` and `posture` fields
are not read. What the report does not hold: an EC certificate's curve (the row is `ECDSA` with an
`unsized` note), `client_offered_pqc`, authorised keys and key stores other than the Java trust
store. An sshd list written as a change to the default (`+`, `-`, `^`) is a note, not rows. The
report's `collected_at` is treated as a CBOM's timestamp is: information only, and a report that is
undated, dated in the future or older than `pqc_import_max_age_days` is refused. A listener's
`peer_signature` (the signature type of the handshake) becomes a `signature` row on the listener; the
report holds no served certificate, so that is the only trace of the listener's key. Give the report
as `pqc_import_path` or, in a workflow, as `pqc_import_document`.

### Measured on real pqc.ansible output

The role and its `generate_cbom` module were run as an AAP job on a RHEL 10.2 host (collection commit
`c3f4051c`, 2026-12-07). Both documents are in `tests/pqc_mapper/captured/`, sanitised (host name,
SSH key fingerprints, serial number, bom-refs). Federal profile, through the mapper and the policy:

| Document | Rows | Result |
|---|---|---|
| `pqc_crypto_report` (the role's fact) | 48 | none unrecognised, none malformed. The listener on 8443 is `X25519MLKEM768` (hybrid) signed with `mldsa65` (post-quantum); the host block and the TLS 1.3 measurement are present |
| the CBOM `generate_cbom` writes from it | 31 | 6 rows malformed, 1 unrecognised, no host block |

What the report holds that AAC does not read: `openssl_packages`, `openssl_tls1_3_groups` (what the
local OpenSSL could offer, not what a listener uses), `openssl_providers`, `os_release`,
`web_servers`, `rpm_pq`, `crypto_policy.backends` and `local_overrides`, `sshd_first_kex` (the first
entry of the list AAC reads in full), `sshd_crypto_lines_commented`, `nginx_present`, the `HostKey`
paths, the key fingerprints, a listener's `server_signature`, and every `risk` / `posture` word.

Where AAC's import cannot use that CBOM as written (one run, one host, collection commit `c3f4051c`;
each is reported by the policy, or absent; none is passed as compliant):

- The six SSH MACs other than the two SHA-1 ones carry `primitive: unknown` and no function, so
  they arrive with no usage and are reported as malformed. The two SHA-1 MACs are labelled `hash`.
- `ECDSA` carries its key size (`256`) as the parameter set, so the row is `ECDSA-256`, which the
  policy does not recognise.
- The RSA host key is labelled `pke`, so its row is `key_establishment`, not `signature`.
- `mldsa65` carries `nistQuantumSecurityLevel: 0`, and classical algorithms carry levels and a
  `pqc:algorithm-class` property. AAC reads none of these; the policy classifies `mldsa65` as
  post-quantum from its name.
- The sixteen host-key algorithms sshd accepts are not in the CBOM. Nor are the TLS 1.3 probe, the
  key paths and the `tls` version on the suite rows; the crypto policy and the OpenSSL version are
  bom-level properties and a `library` component of that tool's own, which AAC does not read, so
  there is no `host` block.
- Host keys have no protocol; under the federal and NSS profiles the policy reports that.
- `TLS_AES_256_GCM_SHA384` is one algorithm component (labelled `ae`), not a cipher and a hash.
- Asset names are the tool's labels (`SSH service (sshd)` becomes `SSH service _sshd_`), not the
  names AAC's collectors use, so a migration plan written for one does not match the other.

Where both are available, the report gave AAC more rows it could use in this run (48 against 31).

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
- CBOM: the export was validated against the CycloneDX 1.6 JSON schema. The import was tested on
  AAC's own export, on a CBOM written from the schema and on one real document from one tool
  (pqc.ansible, above). Tools differ in how they name algorithms, so expect unrecognised names
  (reported, never passed). CycloneDX 1.7 documents are refused. The import and the workflow
  hand-over have run as AAP jobs: a two-node workflow, twice, with the document handed over as
  `pqc_import_document`, and the `pqc_ansible_snapshot` import once from an earlier commit of this
  change. The export has not been run as an AAP job; it is exercised by the tests only.
- The federal and NSS booleans are declarations. The collector gives the programme owner the
  evidence to decide them; it does not decide them.

---

*Co-authored by Claude (Anthropic).*
