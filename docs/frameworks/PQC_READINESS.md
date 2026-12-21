# PQC Readiness — what is collected, what is attested, what the policy decides

**Version:** v1.9
**Date:** 2026-12-14
**Authors:** Tim Coulter · Claude (Anthropic)

> AAC is an independent open-source project. It is not a Red Hat product and is not supported by
> Red Hat or by the Ansible project.

The Rego library's `frameworks/federal/pqc` policy (v1.2 at the pinned commit; first in the library
2026-10-06) evaluates
post-quantum cryptography readiness against FIPS 203/204/205, NIST IR 8547, Executive Order 14412
with OMB M-26-15, and NSA CNSA 2.0. This page is the contract between the collectors, the site and
the policy.

AAC scans each target with Ansible fact gathering: read-only modules (a shell block,
`win_powershell`, `ios_command`, `uri`) run by Ansible; no agent is installed. Seven collectors ship:
one per platform that is logged in to or read over its management API, one that reads any endpoint
over the network, and one that reads every connection path of an Ansible Automation Platform
deployment. All seven emit the same line protocol into the same mapper:

| Platform | Collector | Reads with |
|---|---|---|
| Linux | `ansible/tasks/collect_pqc_crypto_facts.yml` | a read-only shell block (`openssl`, `ssh-keygen`, `sshd -T`, `ss`) |
| Windows | `ansible/tasks/collect_pqc_windows_facts.yml` | `ansible.windows.win_powershell`: `Get-TlsCipherSuite`, `Get-TlsEccCurve`, the Schannel registry, the machine certificate store |
| Cisco IOS / IOS-XE | `ansible/tasks/collect_pqc_ios_facts.yml` | `cisco.ios.ios_command`, show commands only |
| F5 BIG-IP | `ansible/tasks/collect_pqc_bigip_facts.yml` | `ansible.builtin.uri` against iControl REST, `GET` only |
| Palo Alto PAN-OS | `ansible/tasks/collect_pqc_panos_facts.yml` | `ansible.builtin.uri` against the XML API, operational show commands only |
| Any endpoint that answers TLS or SSH | `ansible/tasks/collect_pqc_endpoint_facts.yml` | TLS, STARTTLS and SSH handshakes from the execution environment; no login, no credential |
| Ansible Automation Platform or AWX control plane | `ansible/tasks/collect_pqc_aap_facts.yml` | the platform API (`ansible.builtin.uri`, read-only) to find the endpoints, the endpoint collector to read each one, `ssh -G` for the client settings |

**No collector per technology.** The policy, the mapper and the line protocol are shared. A platform
collector reads what is stored and configured on a target it can log in to. The endpoint collector
is designed to read what any target shows on the network, whatever it is: an appliance, a mainframe,
a load balancer, a SaaS service. It has been tested only against RHEL containers so far (see Known
limits). Set `pqc_platform: endpoint` on the host or group to select it.

The playbook picks the collector from the inventory: `ansible_network_os: cisco.ios.ios` selects
IOS, `f5networks.f5_bigip.bigip` selects BIG-IP and `paloaltonetworks.panos.panos` selects PAN-OS
(no setup module runs on a network device); otherwise `ansible_os_family` from a minimal fact
gather selects Windows or Linux. `pqc_platform` (`linux`, `windows`, `ios`, `bigip`, `panos`,
`endpoint`) on the host or group overrides the detection. Other network operating systems are read the same way, with their
own command module (`cisco.nxos.nxos_command`, `cisco.asa.asa_command`,
`junipernetworks.junos.junos_command`) and a sibling parser in the `aac.pqc` collection; the mapper
and the policy do not change.

**Tested how.** What has run where, as of the date above:

| Collector or path | Run | Not run |
|---|---|---|
| Linux, including listener discovery, authorised keys, NSS databases and key stores read without a password | as an AAP job against a managed host; with `ansible-playbook` against `ubi9` and `ubi10` containers; captured output through the mapper and the policy | |
| Linux key-store password path (`pqc_keystore_passwords`) | with `ansible-playbook` against a RHEL 9.8 container | as an AAP job or against a managed host |
| Windows | parser tested against documentation-derived fixtures (`tests/pqc_mapper/`), through the mapper and the policy | against a Windows host; the PowerShell script has not been executed |
| Cisco IOS / IOS-XE | parser tested against documentation-derived fixtures, through the mapper and the policy | against a device |
| F5 BIG-IP | parser tested against fixtures built from the vendor's documented API output, through the mapper and the policy | against a device |
| Palo Alto PAN-OS | parser tested against fixtures built from the vendor's documented API output, through the mapper and the policy | against a device |
| Endpoint (`pqc_platform: endpoint`) | against RHEL 9.8 containers over a container network | as an AAP job with `pqc_platform: endpoint`; against an appliance or a non-OpenSSH SSH server |

The policy-backed tests need `opa` and the library checkout; the repository's Python test workflow
has neither, so it skips them and they are run locally.

## The division of labour

| Input | Comes from | Who can change it |
|---|---|---|
| `input.pqc.crypto_inventory` | the target, read by the collector for its platform | not set by the site; reported by the target |
| `input.pqc.profile` | the site: `pqc_profile` in the survey / extra vars, or `pqc_attestations.profile` | the programme owner; required, no default |
| `inventory.*`, `agility.*`, `federal.*`, `nss.*` | the site, in `ansible/vars/pqc_attestations.yml` (gitignored; copy the `.example`) or extra_vars | a named person, recorded in `pqc_attested_by` |
| `federal.tls_1_3_supported` | the site, with one measured override (below) | a named person; a measured endpoint without TLS 1.3 sets it false |
| `pqc_migration_planned` per asset | the site, `pqc_migration_planned_assets` / `pqc_migration_planned_default` | the migration programme |

An attestation that is absent is absent in the input, and the policy reports it as a violation. The
collector ends every run with `end:ok`; without that marker no `crypto_inventory` is emitted and the
playbook refuses to store a result. An absent value is not defaulted to a pass.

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
| BIG-IP | each client-SSL profile on a virtual server: `no` when its options carry `no-tlsv1.3`; `yes` only when that option is absent and the profile names a TLS 1.3 suite; otherwise `unknown`. Management HTTPS: `no` when `ssl-protocol` carries `-TLSv1.3` | `tls13\|clientssl:<profile>\|…`, `tls13\|mgmt:httpd\|…` |
| PAN-OS | each SSL/TLS service profile and decryption profile: `max-version` `tls1-3` is `yes`, `tls1-0` to `tls1-2` is `no`, `max` or not stated is `unknown` | `tls13\|ssl-tls-service-profile:<scope>:<name>\|…`, `tls13\|decryption-profile:<scope>:<name>\|…` |

A measured **no** on any endpoint sets the fact false for that target whatever was attested. A
measured **yes** proves that target only, so it never sets the fact true and never stands in for a
missing attestation; it is recorded in `system_info.tls_1_3_measured` beside
`system_info.tls_1_3_attested`.

## What the collector reads on a Linux host

All read-only, as root. What leaves the host: algorithm names and sizes, file paths, NSS nicknames,
key-store entry positions, port numbers and the type and size of each SSH key. No private key,
certificate body or key material leaves the host.

| Line | Source | Becomes |
|---|---|---|
| `cert\|path\|alg\|bits\|curve\|sigalg` | every `*.crt` / `*.pem` in `/etc/pki/tls/certs` and `pqc_extra_cert_dirs`, through `openssl x509 -text` | one `signature` row (`RSA-2048`, `ECDSA-P-256`, `DSA-1024`, `ED25519`, `ML-DSA-65`, …) and one `hashing` row for the signature hash (`SHA-256`, `SHA-1`, `MD5`) |
| `sshkey\|path\|type\|bits` | `/etc/ssh/ssh_host_*_key.pub` through `ssh-keygen -lf` | one `signature` row (`RSA-3072`, `ECDSA-P256`, `ED25519`) |
| `sshkey\|file\|type\|bits` (authorized keys) | each user's `authorized_keys` file, at the paths sshd's `AuthorizedKeysFile` setting names, through `ssh-keygen -lf` | one `signature` row per distinct key type and size in the file, on asset `<host>:<file>`. These are the keys that can log in to the host; only type and size are kept. The file belongs to its user and the collector runs as root, so each file is read only with that user's privileges (`runuser`; without `runuser` no file is read, never as root), for 10 seconds at most, with `head -c` reading at most 1 MiB + 1 byte: the size cap is enforced on the read itself, not by a check before it. What was read is then given to `ssh-keygen -lf -`, also as that user. A file that was read and holds no key is a collector note (`sshkey\|file\|unparsable`). A file that was not read (no `runuser`, the read failed or timed out, more than 1 MiB read: `too_large`, `ssh-keygen` did not run) is `not_read\|authorized_keys\|file\|why` and makes the collection incomplete. Without `getent` the users cannot be listed: `missing_cmd\|getent` |
| `cert\|nssdir#nickname\|…` | every certificate in an NSS database (`/etc/pki/nssdb`, `/etc/ipsec.d`, `/var/lib/ipsec/nss`, `/etc/httpd/alias`, `/etc/ipa/nssdb`, `/etc/dirsrv/slapd-*`, `pqc_extra_nss_db_dirs`), through `certutil -L`. Listing certificates needs no password | the same two rows as a certificate file, on asset `<host>:<directory>#<nickname>` |
| `cert\|keystore#n\|…` | Java and PKCS#12 key stores under `pqc_keystore_dirs` (default `/etc /opt /srv /usr/local`; files named `*.jks *.jceks *.p12 *.pfx *.keystore *.truststore`): every certificate, read with `openssl pkcs12` (then again with the legacy provider, for stores written with RC2 or 3DES) and then `keytool -list -rfc`. Each store is first read **without a password**: a JKS store lists without one, a PKCS#12 store usually does not. A store that stays closed is tried with the password in `pqc_keystore_passwords`, when one is set for its path or for `*` | the same two rows, on asset `<host>:<file>#<n>` (n = position in the store) |
| `not_read\|nss\|…`, `not_read\|keystore\|…` | an NSS database or key store that exists and could not be read (password needed, `certutil` or `keytool` not installed) | evidence not read: the collection is incomplete and the playbook refuses the host, unless the site accepts the gap in `pqc_accepted_gaps` (`{linux: ['keystore']}` for a site that knowingly supplies no key store passwords, or `keystore\|<path>` for one store); then it is a note. The empty system database that ships with the `nss` package gives no note. No password is sent to a host unless `pqc_keystore_passwords` is set (see below) |
| `kex\|alg` | sshd's effective list, `sshd -T` → `kexalgorithms` | one `key_establishment` row per algorithm on asset `<host>:sshd`; `diffie-hellman-group*` is renamed `DH-group*` so the policy's finite-field DH prefix matches |
| `tls\|port\|group\|protocol` | for each port in `pqc_tls_probe_ports` that is listening, and for every other listening TCP port that answers a TLS handshake (discovery, below), the group `openssl s_client` negotiates with the listener: the curve from the `Server Temp Key` / `Peer Temp Key` line (OpenSSL 3.5 renamed it), or the `Negotiated TLS1.3 group` line for a KEM-based group | one `key_establishment` row on asset `<host>:tls:<port>` (`X25519`, `X25519MLKEM768`, `prime256v1`, `ffdhe2048`) |
| `sshcfg\|list\|alg` | sshd's effective `ciphers`, `macs` and `hostkeyalgorithms` lists, from the same `sshd -T` output | one row per algorithm, as on Windows: ciphers as `symmetric` on `<host>:ssh:encryption`, MACs as `hashing` on `<host>:ssh:mac`, host-key algorithms as `signature` on `<host>:ssh:hostkey_algorithms`. These are the lists sshd would negotiate from, so a host-key algorithm row says the algorithm is accepted, not that a key of that type exists (the `sshkey` rows say that) |
| `tlssuite\|port\|protocol\|suite` | the cipher suite of the same handshake that gave the `tls` line (`Ciphersuite:` in `openssl s_client -brief`) | on asset `<host>:tls:<port>`: the cipher as `symmetric` (`AES-256-GCM`, `CHACHA20-POLY1305`, `3DES-CBC`) and the hash the name states as `hashing`. The key exchange is not taken from the suite name; the `tls` row carries the negotiated group. One exception: a suite with no key-exchange part negotiated below TLS 1.3 is RSA key transport, which has no group, so that listener's `tls` row is named `RSA` (the collector prints `tls_unprobed` for a handshake with no group, and the suite line is what names it) |
| `cert\|tls:port\|alg\|bits\|curve\|sigalg` | the certificate the listener serves when asked without SNI (its default certificate), through `openssl s_client` and `openssl x509 -text` | on the listener's asset `<host>:tls:<port>`: one `signature` row for the key and one `hashing` row for the signature hash. The same certificate found as a file is a separate asset |
| `tls13\|tls:port\|yes/no/unknown` | a second handshake asking for TLS 1.3 only (`openssl s_client -tls1_3`) | the measured TLS 1.3 fact described below; no row |
| `openssl`, `mlkem_available`, `crypto_policy`, `fips` | `openssl version`, `openssl list -kem-algorithms`, `update-crypto-policies --show`, `/proc/sys/crypto/fips_enabled` | `system_info` in the stored evidence; informational |

**Listener discovery.** A TLS service is not always on a well-known port, so the collector does not
rely on the port list alone. It reads the listening TCP ports from `ss`, offers each port that is not
in `pqc_tls_probe_ports` one TLS handshake (4 seconds at most, 40 ports at most), and reads the ones
that answer exactly as it reads a listed port. A port that does not answer TLS produces no row. A
listed port is always reported, including when its handshake fails: as `tls_unprobed`, which makes
the collection incomplete (see the limits below). The probe connects to loopback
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

A cmdlet that is not there (`Get-TlsEccCurve`, or `ssh-keygen.exe` beside an installed `sshd.exe`)
is `missing_cmd|<name>` and makes the collection incomplete: the playbook refuses the host. OpenSSH
that is not installed is not a gap: the collector checks the registered service and the system
directory and says so (`info|openssh_server|not installed`).
An `sshd.exe` registered outside the system directories is not run (`untrusted_path|sshd`) and makes
the collection incomplete. An RDP or WinRM listener setting that could not be read is
`not_read|rdp_listener` / `not_read|winrm_listener` and makes it incomplete too, unless RDP is turned
off (`info|rdp_listener|disabled`) or the WinRM service is stopped (`info|winrm_listener|service not
running`): then there is no listener to read.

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
`sha2` produces a note and no row. A command the device refuses is recorded as `missing_cmd` and
makes the collection incomplete, so the playbook refuses the device. A refusal is any reply that is
not the command's output: the CLI parser (`% Invalid input detected`, `% Incomplete command`,
`% Ambiguous command`, `% Unknown command`), AAA command authorization or a parser view
(`Command authorization failed.`, `% Authorization failed.`, `Command rejected`, `% Permission
denied`), or another error reply (`% Error`, `% <facility> Error:`, `ERROR:`). The credential needs
privilege 15 or a parser view that includes all seven commands. A switch image that has no IPsec
genuinely has no IKE or IPsec commands; for such devices, and only for them, name those commands in
`pqc_optional_commands` (`{ios: ['show crypto ikev2 proposal', 'show crypto isakmp policy', 'show
crypto ipsec transform-set']}` in their group variables), and their refusal is then a note. The
collector ends in `end:ok` when at least one command answered.

## What the collector reads on an F5 BIG-IP

iControl REST, `GET` only, with `ansible.builtin.uri` from the execution environment
(`delegate_to: localhost`). The endpoint list is fixed in the task file; nothing is created,
modified or saved on the device. The replies are parsed on the controller by
`aac.pqc.pqc_collector_lines('bigip')`. **Tested against fixtures built from F5's documented API
output; not yet run against a BIG-IP.**

| `GET /mgmt/tm/…` | Becomes |
|---|---|
| `ltm/virtual` (with its profiles) | which client-SSL and server-SSL profiles serve traffic. Rows are produced for the profiles on a virtual server; `collector_info` lists the virtual servers per profile and counts the profiles on none. When this request is not returned, every profile is reported |
| `ltm/profile/client-ssl`, `ltm/profile/server-ssl` | on asset `<host>:clientssl:<profile>` / `<host>:serverssl:<profile>`: per suite named in `ciphers`, the key exchange (`ECDHE`, `DHE`, or `RSA` key transport for a suite with no key-exchange part), the cipher (`AES-256-GCM`, `3DES-CBC`) and the hash; the profile options and its certificate names in `collector_info` |
| `ltm/cipher/group`, `ltm/cipher/rule` | for a profile that uses a cipher group: the suites of each allowed rule's `cipher` string, and one `key_establishment` row per name in the rule's `dhGroups`, as printed (`P384`, `X25519`, `X25519MLKEM768`, `X25519KYBER768`), and one `signature` row per name in `signatureAlgorithms`. With `dhGroups` stated, a suite's bare `ECDHE` is not repeated |
| `sys/file/ssl-cert` | per certificate, on `<host>:cert:<path>`: the key row (`RSA-2048`, `ECDSA-secp384r1`); the expiry in `collector_info`. This object has no signature algorithm property, so no signature-hash row is produced and a note says so |
| `sys/file/ssl-key` | per key, on `<host>:key:<path>`: type and size, or curve |
| `sys/httpd` | management HTTPS: the suites named in `ssl-ciphersuite` on `<host>:mgmt:httpd`, `ssl-protocol` in `collector_info` |
| `sys/sshd` | the `KexAlgorithms`, `Ciphers`, `MACs` and `HostKeyAlgorithms` directives in `include`, as on Linux. A directive that is not there means the daemon's defaults apply; the configuration does not print them, and a `not_printed` note records it |
| `net/ipsec/ike-peer` | on `<host>:ike:peer:<path>`: phase 1 encryption (`aes256` → `AES-256`), hash, PRF (IKEv2), group (`modp2048` → `MODP-2048`, `ecp384` → `ECP-384`) and authentication method. The request selects these properties only, so a pre-shared key never leaves the device |
| `net/ipsec/ipsec-policy` | on `<host>:ipsec:policy:<path>`: phase 2 encryption (`aes-gcm256` → `AES-256-GCM`), authentication (`sha256` → `HMAC-SHA-256`) and the perfect-forward-secrecy group |

- **Post-quantum hybrid groups.** A hybrid key exchange group is configured in a cipher rule's
  DH groups (F5, *Integrating PQC on the client-side*, BIG-IP 17.5.1: `X25519KYBER768` from 17.5.0,
  `X25519MLKEM768` from 17.5.1, TLS 1.3 only). The collector copies the group names as the device
  prints them and the policy classifies them.
- **Keywords.** A cipher string may hold keywords (`DEFAULT`, `HIGH`, `ECDHE+AES-GCM`) whose members
  depend on the TMOS release. The collector does not expand a keyword from a table of its own: it
  emits the keyword as printed, the policy reports it as an unrecognised algorithm on that profile,
  and a collector note names it. The expansion is on the device (`tmsh show ltm cipher rule`);
  reading it is the next collector step. Until then, pair the device with `pqc_platform: endpoint`
  under a second inventory name to record what a virtual server negotiates.
- **Fail closed.** An endpoint the device does not return with HTTP 200 (401 or 403 for an account
  that may not read it, 404, an error) is `missing_cmd|GET /mgmt/tm/<endpoint>` and makes the
  collection incomplete: the playbook refuses the device. Give the account a role that may read
  every endpoint listed above (Auditor). A cipher group or rule that is referenced and not in the
  reply is `not_read`, and so are a virtual server whose profile list is missing and a certificate
  bundle the reply describes as one certificate: each makes the collection incomplete unless the site
  accepts it in `pqc_accepted_gaps` (`{bigip: ['cipher group']}`). When no endpoint answers, the
  playbook refuses to store a result.
- **Credential.** `bigip_user` and `bigip_password`, injected by an AAP credential (a custom
  credential type with those two extra vars) or set in vault-encrypted inventory variables; an
  account that may read these objects (the Auditor role is the read-only one). The request task
  runs with `no_log` and the raw replies are discarded once the lines are built.

```yaml
# inventory: group_vars/bigip.yml
ansible_network_os: f5networks.f5_bigip.bigip     # or pqc_platform: bigip
# ansible_host: the management address, e.g. 192.0.2.10; bigip_port: 443
# bigip_user / bigip_password: from the credential, or "{{ vault_bigip_password }}"
```

## What the collector reads on a Palo Alto PAN-OS firewall

XML API, operational show commands only (`type=op`), with `ansible.builtin.uri` from the execution
environment and the API key in the `X-PAN-KEY` header: the connection the CIS PAN-OS collector
uses. Two commands, fixed in the task file: `show config running` and `show system info`. Nothing
is set, loaded or committed. The reply is parsed on the controller by
`aac.pqc.pqc_collector_lines('panos')`. **Tested against fixtures built from Palo Alto Networks
documentation; not yet run against a firewall.**

| Configuration | Becomes |
|---|---|
| `ssl-tls-service-profile` (shared and per virtual system) | on `<host>:ssl-tls-service-profile:<scope>:<name>`: one row per algorithm set to `yes` in `protocol-settings` (`keyxchg-algo-rsa/dhe/ecdhe`, `enc-algo-*`, `auth-algo-*`); `min-version`, `max-version` and the certificate name in `collector_info` |
| `profiles/decryption` | the same rows from `ssl-protocol-settings`, on `<host>:decryption-profile:<scope>:<name>` |
| `network/ike/crypto-profiles/ike-crypto-profiles` | encryption (`aes-256-gcm` → `AES-256-GCM`), hash (`sha384` → `HMAC-SHA-384`) and DH groups by IANA number (`group20` → `ECP-384`) |
| `network/ike/crypto-profiles/ipsec-crypto-profiles` | ESP or AH encryption and authentication, and the DH group |
| additional key exchange rounds (`ake`) on both kinds of crypto profile | RFC 9370: one `key_establishment` row per KEM in a round, as printed, on `<profile>:ake-<n>` |
| `network/ike/gateway` | per gateway in `collector_info`: IKE version, crypto profile, authentication method, the RFC 8784 post-quantum pre-shared key setting (enabled, negotiation mode, number of keys; never a key) and the post-quantum key exchange setting |
| `certificate` (shared and per virtual system) | per certificate: key row and signature-hash row, read from the certificate's public part; the expiry in `collector_info` |
| `deviceconfig/system/ssh` | the management SSH service profile in use: key exchange, cipher and MAC lists and the default host key type and size |

- **What is set, not what is default.** The running configuration prints a setting only when it
  was set. An algorithm element that is absent is at the release's default, which the
  configuration does not state: it is recorded as a `not_printed` note and never assumed, and a
  profile with no protocol settings gives no row. The same holds for a management SSH service
  with no profile selected. Pair the firewall with `pqc_platform: endpoint` under a second
  inventory name to record what those services negotiate.
- **Element names.** The profile, certificate and SSH element names are from Palo Alto Networks'
  object specifications (`pan-os-codegen`) and the PAN-OS 11.1 CLI Quick Start. The IKEv2
  post-quantum features are documented in the Quantum Security administration guide (RFC 8784 from
  PAN-OS 11.1, RFC 9370 from 11.2), which shows the web interface only; the element names used for
  them (`pq-ppk`, `pq-kem`, `ake`) are from an open-source configuration parser and are not
  confirmed by vendor documentation. For that reason any element under a gateway's `ikev2` block or
  under a crypto profile that the parser has no reader for is reported by name as an `unparsed`
  note.
- **Secrets.** The running configuration holds password hashes, pre-shared keys and private keys.
  The parser copies algorithm names, object names and certificate public parts only; the request
  task runs with `no_log` and the raw reply is discarded once the lines are built.
- **Fail closed.** When the running configuration is not returned, is not well-formed, or declares a
  DTD, the playbook refuses to store a result. `show system info` gives the software version and model
  only (no inventory row), so when it is not returned that is a note: it is the one default entry
  of `pqc_optional_commands` for PAN-OS (`{panos: []}` makes it decisive).
- **Credential.** `panos_api_key`, injected by an AAP credential (the credential type the CIS PAN-OS
  assessment uses): the key of a read-only admin role that allows XML API operational requests.

```yaml
# inventory: group_vars/panos_firewalls.yml
ansible_network_os: paloaltonetworks.panos.panos   # or pqc_platform: panos
# ansible_host: the management address, e.g. 192.0.2.20; panos_port: 443
```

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
| `not_read\|endpoint\|tls:<port>\|…`, `not_read\|endpoint\|ssh:<port>[:hostkey]\|…` | a listed port that was not read: no TCP connection from the execution environment, an SSH port that sent no key-exchange message, or no host key from `ssh-keyscan` | no row; the collection is incomplete |

- **Fail closed.** A listed port that was not read makes the collection incomplete, as a Linux
  listener that could not be read does: the playbook refuses the endpoint even when another listed
  port answered. Make the port reachable from the execution environment, or take it out of
  `pqc_endpoint_tls_ports` / `pqc_endpoint_ssh_port`. A tool the reader needs for a listed SSH port
  (`ssh`, `ssh-keyscan`, `ssh-keygen`) that is not in the execution environment is a `missing_cmd`
  and does the same. When no listed port accepts a connection, the block ends in `end:unreachable`
  and the playbook refuses to store a result.
- **What the target sees.** A few TLS handshakes per port, and for SSH one connection that asks for
  no authentication method as user `pqc-readiness-probe`, plus the `ssh-keyscan` connections. An
  SSH server logs these as connections closed before authentication.
- **Settings are checked first.** The host must be a host name, an IPv4 address or a bracketed IPv6
  address, and the ports must be numbers, before anything reaches the shell.
- **The execution environment needs** `openssl` and, for SSH, `openssh-clients` (see "What the
  execution environment needs" below). Offering the ML-KEM hybrid needs OpenSSL 3.5 or later there;
  `collector_info.probed_from` records the version used. With an older OpenSSL the row carries no
  claim about the hybrid.
- **What it does not show:** certificates and keys at rest, client-side settings, and every group or
  suite an endpoint would accept (a handshake shows the one chosen for this client). A target with a
  platform collector is read more fully by it; both can be run against the same host under two
  inventory names.

## What the collector reads from an Ansible Automation Platform deployment

`pqc_platform: aap` answers one question with evidence: which cryptography protects each connection
of the automation control plane, and does each one have a post-quantum path. It is set on one
inventory host that stands for the deployment. Nothing logs in to that host: every task runs in
the execution environment. The same collector reads an AWX deployment.

```yaml
# inventory: host_vars/aap-control-plane.yml
pqc_platform: aap
pqc_aap_url: "https://aap.example.com"          # optional in an AAP job: CONTROLLER_HOST is used
pqc_aap_database_host: "db.example.com"         # the API does not publish the database address
# pqc_aap_database_port: 5432
# pqc_aap_extra_endpoints:                      # anything the API does not list
#   - {role: loadbalancer, host: "192.0.2.10", port: 443}
# pqc_aap_read_mesh: true
# pqc_aap_allowed_endpoints: ["example.com", "192.0.2.0/24"]   # which API-named endpoints may be read
# pqc_aap_max_endpoints: 64
# AWX: pqc_aap_gateway_api_path: ""  and  pqc_aap_controller_api_path: "/api/v2"
```

The API token is `aap_token`, from the "AAP Token (extra_vars)" credential, as in "AAC - Platform
Readiness Check". An auditor-level token is enough: every call is a `GET`.

**Where the token goes.** The task that sends it is `no_log` and follows no redirect. The token is
sent over `https` only. Inside a job it is sent only to the job's own controller: the host and port
of the platform URL must equal those of `CONTROLLER_HOST`. A `pqc_aap_url` or `aap_url` that names
another host, another port or an `http` URL is read without the token, and a note says so. No
setting changes this. The platform URL must be `scheme://host[:port]` with no user, path, query or
fragment.

**What may be connected to.** A record in the API is data, not an instruction to connect.

| Rule | Applies to | Result when it stops an endpoint |
|---|---|---|
| Inside `pqc_aap_allowed_endpoints`: domain suffixes (`example.com` covers the name and everything under it) and address ranges (CIDR). A name is covered by a range only when every address it resolves to is inside it | endpoints taken from the API | `not_read` note and an `unreadable` row |
| At most `pqc_aap_max_endpoints` (default 64) | endpoints taken from the API | the same, for as many again; then one `truncated` note with the count |
| Never a loopback, link-local, unspecified, multicast or cloud metadata address (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `192.0.0.192`), by address, by a name that resolves to one, or inside an IPv6 form that carries one (IPv4-mapped, IPv4-compatible, 6to4 `2002::/16`, Teredo `2001::/32`) | every endpoint, including the platform URL and the ones the operator names | `not_read` note and an `unreadable` row |
| Never a NAT64 address (`64:ff9b::/96`, `64:ff9b:1::/48`) unless its prefix is listed in `pqc_aap_nat64_prefixes`. Under a listed prefix the IPv4 address inside is decoded for that prefix length (RFC 6052: 32, 40, 48, 56, 64 or 96 bits, skipping bits 64 to 71) and held to the rule above | every endpoint | the same; the note says the address is a NAT64 form |
| A record whose address is the wildcard bind address (`0.0.0.0`, `::`) names where a service listens, not where it is reached | endpoints taken from the API | a row labelled with the record's service name (`<role>:<service-name>:<port>`), `plaintext` when the record says the path has no TLS and `unreadable` otherwise, with a note that says so |
| A name must resolve when the plan is made | every endpoint | the same |

**The address that is checked is the address that is read.** Each name is resolved once, when the
plan is made. Every address it resolves to must pass the rules above; the reader is then given the
first of them as a literal address and never resolves the name itself. The name is used only as
the TLS server name in the handshake and in the asset label. `collector_info.aap_pinned_addresses`
records which address each name was read at.

**A deployment with more than one node must set `pqc_aap_allowed_endpoints` for its nodes to be
read.** When the variable is not set, the allowlist is exactly the platform host and the hosts
named in `pqc_aap_database_host` and `pqc_aap_extra_endpoints`. Nothing is inferred from the
platform host: not its parent domain, not its subdomains. Every service node and mesh instance the
API names outside the allowlist is an `unreadable` row with a `not_read` note, never silence, so a
first run without the variable shows each node that still has to be allowed. List the domain the
nodes are under, or their address range:

```yaml
pqc_aap_allowed_endpoints: ["example.com", "192.0.2.0/24"]
# only where the platform nodes are reached through NAT64: the site's own prefix, with its length
# pqc_aap_nat64_prefixes: ["64:ff9b:1:abcd::/64"]
```

`pqc_aap_nat64_prefixes` is empty by default, and every NAT64 address is then refused. The layout
of an address under `64:ff9b:1::/48` depends on the prefix length the site chose, which only the
site knows, so nothing is guessed. An entry must be an IPv6 prefix of an RFC 6052 length; any other
entry is a note and permits nothing.

When the variable is set, it replaces the default. What was in force is stored in
`collector_info.aap_allowed_endpoints`.

| Connection path | How the endpoint is found | What is read |
|---|---|---|
| Client to platform gateway | the platform URL | TLS version, key-exchange group, whether `X25519MLKEM768` is negotiated when offered, cipher suite, TLS 1.3, the served certificate's key and signature algorithm |
| Gateway to automation controller, Event-Driven Ansible and automation hub | `GET <gateway>/services/`, `/service_nodes/`, `/service_clusters/`: each service's `service_port` on every node `address` of its cluster, named by the cluster's `service_type` | the same |
| Automation mesh (receptor) | `GET <controller>/instances/`: `hostname` and `listener_port` of every control, hybrid, hop and execution node that has a listener | the same, from the network side |
| Platform to its database | `pqc_aap_database_host` (PostgreSQL STARTTLS) | the same |
| Platform to managed nodes over SSH, client side | `ssh -G` in the execution environment: the effective `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms`, with no connection made | one row per algorithm on `<host>:ssh_client:kex`, `:encryption`, `:mac`, `:hostkey_algorithms`, `:pubkey_algorithms` |
| Machine credentials | `GET <controller>/credentials/?credential_type__namespace=ssh` | per credential id, which inputs are set (private key, signed certificate, password). A count in `collector_info.aap_machine_credentials`, and a `read_elsewhere` note for each credential that holds a key: the API returns the key encrypted, and the Linux collector reads its algorithm from `authorized_keys` on the node where it is used. Not a gap |

Each TLS endpoint is read by the endpoint collector, not by a copy of it, and is filed on the
asset `<inventory host>:tls:<role>:<host>:<port>` (for example
`aap-control-plane:tls:mesh-hop:hop1.example.com:27199`), so one result carries the whole control
plane and a migration plan can name a single path.

- **Fail closed.** Every planned endpoint becomes a row. One that gives no handshake is a row whose
  algorithm is `unreadable`, beside a `not_read` note with the reason; the policy reports it as an
  unrecognised algorithm on that asset. When no endpoint answers at all, the lines end in
  `end:unreachable` and the playbook refuses to store a result. An endpoint that was refused is not
  evidence either. An API read that fails, answers with a redirect, or returns more than one page
  of 200 records, is a note.
- **A path the platform records as having no TLS is a row the policy evaluates.** A gateway service
  recorded by the gateway as `is_service_https: false`, a receptor listener recorded with
  `protocol: ws`, and a platform URL given as `http` each produce an inventory row on the path's
  asset with the algorithm `plaintext`, beside a note that says where the fact came from
  ("recorded by the gateway as is_service_https: false. The connection itself was not observed",
  "recorded by the controller with protocol ws. The connection itself was not observed", "the
  platform URL given is http"). The row
  states the platform's own record; nothing is connected to, so the connection itself was not
  observed. The policy at the
  pinned library has no class for an unencrypted path, so it reports the row as an unrecognised
  algorithm on that asset and the result is not compliant; a dedicated finding is a library change.
  Such a row counts as evidence: a deployment with only plaintext paths still stores a result.
- **No secret is read.** The controller API returns the literal `$encrypted$` in place of a
  private key, a signed certificate and a password, and the collector keeps only the credential id
  and which of those inputs are set. Credential names and user names are not kept.
- **The key algorithm of a machine credential is read on the managed node.** The API does not
  expose it. The Linux collector reads each `authorized_keys` file (`ssh-keygen -l`), which is where
  the public half of every credential key that can log in is; run it against the managed nodes for
  that evidence. A signed certificate's algorithm is printed by `ssh-keygen -L -f <certificate>`
  where the certificate was issued.
- **SSH client settings are those of the execution environment the job runs in.** Launch the
  template with the execution environment whose settings are wanted. `ssh -G` resolves the
  system-wide configuration and crypto policy; `ansible_ssh_common_args` set in an inventory are
  not part of it. A job that uses another connection plugin (`ansible.netcommon.network_cli` with
  `ansible-pylibssh`, WinRM) is read with the Cisco or Windows collector on the target side.
- **Not collected by this collector, and what reads it:** Redis and the Event-Driven Ansible event
  stream listeners are read by naming them in `pqc_aap_extra_endpoints`; certificates and keys at
  rest on the platform nodes (the receptor CA, the gateway and service certificates) are read by
  the Linux collector run against those nodes with `pqc_extra_cert_dirs`; on OpenShift the routes
  are read as the platform URL and extra endpoints.

## What the execution environment needs

The endpoint collector and the Ansible Automation Platform collector run in the execution
environment, not on a target, and call two commands there: `openssl` (every TLS read) and `ssh`
with `ssh-keyscan` and `ssh-keygen` (package `openssh-clients`; the SSH reads and `ssh -G`).

| Definition | Where the packages are installed |
|---|---|
| `ansible/execution-environments/aac-compliance-ee` | the `microdnf install` build step in `execution-environment.yml`. Its `bindep.txt` lists them too, but that definition has no `dependencies.system` entry, so `bindep.txt` is not read by the build |
| `install/existing-aap/extended/ee` | `bindep.txt`, which that definition reads |

An `aac-compliance-ee` image built from the definition as it was before 2026-12-07 was not given
the `openssl` package by its build; rebuild it.

| In the execution environment | What the reader reports |
|---|---|
| no `openssl` command | The reader prints `missing_cmd\|openssl` and reads nothing. For an endpoint host the run is refused. For the platform, every TLS endpoint is an `unreadable` row whose note says "the endpoint reader did not run: the execution environment has no openssl command", `collector_info.aap_reader` says the same and that it is not a network fault, and `collector_info.aap_endpoints` counts the hosts not read for that reason |
| OpenSSL older than 3.5 | Everything except the hybrid offer is read: negotiated group, cipher suite, TLS 1.3, served certificate. The second probe cannot offer `X25519MLKEM768` (`openssl s_client -groups` rejects the name), so the row carries `client_offered_pqc: false`: nothing is claimed about whether the endpoint would accept the hybrid, and the row is not used as evidence against it. A hybrid-capable endpoint is therefore reported with the classical group this client negotiated |
| OpenSSL 3.5 or later | The hybrid is offered: `negotiated` (the row carries the hybrid group) or `refused` |

`collector_info.probed_from` records the OpenSSL version that made the read. On a UBI 9 base,
OpenSSL 3.5 arrives with RHEL 9.7 (Red Hat Enterprise Linux 9.7 release notes, "OpenSSL rebased to
3.5"); an image on an earlier UBI 9 minor release has an older OpenSSL and reports as the second
row. The version in an image on another base is whatever that base ships; read it from
`collector_info.probed_from` after the first run.

## What the policy does with the rows

The policy classifies each row itself: a quantum-vulnerable public-key algorithm with no migration
planned is a finding against the NIST IR 8547 transition timeline, a broken hash (SHA-1, MD5) is a
finding citing IR 8547 Table 8, a malformed row is an input-contract violation, and anything carrying
a NIST-approved PQC marker (FIPS 203/204/205: ML-KEM, ML-DSA, SLH-DSA; SP 800-208: LMS, XMSS) counts
as protected; pre-standard names (Kyber, Dilithium and the others listed under module v1.2 below)
are not. The mapper renames and
does not reclassify, with two stated exceptions: a measured endpoint without TLS 1.3 sets
`federal.tls_1_3_supported` false, and a listener whose suite below TLS 1.3 has no key-exchange part
has its `tls` row named `RSA`.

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
   BIG-IP and PAN-OS devices are read with `ansible.builtin.uri`, so the execution environment
   needs no vendor collection for them; attach the credential that injects `bigip_user` /
   `bigip_password` or `panos_api_key`.

For the Ansible Automation Platform control plane, the LIMIT is the one host that carries
`pqc_platform: aap`, and the credential is "AAP Token (extra_vars)"; no machine credential is used.

Prove the contract without a host: `tests/pqc_mapper/README.md`.

## Row context, the assessment date and host evidence (policy module v1.1)

From library module v1.1 the policy evaluates deadlines, harvest-now-decrypt-later priority, measured
TLS key establishment and the host's cryptographic policy. The mapper sends what that needs, and
only what was collected or declared:

| Sent | Source | What the policy does with it |
|---|---|---|
| `assessment_date` | the UTC date of the collection | deadlines are evaluated against it; required under the federal and NSS profiles |
| `protocol` on every row | the kind of collector line: certificates `x509`, SSH host keys and sshd key exchange `ssh`, TLS listeners `tls`; rows from the Windows, Cisco, BIG-IP and PAN-OS parsers carry `tls`, `ssh`, `ike`, `x509` or `other` as the parser set it | required on public-key rows under federal and NSS |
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

## Closing a certificate finding (v1.2)

A certificate row the policy reports is closed by replacing the certificate, and the replacement
comes from the site's own CA. `ansible/playbooks/pqc_issue_certificate.yml` (role
`aac.pqc.issue_certificate`) generates the key and the CSR on the managed host, has the CA sign the
CSR through one of three providers (`acme`, `vault`, `local_ca`), installs the pair with a backup to
return to, and reads the listener back. It issues the algorithm it is asked for and makes no
compliance decision: the next run of this assessment reads the new certificate and the policy
decides. Providers, what each CA can sign, and what was run:
[PQC_CERTIFICATE_ISSUANCE.md](PQC_CERTIFICATE_ISSUANCE.md).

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
algorithm; for `sntrup761`, which is not a NIST scheme, `post_quantum_non_nist` and
`hybrid_non_nist`) and is counted in `inventory_assets_post_quantum_not_nist_approved`, so
`inventory_assets_pqc` can fall where such names are deployed. DSA is not NIST-approved and fails
the approved-only control under federal and nss. Under nss a hybrid is never a pass; it gets a
finding that it is not judged against CNSA 2.0. A consumer that reads `class` must accept the two
new values. Source: the library's CHANGELOG entry of 2026-12-10.

## Known limits (v1.2)

- The Linux collector has run as an AAP job against a managed host; its key-store password path
  (`pqc_keystore_passwords`) has run only with `ansible-playbook` against a RHEL 9.8 container.
- Ansible Automation Platform: the plan and the parser are tested against a fixture written from
  the API field names (AWX serializers, the `ansible.platform` collection, the AAP 2.6
  documentation). Run as an AAP job on AAP 2.7 (controller 4.8.14, operator install,
  2026-12-07): the gateway and controller API paths answered, the token went to the job's own
  controller, the gateway-to-service paths were recorded by the gateway as
  `is_service_https: false` (the connection itself was not observed) and became `plaintext` rows
  the policy reported, and the SSH client settings were read. That execution environment had no
  `openssl` command, so no TLS endpoint was read in that job. A later job on a rebuilt image read
  the gateway's TLS with OpenSSL 3.1.4, which cannot offer `X25519MLKEM768`, so nothing is claimed
  about whether the gateway accepts the hybrid. The other TLS paths (service nodes, mesh listeners,
  database) and the hybrid offer are proven only against stand-in listeners. Still to confirm on a
  deployment: a
  receptor listener's answer to a handshake without a client certificate, and an AWX or
  non-operator install. The NAT64 decoding is tested against the RFC 6052 example addresses, not
  against a NAT64 gateway.
- The F5 BIG-IP and Palo Alto PAN-OS collectors were tested against fixtures built from documented
  API output and have not yet run against a device. Property and element names vary by release; a
  reply the parser does not recognise becomes a collector note, not a row.
- BIG-IP: cipher-string keywords are reported as printed (see above); a cipher group's `exclude` and
  `require` rules are recorded in `collector_info` and not applied to the allowed rules' rows;
  certificates carry no signature-hash row; the account is authenticated with HTTP basic
  authentication, which BIG-IP accepts for local accounts.
- PAN-OS: `show config running` is the firewall's own running configuration; settings pushed from
  Panorama are read with `show config pushed-template`, a sibling request that is the next collector
  step. The IKEv2 post-quantum element names are not confirmed by vendor documentation.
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
  SMTP, OpenSSH). It has not been run against an appliance, a non-OpenSSH SSH server or, with
  `pqc_platform: endpoint`, as an AAP job. The other STARTTLS protocols rely on `openssl s_client -starttls` and were not exercised.
- One job template carries one machine credential, so a mixed LIMIT needs per-group connection
  variables or one launch per platform.
- Linux: the TLS probe reports what a local `openssl s_client` negotiates with the listener, which is the
  server's preference against that client, plus whether the listener accepts `X25519MLKEM768`; it
  does not enumerate every group the listener offers.
- The second TLS probe (`client_offered_pqc`) and the `host` block are Linux evidence. Windows and
  Cisco rows are configured algorithm lists, so they carry no `client_offered_pqc`.
- Linux: a key store or NSS database that needs a password and did not open makes the collection
  incomplete unless its password is supplied (`pqc_keystore_passwords`, key stores only) or the site
  accepts the gap (`pqc_accepted_gaps`). NSS database passwords are not taken; `certutil -L` lists
  certificates without one.
- OpenSSH's `sntrup761x25519-sha512` hybrid is quantum-resistant but not a NIST-approved algorithm,
  so module v1.2 gives it the class `hybrid_non_nist`, does not count it as post-quantum, and fails it on the approved-only control under the federal and nss profiles. Under NIST IR 8547 the migration
  target is `mlkem768x25519-sha256` (OpenSSH 9.9 and later), which does count as protected.
- The inventory must be complete to be evaluated: the collector ran to `end:ok`, nothing was truncated, and every required section (certificates, SSH host keys, sshd key exchange, TLS listeners) was read. A missing `find`, `ssh-keygen`, `getent`, `sshd` or `ss`, the certificate cap, an `sshd -T` that prints no key exchange, a listening TLS port whose group cannot be read (`tls_unprobed|<port>`), an unreadable host key or an `authorized_keys` file that was not read (`not_read|authorized_keys`) each make it incomplete: the job fails for that host and nothing is stored, because the policy cannot be told that one asset class is missing. The same holds for a discovered port that answers TLS and whose group cannot be read, and for any cap that was hit (`truncated|<tag>`), discovery's 40-port cap included. An `authorized_keys` file that was read and holds no key `ssh-keygen` accepts stays a note.
- **A command that did not run decides on every platform.** On Windows, Cisco IOS, F5 BIG-IP, PAN-OS, the endpoint reader and the CBOM and snapshot imports, `missing_cmd|<command>` (an absent cmdlet, a show command the device refused for any reason, a REST endpoint or XML API command that did not return HTTP 200, a tool the endpoint reader needs) makes the collection incomplete as on Linux, and so do a listed endpoint port that was not read and a section of a collector or parser that failed (`section_error|<section>`: the Windows OpenSSH read threw, a BIG-IP or PAN-OS reply had a shape the parser could not read). **Expect more hosts to fail the job** than before this rule was applied to them, wherever a credential is refused a command or a port is unreachable; the failure message names each command or port. Fix the cause (privilege, role, reachability, package). A feature that is genuinely absent is reported by the collector's own positive check (`info|openssh_server|not installed` on Windows), never by a refused command. The exceptions are named per platform in `pqc_optional_commands` (`{platform: [command, ...]}`, each site entry replaces that platform's default list): by default PAN-OS `show system info` (version and model only, no row) and, for the AAP control plane, `openssl` and `timeout` (without them every endpoint is already an `unreadable` row the policy fails). Name a command there only for a device that does not have the feature at all; the entry silences that command on every host the variable is set for, so set it in the group variables of those devices only.
- **Evidence not read decides on every platform.** A line that says a class was not read makes the collection incomplete: `not_read|keystore` / `not_read|nss` (a store that did not open), `not_read|authorized_keys`, a listed endpoint port, `untrusted_path|sshd` and `not_read|rdp_listener` / `not_read|winrm_listener` on Windows, a BIG-IP `not_read|cipher group`, `cipher rule`, `virtual server` or `certificate bundle`, a PAN-OS `not_read|ssh service profile`, an AAP `not_read|aap|…` (an API read that was refused or failed, `ssh -G` that did not run, a record the reader cannot use), a snapshot section absent from the report and a CBOM section with no asset (below). A thing that is genuinely absent is reported by a positive check with its own line, never as not read: `info|rdp_listener|disabled` when RDP is turned off (`fDenyTSConnections` = 1), `info|winrm_listener|service not running` when the WinRM service is stopped, `info|openssh_server|not installed`. On the AAP platform an endpoint the reader did not reach stays an `unreadable` row the policy fails, as before. **The site accepts a gap only by naming it** in `pqc_accepted_gaps` (`{platform: [name, ...]}`, host or group variables, default: none). A name is the kind (`keystore`, `rdp_listener`, `untrusted_path`, `cipher group`) or the kind and what (`keystore|/opt/app/conf/protected.p12`, `aap|ssh_client`, `snapshot|tls_listeners`, `cbom|ssh_kex`); an accepted gap stays a note. The playbook refuses a value of another shape. **Expect more hosts to fail the job**, most often a Linux host with a password-protected key store: supply the password (`pqc_keystore_passwords`) or accept the gap knowingly.
- **Imports: what "required" means.** For a pqc.ansible snapshot, a section is read when the report holds its key as a list (an empty list is a reading that found nothing); a key that is absent or not a list is `not_read|snapshot|<section>` (certificates: any of the four certificate lists; `ssh_host_keys`; `tls_listeners`: `tls_services`; `ssh_kex`: `sshd_crypto_lines`, which must also hold a `KexAlgorithms` list). A CycloneDX CBOM cannot say that a class was read and is empty, so each section in `pqc_required_sections` (default: all four) counts as read only when the document holds an asset of that section's own kind: certificates, a certificate's key row (protocol `x509`, usage signature); SSH host keys, a host key asset (an `ssh_host_*_key` file, `ssh:<port>:hostkey:<type>`, `ssh:hostkey`, `ssh:mgmt:hostkey`), never `ssh:hostkey_algorithms` (what sshd accepts), an `ssh_client:*` row or an `authorized_keys` file; sshd key exchange, an `ssh` key-establishment row on any asset but `ssh_client:*`; TLS listeners, any `tls` row (every tls row is a TLS service's; IOS prints no group for a TLS 1.3 server, so a key-exchange row is not required). Otherwise the import is incomplete (`not_read|cbom|<section>`). For a document that covers less than a whole host (one application, a host without an SSH server), set `pqc_required_sections` for that inventory host to what the document covers, or accept `cbom|<section>`.
- **An input entry a parser dropped decides too.** `unparsed|…` (an element, key type or list the parser does not understand and so did not read: a PAN-OS configuration element it does not know, an IOS key pair whose type is not printed, an sshd list written as a change to the default in a snapshot, an AAP record with no address) and `malformed|…` (an entry of the wrong shape) make the collection incomplete; a site may accept one by name (`unparsed|<where>`). A name the parser has no rename for, emitted as printed in a row the policy reports as unrecognised, is `unrenamed|…`, a note. With `pqc_aap_read_mesh: false` the mesh listeners not read are `not_read|aap|mesh`, a gap the site accepts with `aap|mesh`. The mapper header (`ansible/tasks/pqc_build_opa_input.yml`) lists every marker and whether it is incomplete, a note or data.
- **Commands run as a user.** A process run as a user is treated as controlled by that user. Every command the Linux collector runs as a user (`runuser`, for `authorized_keys`) has every descriptor above 2 closed and reads and writes only pipes to root processes; each stage runs under `timeout -k 2` (KILL after TERM), root caps what it reads (1 MiB + 1 byte of a file, 4 MiB of `ssh-keygen` output), and the block has a 120 s budget (`truncated|authorized_keys_time`). The passwd entries looked at are held to the entries listed. What a user process reports about the user's own file is only as trustworthy as that user: a user can make the read of their own file report fewer keys, as they could by editing the file before the run. `openssl`, `mlkem_available`, `crypto_policy`, `fips` and `info|platform` appear at most once: a duplicate makes the collection incomplete (`duplicate|<line>`).
- **Parsing what others control.** The `ssh-keygen` output of an authorized_keys file, the certificates of a key store and an NSS database listing are parsed by root in bounded, linear passes (`awk` under its own timeout; 4096 bytes a line; at most 64 distinct key types and sizes per file, 100 certificates and 64 KiB a certificate per store, 1 MiB of listing); a cap that is hit makes that file or store not read, or the entry `malformed`, and the collection incomplete.
- A certificate file the host cannot parse is recorded in `system_info.collector_notes`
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
