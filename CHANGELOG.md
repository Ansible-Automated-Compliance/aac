# Changelog

## Unreleased

### Added — the loader pushes the golden benchmark's parameters

- `ansible/playbooks/load_opa_policies.yml` puts every `golden/parameters/<platform>/data.json` of the pinned policy library at `data.golden.parameters.<platform>` in each OPA service. The golden checks read their thresholds there; without them, every check that uses a parameter reports `evidence_missing`. Platforms are discovered from the directory. A push that fails fails the job. A library that has no golden parameters loads as before, with a message.
- **No effect at the current pin.** The pinned library (`847596d7`) has no `golden/` directory, and the loader has no entry that loads the golden policies themselves. Both follow with a later pin.
- The values pushed are the library's defaults. An organisation's own value goes in the assessment input, `input.parameters.<name>`, where the policy reports one that is looser than the default.

### Changed — the Windows Server 2022 collector sends what the policy library now requires

The library's `collector_manifest.json` and its `contract` are the specification (library commit `65eb29eb`). **Not run against a Windows host, and not parsed by PowerShell:** run it on a member server and a domain controller before relying on it.

- **Fixed: the registry script is too long for `win_shell`.** It holds the list of values, and `win_shell` puts it on a command line: 80,704 characters with the pinned manifest, where Windows allows 32,767. The task is therefore expected to fail at launch and, because the playbook ignores that error, to send an empty registry that the policy reports as not assessed. This follows from the length; it was not observed on a host. The task now uses `win_powershell`, which does not pass the script on a command line. **CIS results can change at the current library pin**, because the registry should now arrive.
- **Registry keys.** `{}` is sent for a key that was read and holds none of the values, and now also for a key that does not exist, once its parent key was read and does not list it. A key that was refused, or a value in it that failed, leaves the whole key out. A binary value, which used to be dropped and so looked absent, is sent as its bytes.
- **A registry key that could not be read now fails the job for that host**, before OPA is asked, and nothing is stored. The message names each key. The pinned library reads a key that is not in the facts as absent and passes the recommendations that want a value absent (2.3.5.2, 2.3.10.7, 2.3.10.12, 18.9.19.5); library `34a26439` reports missing evidence instead.
- **A host cannot set what the operator states.** Facts from the host are taken by name; the profile, the attestations and the two variables below come from the job only.
- **Letter case.** Values and keys the manifest lists in two spellings (`ScRemoveOption` and `scremoveoption`, `RestrictRemoteSAM` and `restrictremotesam`, `LSA` and `Lsa`) are sent under each. One of two such value names used to be lost.
- **User profiles.** Profiles of Microsoft Entra ID accounts (`S-1-12-1-…`) are collected too: only `S-1-5-21-…` used to be. Every hive is taken as a profile except `.DEFAULT`, `S-1-5-18`, `S-1-5-19`, `S-1-5-20`, `S-1-5-80-…`, `S-1-5-82-…` and `*_Classes`, as in the policy. The pinned library still judges only `S-1-5-21-…`; library `65eb29eb` judges them all. Every loaded profile is named, also one that could not be opened. It used to be skipped, and the other profiles answered for it.
- **New facts:** `secedit.kerberos_policy`, `windows_features`, `system_info`, `device_guard`, `tpm`, `volumes`, `firmware`, `accounts`, and on a domain controller `directory_service` and `krbtgt`. One that cannot be read is left out. The task "Name what could not be read" lists it with the reason, and the stored result carries the list as `facts_not_read`.
- **Two optional variables** for facts only the organisation knows: `cis_windows_classification` and `cis_windows_events_written_to_audit_server`.
- **Needs `ansible.windows` 2.7.0 or later** (`win_feature_info`). The execution environment definitions ask for it: rebuild an older image.
- **On a domain controller the saved facts now hold the names of all domain users.** The STIG rules on passwords and smart cards read them.
- The playbook still evaluates the CIS policy only, which does not read the new facts. The values the newer manifest adds are read when the library pin moves.

### Fixed — CI installs OPA with retries and a pinned checksum

- Every workflow that needs OPA (policy validation, approval check, Ansible validation, framework coverage, install config hygiene; ten steps) now calls `scripts/ci/install_opa.sh`. The download fails on an HTTP error instead of saving the error page, retries five times, and is bounded at 120 seconds; on 2026-12-18 a stalled download held a policy-test job for five minutes and failed it before any test ran.
- The binary is checked against a SHA-256 pinned in the script, so a corrupt or replaced release asset is refused. A version without a pinned hash is refused too; the script says how to add one.

### Fixed — PQC Readiness: the merges of 2026-12-14 are redone, and the fail-closed rule covers every collector

- **What was wrong.** Seven PQC pull requests (#102, #117, #118, #119, #122, #124, #125) were merged on 2026-12-14 with their conflicts resolved by taking one side. On `main` after that: a profile chosen in the survey (`pqc_profile`) never reached the policy; `bigip`, `panos`, `cbom` and `pqc_ansible_snapshot` were refused by the playbook's own platform check; the `bigip` parser and the `pqc_api_replies` filter both device collectors call were not registered; the CBOM import task was not included; 365 lines of BIG-IP and PAN-OS tests, the two remediation playbooks in the check-mode contract, and CHANGELOG, README and documentation sections of five of the pull requests were gone. Each feature is restored as its branch had it, together with the fail-closed rule of #115.
- **A partial collection is refused on every platform.** A listed TLS port, or a discovered port that answered TLS, whose key-exchange group cannot be read is `tls_unprobed` and makes the collection incomplete; a discovered port that does not answer TLS gives no line. `truncated`, `tls_unprobed` and an unparsable host key file mean the same whoever printed them.
- **A command that could not run makes the collection incomplete on every platform.** `missing_cmd|<command>` used to decide only on Linux; on Windows, Cisco IOS, F5 BIG-IP, PAN-OS, the endpoint reader and the CBOM and snapshot imports it was a note, so a host whose certificate store, one REST endpoint or one cmdlet was not read was evaluated and stored as if it had been read whole. Now the job fails for that host and nothing is stored, with the command named in the failure message. What counts as not run: a Windows cmdlet that is absent (`Get-TlsEccCurve`, `ssh-keygen` next to an installed `sshd`); an IOS show command the device refuses, whether the CLI parser (`% Invalid input`, `% Incomplete command`), AAA or a parser view (`Command authorization failed.`, `% Authorization failed.`, `Command rejected`) or another error reply (`% Error`, `ERROR:`), which are now all recognised; a BIG-IP `GET /mgmt/tm/<endpoint>` or PAN-OS XML API command that does not return HTTP 200; a tool the endpoint reader needs for a listed SSH port. A feature that is genuinely absent is reported by the collector's own positive check (Windows without OpenSSH: `info|openssh_server|not installed`), never by a refused command. Exceptions are named per platform in `pqc_optional_commands`; the default holds two: PAN-OS `show system info` (version and model only, no inventory row) and, for the AAP control plane, `openssl` and `timeout` (every endpoint the reader could not reach is already an `unreadable` row the policy fails). **Expect more hosts to fail the job** where a command is refused or unauthorised. Fix the cause: give the IOS credential privilege 15 or a parser view that includes the seven show commands, give the BIG-IP account a role that may read every listed endpoint (Auditor), give the PAN-OS key XML API operational access, install the cmdlet or tool. Only for a device that genuinely has no such feature (an IOS switch image without IPsec), name the command for that platform in `pqc_optional_commands` (for example `{ios: ['show crypto ikev2 proposal', 'show crypto isakmp policy', 'show crypto ipsec transform-set']}` in the group variables of those switches).
- **An `authorized_keys` file that was not read is not a file with no key.** The Linux collector read each file with `ssh-keygen -lf` as its user and did not check the exit code, so a read that was refused or timed out was recorded like a file that holds no key. It now reads the file as its user first and parses what it read second: a file that could not be read, timed out, is over 1 MiB (`too_large`, measured on the read itself: `head -c` reads at most 1 MiB + 1 byte, with no size check before it), or whose `ssh-keygen` did not run, and every file when `runuser` is not installed (a file is never read as root), is `not_read|authorized_keys|<file>|<why>` and makes the collection incomplete; a file that was read and holds no key stays a note. A host without `getent` reports `missing_cmd|getent` instead of skipping the class. A user who points `~/.ssh/authorized_keys` at a file only root can read now makes the host fail the job: sshd cannot read it either, but the collector cannot tell that from a read that failed for another reason.
- **An endpoint port the operator listed that was not read makes the collection incomplete.** A listed TLS port with no TCP connection from the execution environment, and a listed SSH port that refused the connection, sent no key-exchange message or gave no host key to `ssh-keyscan` (now reported as `not_read|endpoint|ssh:<port>:hostkey`), used to be notes when another port answered. Fix the reachability from the execution environment, or remove the port from `pqc_endpoint_tls_ports` / `pqc_endpoint_ssh_port`. `tests/pqc_mapper/captured/endpoint_rhel9.txt` (port 9999 listed, nothing listening) is now the test of exactly that; row tests read it without that one line, derived in the test.
- **A section that failed makes the collection incomplete.** `section_error|<section>` (the Windows OpenSSH read threw; a BIG-IP or PAN-OS reply had a shape the parser could not read) was a note while the block still ended in `end:ok`; the class that section reads was missing. It now makes the collection incomplete on every platform.
- **The stored platform is the collector that ran.** `system_info.platform` defaulted to `linux` when the parser wrote no `info|platform` line (the endpoint reader without `openssl`, a refused import); it is now the platform the playbook chose.
- **Evidence not read makes the collection incomplete on every platform, unless the site accepts the gap.** `not_read|…` and `untrusted_path|…` lines were notes. Now each makes the collection incomplete: a key store or NSS database that did not open, a Windows `sshd.exe` outside the system directories, a Windows RDP or WinRM listener setting that could not be read (`not_read|rdp_listener` / `not_read|winrm_listener`; it was `info|… not read`), a BIG-IP cipher group or rule, virtual server or certificate bundle not in the reply, a PAN-OS SSH service profile, an AAP API read that was refused or `ssh -G` that did not run. A listener that is genuinely absent is said by a positive check: `info|rdp_listener|disabled` (`fDenyTSConnections` = 1), `info|winrm_listener|service not running`. An AAP machine credential that holds a key is `read_elsewhere|aap|credential:<id>` (a note; its key is read on the node). A site accepts a gap only by naming it in the new `pqc_accepted_gaps` (`{platform: [kind or kind|what]}`, default none; the playbook refuses another shape). **Expect more hosts to fail the job**, most often a Linux host with a password-protected key store: set `pqc_keystore_passwords`, or accept knowingly with `pqc_accepted_gaps: {linux: ['keystore']}`.
- **Imports that miss a required section are incomplete.** A pqc.ansible snapshot whose report lacks a section key (or whose sshd list has no `KexAlgorithms`) is `not_read|snapshot|<section>`. A CBOM cannot say a class was read and is empty, so a required section counts as read only when the document holds an asset of that section's own kind (a certificate's key row; a host key asset, never `ssh:hostkey_algorithms`, `ssh_client:*` or an `authorized_keys` file; an SSH key exchange that is not `ssh_client:*`; a `tls` row); otherwise `not_read|cbom|<section>`. For a CBOM that covers less than a host, set `pqc_required_sections` for that inventory host, or accept `cbom|<section>`.
- **An input entry a parser dropped makes the collection incomplete.** `unparsed|…` and `malformed|…` were notes, so an entry a parser could not read (a PAN-OS element it does not know, an IOS key pair with no type, an sshd list written as a change to the default, an AAP gateway node with no address, a snapshot `tls13_probes` entry with no port, which was dropped without a line) left the class short and the collection whole. They now make it incomplete (a site may accept one by name, `unparsed|<where>`). Where a parser kept the row and only had no rename for the name, the note is now `unrenamed|…` and stays a note. `pqc_aap_read_mesh: false` now reports `not_read|aap|mesh`.
- **A process run as a user gets no collector descriptor and cannot hold the collector up.** The authorized_keys read runs `head` and `ssh-keygen` as each user with descriptors 3 to 9 closed (3 is the collector output); their stdin and stdout are pipes to and from root processes under their own timeouts, never a root file, and each file gets fresh temporary files removed before the next. A user process that leaves a child holding a pipe open makes that file `not_read` after the timeout instead of delaying the run. A line the collector prints once (`openssl`, `mlkem_available`, `crypto_policy`, `fips`, `info|platform`) that appears twice makes the collection incomplete (`duplicate|…`) instead of the last one winning.
- **Root bounds every process run as a user on its own.** A process run as a user is fully controlled by that user (it can be traced, and made to write anything, stop, fork or ignore signals), so the authorized_keys block no longer relies on it: every stage runs under `timeout -k 2` (KILL follows TERM) and the watchdog sends KILL 5 s after its TERM; root reads what a user process writes with `head -c` (at most 1 MiB + 1 byte of a file, 4 MiB of `ssh-keygen` output; SIGPIPE from a writer stopped by the cap is expected); every descriptor above 2 is closed before `runuser` (listed from `/proc/self/fd`, not only 3–9); the user list is held in a variable, not on a descriptor, and the entries looked at are compared with the entries listed (`not_read|authorized_keys|users|…` on a mismatch); the block has a 120 s budget (`truncated|authorized_keys_time`). A user who floods, drips, ignores TERM or holds a pipe open makes only that file `not_read`.
- **User- and service-controlled text is parsed in bounded, linear passes.** What `ssh-keygen` prints for an authorized_keys file is parsed by one `awk` pass under `timeout -k 2`, with every descriptor above 2 closed: a line over 4096 bytes or more than 64 distinct key types and sizes makes that file `not_read`. Certificates read from a key store are split the same way (at most 16 MiB, 4096 bytes a line, 64 KiB a certificate, 100 certificates; a line or certificate over its cap is `malformed|keystore_entry`, which makes the collection incomplete), and an NSS database listing at or over 1 MiB is `not_read` (1 MiB + 1 byte is read and the length checked, never a silently shortened listing). No temporary file of the authorized_keys read outlives its file, on any path. Before, a crafted output could keep the shell parse running past the watchdog.
- An `authorized_keys` file with no key `ssh-keygen` accepts stays a note. **Expect refusals where a result was stored before** also for an endpoint with a listed port that accepts a connection and completes no handshake, and a Linux host with more than 40 other listening ports while discovery is on (`pqc_tls_discover_listeners: false` turns it off).
- **RSA key transport.** A listener that negotiates a suite with no key-exchange part below TLS 1.3 is still reported as `RSA` key establishment (from the suite line), not as unprobed.
- **CSWP 39 attestations reach the policy.** `pqc_attestations.cswp39` (the two scope flags and `practices`) is forwarded as `input.pqc.cswp39`; it was never sent, so the report's `crypto_agility_cswp39` section said nothing was attested whatever the site declared. The block is in `pqc_attestations.yml.example`. A `cswp39` value that is not a mapping is forwarded as it is, so the policy reports `input.pqc.cswp39 must be an object` instead of reading it as not declared.
- `sntrup761x25519` is described with the class module v1.2 gives it (`hybrid_non_nist`; it fails the approved-only control under the federal and nss profiles).
- **The RHEL 10 capture is tested as what it is.** `tests/pqc_mapper/captured/linux_rhel10.txt` holds a listed port (9443) that refused the handshake. #102 expected that as a row named `unknown`; under the fail-closed rule it makes the collection incomplete. The capture, unchanged, is now the test of exactly that (`collector_ok` false, no inventory, report not compliant). The row-level tests read a set derived in the test from the same file with that listener's two lines removed, and a test holds the derived set to that difference only. A fresh capture in which every listed port is readable is still to be taken.

### Added — PQC remediation: a replacement certificate issued by the site's CA

- New playbook `ansible/playbooks/pqc_issue_certificate.yml` and role `aac.pqc.issue_certificate`: replaces a TLS certificate on a managed Linux host with one issued by the site's own CA. The private key and the CSR are generated on the host with the `openssl` command (`pqc_cert_key_algorithm`: ML-DSA-44/65/87, or RSA / ECDSA when asked for by name); the key never leaves the host and every task that touches it is `no_log`. When the host's OpenSSL cannot generate the requested key (ML-DSA needs OpenSSL 3.5 or later) the job stops; no other algorithm is substituted.
- **Provider interface**, `pqc_ca_provider`: `acme` (`community.crypto.acme_certificate`; `http-01`, `dns-01` through the operator's task file, or `no challenge`; external account binding), `vault` (HashiCorp Vault PKI `sign` / `sign-verbatim` over the HTTP API), `local_ca` (an operator-supplied CA key on a designated CA host, signed with `openssl x509 -req` so an ML-DSA CA works; the passphrase goes to `openssl` on standard input). An unknown provider fails the play.
- **Install with a backup**: the chain is verified against the operator's trust anchor and the certificate against the host's key before a live file is touched; then backup, rename into place, the service's own configuration test, reload, and the listener read back over the network. Any failure restores the previous pair and reloads. `--check` reports the plan, generates no key and contacts no CA.
- **Evidence**: the record of what was replaced (subject, old and new serial, key and signature algorithm, issuer, provider, not-after) is the host fact and job statistic `pqc_certificate_issuance`. It is not written to the database: there is no role that stores remediation evidence. The change reaches `compliance_results` through the next PQC Readiness assessment. The role makes no compliance decision.
- **What was run**: `local_ca` only, by `tests/pqc_issuance/` on a development machine with OpenSSL 3.6.2 (the role through `ansible-playbook`, local connection, an `openssl s_server` as the service), including an ML-DSA-65 CA signing an ML-DSA-65 CSR, rollback and check mode. **`acme` and `vault` are written from documentation and have not been run against a CA; nothing has run as an AAP job or against a managed host, and no job template is seeded yet.** Doc: `docs/frameworks/PQC_CERTIFICATE_ISSUANCE.md` v1.0 (provider table, what each CA documents about ACME and ML-DSA), linked from `docs/frameworks/PQC_READINESS.md` v1.2.
- `aac-compliance-ee` lists `community.crypto` (the `acme` provider). An image built before this change must be rebuilt before that provider can be used. `aac.pqc` collection 1.1.0.

### Added — PQC remediation roles: the RHEL system-wide crypto-policy and nginx TLS

- **`aac.pqc.remediate_crypto_policy`** (`ansible/playbooks/pqc_remediate_crypto_policy.yml`) enables post-quantum algorithms in the system-wide crypto-policy the way each release documents it: RHEL 9.7 and later get the `PQ` subpolicy on top of the current policy; RHEL 10.1 and later have it by default, so the role only removes `NO-PQ`. RHEL 9.0 to 9.6 and RHEL 10.0 (Technology Preview only) fail as blocked by platform and change nothing. Before the change a timer is armed on the host that puts the previous policy back unless the controller reaches the host over a new connection and disarms it. The role does not reboot; it reports `reboot_required`.
- **`aac.pqc.remediate_nginx_tls`** (`ansible/playbooks/pqc_remediate_nginx_tls.yml`) sets `ssl_protocols` and the key-exchange groups (`ssl_ecdh_curve`) through one drop-in in the http context, offering only the groups the host's OpenSSL lists and keeping a classical group. It backs up, writes, runs `nginx -t`, reloads, reads the configuration and the listener back, and restores the backup on any failure. Lines in the operator's own files are changed, one directive line at a time, only with `pqc_nginx_tls_override_existing=true`; otherwise the job stops and names them.
- Both are read-only until `pqc_remediation_apply=true`, support Job type Check (`docs/reference/CHECK_MODE.md`), refuse anything but RHEL 9 and 10, take no compliance decision, and publish a structured result (`pqc_remediation_result`, job artifact `pqc_remediation_results`).
- Hardening from the security review of the roles: the nginx configuration root is fixed at `/etc/nginx`; the drop-in is overwritten or removed only when it is the role's own file (read with a stat, backed up first); the `nginx -T` output is cross-checked against the host and a file to be edited must be a regular file, not reached through a symlink; after a failed crypto-policy change the rollback timer is disarmed only when the previous policy is proven to be back; names that reach a root command cannot start with `-`.
- **Not run on a host yet.** Written from the Red Hat, nginx and OpenSSL documentation and checked by tests of the task files and their expressions (`tests/pqc_remediation/`). No job template is seeded. Doc: `docs/frameworks/PQC_READINESS.md` v1.3, Remediation.

### Added — PQC Readiness: CycloneDX 1.6 CBOM export and import

- **Export.** `pqc_export_cbom: true` makes "AAC - PQC Readiness Assessment" also write the cryptographic inventory its collectors read as a CycloneDX 1.6 Cryptography Bill of Materials, `<host>_pqc_cbom_<timestamp>.json` beside the report file: the target, its certificates and protocols, one algorithm component per inventory row, and the dependencies between them. Each row carries the classification the policy returned (`aac:pqc:policy:*` properties); the export computes none. Off by default; nothing changes for an existing job.
- **Import.** `pqc_platform: cbom` with `pqc_import_path` evaluates a CycloneDX 1.6 CBOM another tool produced with the same policy, as an additional source beside AAC's own collectors. A cryptographic asset the document describes incompletely (no name, no usable primitive, no algorithm) becomes a row the policy reports as malformed and a `not_assessable` note; it is never dropped and never compliant. A file that is not a CycloneDX 1.6 BOM stops the job. Every cryptographic component in the document gives at least one row, an incomplete row survives an export and a second import, and a document whose stated row count differs from the rows read is refused. Migration plan, criticality, profile and attestations are never read from a document: the importing site declares them. A document is untrusted input: deadlines are evaluated against the controller's date, never the document's; a document that is undated, dated in the future or older than `pqc_import_max_age_days` (default 30) is refused; and every imported asset is named under the importing inventory host.
- **pqc.ansible snapshot.** `pqc_platform: pqc_ansible_snapshot` evaluates the `pqc_crypto_report` of the `pqc.ansible` collection's `crypto_posture_snapshot` role (saved as JSON) through the Linux parser, the mapper and the policy. Tested on the role's real output from a RHEL 10.2 host (48 rows, none unrecognised) and on the CBOM its `generate_cbom` module writes (31 rows; what that document loses is listed in the docs).
- **Workflow hand-over.** `pqc_import_document` (a mapping) is accepted in place of `pqc_import_path`, for an AAP workflow whose discovery node publishes the document with `set_stats`: an execution environment is gone when its job ends. Exactly one source per run, one host per document. The document is read through the new `aac.pqc.raw_var` lookup and is never evaluated as a template; one that holds template text is refused.
- Round trip tested on the Linux, Windows and Cisco fixtures: collector output → export → import gives the same policy input and the same result. What a CBOM cannot carry is listed in `docs/frameworks/PQC_READINESS.md`. The import has run as an AAP job (second node of a two-node workflow, twice) on one real document from one other tool; the export has not been run as an AAP job.

### Added — PQC Readiness: F5 BIG-IP and Palo Alto PAN-OS collectors

- "AAC - PQC Readiness Assessment" now reads F5 BIG-IP load balancers and Palo Alto PAN-OS firewalls from their own configuration, chosen from the inventory like the IOS collector (`ansible_network_os: f5networks.f5_bigip.bigip` / `paloaltonetworks.panos.panos`, or `pqc_platform: bigip` / `panos`). BIG-IP (`ansible/tasks/collect_pqc_bigip_facts.yml`, iControl REST, `GET` only): the client-SSL and server-SSL profiles on virtual servers, cipher groups and rules including the key exchange groups (a post-quantum hybrid group such as `X25519MLKEM768` is copied as printed), certificates and keys, management HTTPS and SSH, IKE peers and IPsec policies. PAN-OS (`ansible/tasks/collect_pqc_panos_facts.yml`, XML API `show config running` and `show system info` only): SSL/TLS service profiles, decryption profiles, IKE and IPsec crypto profiles, the IKEv2 post-quantum settings (RFC 8784 pre-shared key, RFC 9370 additional key exchange rounds), certificates, the management SSH service profile. Both use `ansible.builtin.uri` from the execution environment, so no vendor collection is added to an execution environment. Credentials: `bigip_user` / `bigip_password`, or `panos_api_key`, from an AAP credential. A request the device does not answer is a `missing_cmd` note; with no configuration read the job refuses to store. **Tested against fixtures built from the vendors' documented API output; not yet run against a device** (`tests/pqc_mapper/test_pqc_collectors.py`, through the mapper and the policy). Doc: `docs/frameworks/PQC_READINESS.md` v1.2.

### Changed — policy library pinned to `847596d7` (from `60e7cc9f`, 20 library commits)

**Results change with this pin for PCI DSS, DORA, 23 NYCRR Part 500 and PQC Readiness.** Library changes between the two pins are in the library's CHANGELOG; the effects on this repository are:

- **PCI DSS requirement 12, DORA and 23 NYCRR Part 500 now need `input.pqc`.** Each new check reports "evidence missing" for the cryptographic inventory, its review date and the assessment date when `input.pqc` is absent. The playbook for these three frameworks (`generic_framework_assessment.yml`) posts `assessment_input` unchanged and does not send `pqc`, so a run with the shipped playbooks reports those findings, and a PCI DSS requirement 12 that passed before now fails. Control totals on empty input: DORA 300 → 303, NY DFS Part 500 45 → 47, PCI DSS 12 (requirement 12 has 21 gating checks, was 20). To clear them, supply the PQC readiness document as `input.pqc` with `inventory.reviewed_date`. Measured on empty input only; no input that passed requirement 12 before was tested.
- **23 NYCRR Part 500 findings are re-keyed to the amended paragraphs** (39 of 46), and the two 500.6(b) retention periods, which were reversed in the module, are corrected. `cra.*` and `csa_ccm.*` finding ids also change. Stored findings from before the pin carry the old ids.
- **PQC Readiness module v1.2**: pre-standard post-quantum names (Kyber, Dilithium, SPHINCS+, Falcon, HQC, sntrup761) are no longer counted as post-quantum, DSA fails under the federal and nss profiles, and under nss a hybrid is not judged against CNSA 2.0. Control counts are unchanged; on the repository's PQC fixture the result is identical (22 controls, 8 failed, 13 violations). `pqc_policy_version` stored with PQC results is now "PQC Readiness v1.2".
- **Stricter CIS values**: CIS Microsoft 365 v7, Debian 11, Ubuntu 20.04, MySQL 8.0 and Oracle 19c were corrected against the benchmark text; checks whose facts the collectors do not send yet report "evidence missing". On the repository's Oracle 19c fixture the result is unchanged (43 of 96).
- **NIST SP 800-171 Rev 3, ISO/IEC 27001, NIST CSF 2.0 and CMMC Level 2** read benchmark results through the compliance spine when `input.reports` or `input.findings` are supplied; a benchmark gap fails the control. Unchanged when none are supplied.
- **New in the library**: 37 DISA STIG platforms. They are not catalog keys in this repository.
- Measured at the new pin: 107 of 107 catalog keys return a control count; 1,236 policy files (STIG 285, was 136). Coverage figures regenerated (`scripts/framework_coverage.py --write`). Python tests: 407 passed, 4 skipped.
### Changed — the PQC collector tests follow library module v1.2

- The policy test loads every module in the PQC policy directory instead of two named files; module v1.2 added `pqc_regulation_evidence.rego`, which `pqc_main.rego` reads.
- Under the `nss` profile the test now expects no `federal.*` findings (module v1.2 does not apply the EO 14412 and OMB M-26-15 controls to a national security system) and checks the measured TLS 1.3 control under the `federal` profile. 102 PQC tests and 509 tests in all pass at pin `847596d7`.

### Fixed — the PQC mapper tests run on ansible-core 2.19 and later

- The test harness templated the mapper's task file without marking it trusted, so on ansible-core 2.19 (what CI installs) 55 tests failed. The harness marks the repository's own task text as a trusted template, and the "marked unsafe" checks accept both the 2.18 and the 2.19 mechanism.

### Added — PQC Readiness for the Ansible Automation Platform control plane

- **`pqc_platform: aap`.** A fifth collector, `ansible/tasks/collect_pqc_aap_facts.yml`, inventories the cryptography of every connection path of an Ansible Automation Platform (or AWX) deployment: the platform gateway, the controller, Event-Driven Ansible and automation hub service nodes behind it, the automation mesh listeners, the database, and the SSH client settings the execution environment offers managed nodes. Set it on one inventory host that stands for the deployment; nothing logs in to it.
- **Endpoints come from the platform.** The gateway's `services`, `service_nodes` and `service_clusters` records and the controller's `instances` (`hostname`, `listener_port`) are read with the "AAP Token (extra_vars)" credential (`GET` only, `no_log`). The database and anything else the API does not list are named with `pqc_aap_database_host` and `pqc_aap_extra_endpoints`. Without a token the URL and the variables are read and a note says the API was not.
- **Read with the endpoint collector.** Each endpoint goes through `collect_pqc_endpoint_facts.yml` unchanged (group, ML-KEM hybrid, suite, TLS 1.3, served certificate) and is filed on `<host>:tls:<role>:<address>:<port>`. The mapper and the policy are not changed.
- **Fail closed.** A planned endpoint that gives no handshake is an inventory row with the algorithm `unreadable` and a `not_read` note, which the policy reports. A path the platform records as having no TLS (`http` platform URL, a service recorded by the gateway as `is_service_https: false`, receptor `protocol: ws`) is a row with the algorithm `plaintext`, which the policy also reports; the row states the platform's record, and the connection itself was not observed. No endpoint answering at all refuses the result.
- **The token goes to one place.** It is sent over `https` only, follows no redirect, and inside a job is sent only to the job's own controller (`CONTROLLER_HOST`); a URL from the inventory that names another host is read without it. No setting sends it in clear.
- **What the API names is not connected to blindly.** Endpoints taken from the API are read only inside `pqc_aap_allowed_endpoints` (domain suffixes and address ranges) and up to `pqc_aap_max_endpoints` (default 64). Unset, the allowlist is exactly the platform host and the hosts the operator named; nothing is inferred. Loopback, link-local and cloud metadata addresses are never read, by address, by a name that resolves to one, or inside an IPv6 transition form (IPv4-mapped, NAT64, 6to4, Teredo). Every refusal is a `not_read` note and an `unreadable` row. **A deployment with more than one node must set `pqc_aap_allowed_endpoints` for its nodes to be read; until then each node is an `unreadable` row.**
- **The address checked is the address read.** Each name is resolved once and the endpoint reader is given that address, with the name as the TLS server name only (`pqc_endpoint_servername`, new and optional on the endpoint collector). A name that does not resolve is refused and on record.
- **Machine credentials.** Which inputs each one holds is recorded by credential id. The API returns `$encrypted$` for keys and certificates, so the key algorithm is read on the managed node by the Linux collector (`authorized_keys`); no secret, credential name or user name is read into the evidence.
- **NAT64 addresses are refused** (`64:ff9b::/96`, `64:ff9b:1::/48`) unless the site lists its prefix in `pqc_aap_nat64_prefixes`; under a listed prefix the IPv4 address inside is decoded for that prefix length and held to the same refusals.
- **A service node registered with `0.0.0.0` or `::`** is a row labelled with its service name and a note that the record gives a wildcard bind address, not a reachable one.
- **Execution environment.** The readers that run in the execution environment need the `openssl` command. `aac-compliance-ee` listed it only in a `bindep.txt` its definition does not read, so a built image had none; it is now installed by the build step, and `install/existing-aap/extended/ee` lists it in the `bindep.txt` it does read. **Rebuild the image.** When `openssl` is missing, each unread platform endpoint now says so ("the endpoint reader did not run: the execution environment has no openssl command") in place of "no handshake", and `collector_info.aap_reader` states it is not a network fault. Offering `X25519MLKEM768` needs OpenSSL 3.5 or later (on UBI 9: RHEL 9.7 and later); with an older one the row makes no claim about the hybrid.
- Tested against a fixture in the shape of the documented API responses, and run as an AAP job on AAP 2.7 (API discovery, token gate, plaintext rows and SSH client rows worked). The first run's execution environment had no `openssl`, so it read no TLS endpoint. A later run on a rebuilt image read the gateway's TLS with OpenSSL 3.1.4, which cannot offer the ML-KEM hybrid, so nothing is claimed about the hybrid. Doc: `docs/frameworks/PQC_READINESS.md` v1.2.

### Added — PQC Readiness: Windows and Cisco IOS / IOS-XE collectors

- PQC Readiness: the tasks that run on the controller (report directory, input file, the OPA query, the report) now set `become: false`. The seeded job template enables privilege escalation for the Linux collector, and the execution environment has no `sudo`, so the job failed at "Ensure report directory exists". Found on the first AAP run of these collectors.
- "AAC - PQC Readiness Assessment" now reads Linux hosts, Windows hosts and Cisco IOS / IOS-XE devices, choosing the collector from the inventory (`ansible_network_os: cisco.ios.ios`, otherwise `ansible_os_family`). Windows (`ansible/tasks/collect_pqc_windows_facts.yml`, `ansible.windows.win_powershell`, read-only): Schannel cipher suites, ECC curves and protocol versions, the certificates in `Cert:\LocalMachine\My`, the RDP and WinRM HTTPS listener certificates, OpenSSH for Windows. IOS (`ansible/tasks/collect_pqc_ios_facts.yml`, `cisco.ios.ios_command`, show commands only): SSH algorithm lists, key pairs, IKEv2 proposals, IKEv1 policies, IPsec transform sets, PKI certificates, the HTTPS server. Device text is parsed on the controller by the new `aac.pqc` collection (`aac.pqc.pqc_collector_lines`), which renames to the policy's spellings (IKE group numbers by the IANA registry, size-first AES names, HMAC names) and never classifies; other network operating systems are added there as sibling parsers. **Not run against a real Windows host or Cisco device: the parsers are tested against documentation-derived fixtures** (`tests/pqc_mapper/test_pqc_collectors.py`, through the mapper and the policy). Doc: `docs/frameworks/PQC_READINESS.md` v1.1.
- `aac-compliance-ee` gains `cisco.ios`, `ansible.netcommon` and `ansible-pylibssh`. An image built before this change must be rebuilt before an IOS device can be read.

### Added — PQC Readiness for any endpoint that answers TLS or SSH (no login)

- **`pqc_platform: endpoint`.** A fourth collector, `ansible/tasks/collect_pqc_endpoint_facts.yml`, reads a target from the outside: TLS and STARTTLS handshakes (negotiated group, whether the ML-KEM hybrid is negotiated when offered, cipher suite, TLS 1.3, served certificate), the algorithm lists an SSH server sends before authentication, and its host keys. It runs in the execution environment against the inventory host, with no login and no credential, so it is designed for technologies that have no collector of their own (appliances, mainframes, load balancers, SaaS endpoints); it has been tested only against RHEL containers so far. Set `pqc_endpoint_tls_ports` (default `[443]`; `"25/smtp"` for STARTTLS) and `pqc_endpoint_ssh_port` (default none) per host or group.
- The lines, the mapper and the policy are the ones every other platform uses; the TLS probe function is shared with the Linux collector. When no listed port accepts a connection the run is refused, never stored as a clean result.
- `aac-compliance-ee` lists `openssl` and `openssh-clients`. Offering the ML-KEM hybrid needs OpenSSL 3.5 or later in the execution environment; the version used is recorded with the result.
- Run in RHEL 9.8 containers over a container network (TLS 1.2, TLS 1.3, STARTTLS SMTP, OpenSSH): 44 inventory rows, 22 quantum-vulnerable, none unrecognised. Not yet run against an appliance or as an AAP job.

### Added — PQC Readiness on Linux: sshd lists, authorised keys, NSS databases, key stores, TLS cipher suites, listener discovery, served certificates

- **sshd.** The Linux collector now reads sshd's effective `ciphers`, `macs` and `hostkeyalgorithms` lists (the same `sshd -T` call that gives the key exchange). Until now a Linux assessment sent no `symmetric` row at all, so the policy's symmetric and hash checks had nothing to read on Linux. The rows are filed as the Windows collector files them (`<host>:ssh:encryption`, `<host>:ssh:mac`, `<host>:ssh:hostkey_algorithms`).
- **TLS cipher suite.** The suite each TLS listener negotiates is read, and its cipher and hash go on the listener's own asset (`<host>:tls:<port>`). A listener that negotiates RSA key transport (a suite with no key-exchange part, below TLS 1.3) is now reported as `RSA` key establishment; it was reported as an unrecognised algorithm named `unknown`.
- **Listener discovery.** The collector no longer relies on `pqc_tls_probe_ports` alone. Every other listening TCP port is offered one TLS handshake (at most 40 ports, 4 seconds each) and the ones that answer are read like a listed port. A port that does not answer TLS produces no row; a service that does not speak TLS sees one connection it cannot parse and may log it. `pqc_tls_discover_listeners: false` turns discovery off. What discovery did is stored in `system_info.collector_info.tls_discovery`.
- **Bound addresses.** A listener bound to one address and not to loopback is now probed on that address. Before, every probe went to 127.0.0.1, so such a listed port was reported as `unknown`.
- **Served certificate.** The certificate each TLS listener serves (without SNI) is read and filed on the listener's asset: its key as a `signature` row and its signature hash as a `hashing` row. Before, only certificate files in `/etc/pki/tls/certs` and `pqc_extra_cert_dirs` were read, whatever the listener actually served.
- **Authorised SSH keys.** The keys that can log in are read from each user's `authorized_keys` file (the paths sshd's `AuthorizedKeysFile` names): one row per distinct key type and size in a file. Only type and size leave the host.
- **NSS databases.** Every certificate in `/etc/pki/nssdb`, `/etc/ipsec.d`, `/var/lib/ipsec/nss`, `/etc/httpd/alias`, `/etc/ipa/nssdb`, `/etc/dirsrv/slapd-*` and `pqc_extra_nss_db_dirs` is read with `certutil`. A database that holds objects on a host without `certutil` (package `nss-tools`) is reported as not read.
- **Java and PKCS#12 key stores.** Stores under `pqc_keystore_dirs` (default `/etc /opt /srv /usr/local`) are read for every certificate that can be read without the store password: a JKS store lists without it, a PKCS#12 store usually does not. A store that cannot be read is recorded as a `not_read` note in the stored evidence. By default no password is sent to a host.
- **Key store passwords from the vault (optional).** Set `pqc_keystore_passwords` in vault-encrypted host or group variables (a dict of store path, or `*` for any store, to its password) and a store that does not list without a password is opened with it; PKCS#12 stores in the legacy RC2/3DES format are read too. The collector first reads every store without a password; a host is then sent only the passwords of the stores that stayed closed on it, on the standard input of a second `no_log` task, never in the environment or on a command line. A password that does not open its store leaves a `not_read` note that says so.
- **Counts change on every Linux host.** Run in RHEL 9.8 and RHEL 10.3 containers with sshd, authorised keys, an NSS database, four key stores and four TLS listeners: inventory rows 17 → 77 and 20 → 76, quantum-vulnerable rows 15 → 46 and 14 → 42. Expect new findings from stock sshd settings: `hmac-sha1` in the MAC list (NIST IR 8547 Table 8) and `chacha20-poly1305` / `umac-128` as not NIST-approved. To clear the host-key algorithm rows by plan, add `<host>:ssh:hostkey_algorithms` to `pqc_migration_planned_assets`; a served certificate is planned by its listener asset, `<host>:tls:<port>`.
- The collector's time limit is 330 seconds (was 150) to leave room for discovery. The Linux collector's lines now pass through `aac.pqc.pqc_collector_lines('linux')` on the controller, as the Windows and Cisco lines do; every line other than the two renamed kinds is copied unchanged. Tested on the captured output (`tests/pqc_mapper/captured/`) and with `ansible-playbook` against containers; the Linux collector has since run as an AAP job against a managed host (the key-store password path has not).

### Changed — PQC Readiness: the profile is required; TLS 1.3 support is a fact

- **The job now fails at the start unless the profile is stated.** The policy requires `input.pqc.profile` (`general`, `federal` or `nss`) and reports an absent one as a finding. The seeded survey asks for `pqc_profile` with no default; it may instead be `pqc_attestations.profile`. Re-run "AAC - Seed PQC Readiness Template" to get the survey question; a schedule or workflow that launches the template must pass `pqc_profile`.
- New attestation `pqc_attestations.federal.tls_1_3_supported` (OMB M-26-15 section 4), in `pqc_attestations.yml.example`. Where a collector measures an endpoint without TLS 1.3 (Linux `openssl s_client -tls1_3` on the probed ports, Windows Schannel, the IOS HTTPS server) the fact is false for that target whatever was attested; a measured "supported" is recorded in `system_info.tls_1_3_measured` and does not replace the attestation.
- The play no longer runs with `become` at play level (only the Linux collector task does) and gathers a minimal fact subset per platform; the report timestamp comes from the controller.
- These changes take effect with a policy library that has the required-profile contract (rego library `fix/pqc-readiness` and later). The `policies/` pin is not moved by this change.

### Changed — policy library pinned to `60e7cc9f` (from `98c3291f`, 57 library commits)

**Results change with this pin. Read this before you update.** The collector changes this pin needs are in the same change: numeric limits sent as numbers and reports read by their own counts (the entries below), and the PQC collector change.

- **Missing or malformed evidence no longer passes.** Across the library only a boolean `true` passes a yes/no fact, a numeric limit is accepted only as a number, and a fact that was not collected is reported as "evidence missing". A control that passed for one of those reasons now fails with a message naming the fact. A rise in findings after this pin is the corrected result.
- **Control totals are restated for 31 of the 107 catalog keys**, because a total is now a property of the standard and not of the input. Larger: NIST SP 800-53 266 → 546, DISA STIG RHEL 9 104 → 445 (the full V2 rule set), SOC 2 28 → 61, TISAX 51 → 77, and the CIS Linux and Windows benchmarks (CIS RHEL 9 263 → 352 when no profile is sent; with `level1_server` it is still 263). Smaller: NERC CIP 33 → 14 (one per standard, CIP-002 to CIP-015), IEC 62443 100 → 55, DORA 399 → 300, ISO/IEC 27701 134 → 108, SOX 35 → 31. Percentages stored after this pin are against the new totals, so compare trends across the pin with care. The full table is `docs/reference/FRAMEWORK_COVERAGE.md`.
- **CIS benchmarks need a profile.** A CIS Linux assessment with no `profile` evaluates every recommendation and reports "PROFILE NOT SELECTED". The playbooks send it from `cis_rhel9_profile` and its siblings; check the variable is set for your hosts.
- **DISA STIG RHEL 9 evaluates all 445 rules.** The Linux STIG collector does not yet send every fact those rules read, so expect "evidence missing" findings there until the collector work is complete.
- **PQC Readiness module v1.1**: deadlines on the assessment date, row context, measured TLS evidence. Under the federal and nss profiles set `pqc_system_criticality` for your hosts.
- **New in the library**: SWIFT CSCF v2026, ISO/IEC 27018:2025, ISO/IEC 27701:2025, Spain ENS, GovRAMP, TX-RAMP, OWASP ASVS 5.0.0, ISO/IEC 27017:2026. They are not yet catalog keys in this repository.
- Measured on the repository's fixtures at both pins: CIS RHEL 9 with `level1_server` 234 of 263 pass at both; Oracle Database 19c STIG 43 of 96 pass at both; the PQC fixture goes from 18 controls and 11 violations (module v1.0) to 22 and 13 (v1.1).

### Added — PQC collector sends row context, the assessment date and host evidence (policy module v1.1)

- `collect_pqc_crypto_facts.yml`: the TLS probe reads the key-exchange group and not the key type (OpenSSL 3.5 prints "Peer Temp Key"), and each TLS listener gets a second probe that offers only `X25519MLKEM768`; the `tls` line carries the result (`negotiated`, `refused` or `no`).
- `pqc_build_opa_input.yml`: every inventory row carries `protocol`; TLS rows carry `client_offered_pqc`; rows carry `criticality`, `system` and `data_lifetime_years` when the site declares `pqc_system_criticality`, `pqc_system_id` and `pqc_data_lifetime_years`; the input carries `assessment_date` and, on hosts with a system-wide cryptographic policy, `host.crypto_policy`, `host.pqc_capable` and `host.openssl_version`.
- `pqc_attestations.yml.example`: `federal.tls_1_3_supported` added, the system context variables documented, and the note that an absent profile means "general" removed (the profile is required).
- Additive: a library pinned before module v1.1 ignores the new fields.
### Fixed — CIS Ubuntu 22.04 and Amazon Linux 2023 assessments report on the host

- Both playbooks ran their own small collectors, whose field names the rebuilt library modules do not read, so almost every control was stored as failed for lack of evidence. They now follow the CIS RHEL 9 assessment: the shared collector, the shared mapper, the gated `main/compliance_report`, with the profile, coverage and unassessed sections stored with the row. New survey variables `cis_ubuntu_22_04_profile` / `cis_ubuntu_22_04_attestations` and `cis_amazon_linux_2023_profile` / `cis_amazon_linux_2023_attestations`, validated by the new shared `ansible/tasks/cis_linux_profile_attest.yml`.
- The shared collector gains a Debian-family block (`deb_raw`: dpkg package states, unit states, running and persisted sysctl, the PAM common files, account and group rows without password or comment fields, banners, ufw, AppArmor, AIDE, limits, apport, cron directory modes) and the mapper a section that is emitted only from that block. RPM hosts receive what they received before (the RHEL 9 test fixture renders byte for byte the same).
- Both playbooks follow the fail-closed rules of the CIS RHEL 9 one: a report that does not state `total_controls`, `passed_controls`, `failed_controls` as numbers and `compliant` as a boolean is refused, the policy's own verdict is passed to `aac_store_results` (`aac_result_compliant`), no row is stored without the policy fingerprint (`aac_result_require_policy_sha`, `resolve_evidence_provenance.yml`), and the OPA input and the report are written `0600`. The deprecated `cis.amazon_linux_2023` package (`/violations`, `/compliance_summary`) is no longer queried.
- Measured on live hosts: Ubuntu 22.04 from 0 to 140 of 246 controls passed, with 1 control still lacking evidence (was every control); Amazon Linux 2023 from 13 to 102 of 179, with 5 lacking evidence (was 145). CIS RHEL 9 is unchanged at 151 of 263. Expect the stored Ubuntu and Amazon Linux percentages to rise.

### Added — AAC - Assert Fresh Results: fail when an expected framework or host is stale

- `ansible/playbooks/aac_assert_fresh_results.yml` checks each framework in `aac_freshness_frameworks` (optionally per host) and each host in `aac_freshness_fact_hosts` against its own age limit and fails the job when one is stale or has never produced a row. The daily health check only warns when nothing at all ran in 24 hours, so one busy framework hid another that had stopped. Read-only; nothing declared is a failure.

### Fixed — found by running main nightly against a live AAP

- **CIS Ubuntu 22.04 assessment passed green and stored nothing.** The playbook queried `cis_ubuntu_22_04/compliance_assessment`, which the rebuilt (v3.0.0) library module no longer has, took the empty answer as "policy not deployed" and ended successfully. It now queries `cis_ubuntu_22_04/main/compliance_report`, reads the flat report, records the benchmark version the policy reports, and fails when OPA returns no report. The Amazon Linux 2023 assessment fails the same way instead of printing a notice.
- **Policy loader ran out of memory** (job pod killed, exit 137) on the full library: every registered result carried the whole file listing of its framework directory. It now loops over one small record per file; the job output is readable again.
- **First policy load after an upgrade failed when the library had renamed files.** The old copy was still loaded under its old id, OPA refused the new file ("package annotation redeclared"), and the old copy was pruned only afterwards, so the framework stayed empty until the loader was run a second time. Files that failed are now retried after the prune.

### Fixed — stored results: the policy's own counts, the IEC 62443 report, stored-facts profiles

- **Generic framework store.** `generic_framework_assessment.yml` derived `passed`, `failed` and the percentage from the number of findings (`total_controls - violation_count`). The library fixes `total_controls` as a property of the standard and counts distinct failed controls, so a report with more findings than controls stored a negative passed count and percentage (306 findings over 55 controls: passed -251, percentage -456.4). It now stores the report's own `total_controls`, `passed_controls` and `failed_controls`, fails the job naming the framework and the missing field when the report does not state them, stores a null `compliance_percentage` as NULL (never 0), and gives a report with no percentage key the share of its applicable controls it says passed. The finding count stays the finding count (`violation_count`, `violations`).
- **IEC 62443.** `iec_62443_assessment.yml` posted to the root package and read keys that package does not define, so every run stored "0 violations, score 0". It now resolves the endpoint through `opa_framework_map` and queries `iec_62443/main/compliance_report`, reads the real fields and fails when `total_controls` is absent.
- **Stored facts.** `evaluate_stored_facts.yml`: the Ubuntu 22.04 and Amazon Linux 2023 rows now carry a profile (`cis_linux_profile`, default `level1_server`, checked against that benchmark's own policy files, plus `cis_linux_attestations`); the percentage and counts are the report's own, a null percentage is NULL and a report without counts is not stored; the CIS Windows Server 2022 row is skipped with a message instead of being fed the Linux-shaped input (use the Windows assessment playbook).
- The generic playbook header states that `assessment_input` is posted as OPA's `input` unchanged (SOX facts sit under `sox`).
- `tests/test_collector_consumers.py` keeps the three consumers on the report's counts.

### Fixed — STIG Linux and Oracle Database 19c collectors: numbers as numbers, audit rules from their own sources

- **Numeric limits reach the policy as numbers.** The library now accepts a numeric limit only as a JSON number. `stig_linux_build_opa_input.yml` sent every `auditd_config.*` and `ssh_config.*` value as text, so RHEL-09-255095, RHEL-09-255100 and RHEL-09-653095 reported "evidence invalid" on every host; `oracle_db_build_opa_input.yml` sent the `dba_profiles` limits and `max_idle_time` as text (five more Open on the 19c fixture, 43 of 96 became 38). A value that is only digits is now sent as a number; words (`UNLIMITED`, `DEFAULT`, `email`), paths and values with a unit stay text and no key is dropped. `auditd_config.space_left` and `admin_space_left` stay text on purpose (the policy needs the `%`).
- **STIG audit rules from their two sources.** `audit_rules` is now the loaded rules (`auditctl -l`, `auditd_active_rules_raw`) and the new `audit_rules_d` the uncommented lines of `/etc/audit/rules.d` (`auditd_ondisk_rules_raw`), each only when its block is complete. The one-text `auditd_rules_raw` (`auditctl -l || cat rules.d/*`) is no longer read, because the running list could silently be the on-disk file. `audit_rules_file` (`/etc/audit/audit.rules`) is not collected yet.
- `tests/stig_mapper/test_mapper_typing.py` and `fixture_linux_min.json` keep the types and sources true.
### Added — waivers carry a mitigation and can be held to site rules

- Waiver entries may carry `mitigation` and `evidence_ref`. New `waiver_settings` in `ansible/vars/waivers.yml` (`required_fields`, `max_ttl_days`, `expiring_within_days`) is loaded by "AAC - Load OPA Policies" with the entries. A waiver that matches a finding but breaks a rule is refused: the finding stays a violation and the stored row lists it in `metadata.waivers_refused`. Waivers close to expiry are listed in `metadata.waivers_expiring_soon`. Reference: `docs/operations/WAIVERS.md`. The rules take effect with a policy library that includes them (rego library after 2026-11-19); the shipped default applies none.
- The loader reads the waiver file under its own name, so entries and settings can each come from the file, the inventory or extra vars.

### Fixed — a waived result leaked into the next result for the same host

- `aac_store_results` kept the waiver outcome of an earlier call. When one result had a waived finding, the next result stored for the same host in the same play (another framework, or the stored-facts loop) was written with the first result's violations and metadata, and a later result with no violations failed the play. The outcome is now cleared on every call.
### Added — weekly update, request forms, reporting guide with examples, feature table

- **Weekly update.** `scripts/weekly_update.py` writes `docs/updates/<date>.md` from the pull requests merged in the window (New, Fixed, Policy library, Install and documentation, Maintenance; breaking changes first under "Needs action when you update"; dependency updates counted) and, with `--email`, the same text as an HTML note for sending by e-mail. `docs/updates/README.md` indexes the updates and says how to receive them. First update: 2026-11-24.
- **Requests.** Issue forms for a feature, a change, a report and a problem (`.github/ISSUE_TEMPLATE/`); the chooser sends vulnerability reports to the private advisory form. `CONTRIBUTING.md` points to both.
- **Reporting guide v2.0** (`docs/operations/COMPLIANCE_REPORTING.md`): rewritten around the report job templates the repository ships, starting with the data a report needs and how to check it is there; the stale banner is removed. The old quick start built on `scripts/compliance_reporter.py --sample-data` is dropped: that script never read the evidence store. `examples/reports/` holds outputs of the findings workbook, the M365 findings report and the findings layer (extract, risk, mitigation, closure), generated by the repository's scripts from synthetic input, with the command for each. `.gitignore` no longer hides `examples/reports/`.
- **README.** Adds a "What AAC does" table (capability, what AAC does, where to look). "What AAC Analyzes" becomes "What AAC collects from, and how": every target keeps its row and now says how its facts are gathered (connection and module), and whether the collector is in this repository, is a vendor Ansible collection, or uses Ansible built-in modules. Corrected cells: `ansible.netcommon`, SNMP, NETCONF and `community.okd` are not used in the tree; NX-OS, F5, NetApp, MariaDB and MongoDB have no policy in the pinned library. Framework count is read from the catalog ("100+"), not quoted as "55+".
### Changed — `aac.host_facts` role docs describe the fact gathered, not the benchmark wording

- The role READMEs, `defaults/main.yml` and task comments under `collections/ansible_collections/aac/host_facts/roles/` carried CIS recommendation titles verbatim. They now keep the recommendation number and say in our own words what the role reads (file, directive, command or service state). No task, default value or fact changed.

### Changed — README states what is on by default for drift detection, rollback and CAA signing

- The comparison tables, the Golden Image demo row and the CAA roadmap line now say that event-driven drift detection and automated rollback run once the operator enables the EDA rulebook activation under their change control (the routing policy can hold or route to approval, and a rollback pause switch exists), and that `aac_caa_enabled` defaults to false and is set to true in eight playbooks (the README said five). The policy-file count (1,065 at the pin) was re-measured and is unchanged.

### Fixed — the fact-to-verdict path fails closed (review of the Linux and PQC path)

Thirteen review findings. Several change what an operator sees; those are listed first.

- **Stored `compliant` is the policy's verdict.** `aac_store_results` now reads `aac_result_compliant` (documented, never read before) and stores `compliant: true` only when that verdict is true AND `failed_controls` is 0 AND no violation is left active. It never raises a verdict. The CIS RHEL 9, STIG Linux, STIG Oracle Database 19c and PQC playbooks pass OPA's own `compliant`. Before, the flag was `failed_controls == 0` computed in the role, so a report the policy called not compliant (an unassessed section, missing evidence) could be stored compliant. Rows that were stored compliant on counts alone will now read not compliant.
- **Waivers no longer change the counts or the verdict.** The role subtracted the number of waived findings from `failed_controls` (a count of controls) and then set compliant from the result, so a control with three findings, two of them waived, could be stored as passed, at 100 %. A waiver now moves its finding from `violations` to `metadata.waivers_applied` and nothing else; counts, percentage and `compliant` stay the report's own, and `metadata.waived_count` is shown beside them. A waiver never turns a false verdict into true. The Certifiable Audit Artifact carries the same status as the row and the waiver record (`result.waivers`: applied, active, refused, expired). `docs/operations/WAIVERS.md` updated.
- **No policy fingerprint, no row** for the playbooks that resolve provenance: with `aac_result_require_policy_sha: true` (CIS RHEL 9, STIG Linux, STIG Oracle 19c, PQC) the role fails instead of storing an empty `policy_sha`. The role default is off; the other callers do not resolve provenance yet. `cis_rhel9_assessment.yml` now includes `resolve_evidence_provenance.yml`, and its two lookups run on the controller (`delegate_to: localhost`): from a `hosts: all` play they ran on the managed host, which usually cannot reach OPA, so the fingerprint came out empty.
- **STIG Linux: missing evidence is Open, not a pass.** Where the passing answer is "nothing found" (unowned files, empty-password accounts, duplicate ids, wireless and promiscuous interfaces, unsigned packages, expired anchors, repositories, mounts, the `..._ok` booleans, SELinux type), `stig_linux_build_opa_input.yml` sent an empty list or `true` when the collector task had timed out or failed. The key is now sent only when the collector showed the source was read (section header, new `<name>_read:yes` sentinels in `collect_linux_stig_facts.yml`, the shared collector's completed-sweep flag). A host that returns nothing passes 0 controls in all four Linux STIG modules (it passed 5 to 8). Hosts where a sweep times out will show those controls Open with "evidence missing".
- **PQC: a partial inventory is not evaluated.** The inventory is complete only when the collector ended in `end:ok` (once, last), nothing was truncated and every required section was read (`pqc_required_sections`, default: certificates, SSH host keys, sshd key exchange, TLS listeners). A missing `find`, `ssh-keygen`, `sshd` or `ss`, the 200-certificate cap, an `sshd -T` with no key exchange, an unreadable host key or a listening TLS port whose group cannot be read now fail the job for that host; nothing is stored. A listener whose handshake fails is `tls_unprobed|<port>`, no longer a row with the algorithm `unknown`. The policy cannot be told that one asset class is missing, which is why the whole inventory is withheld.
- **"AAC - Evaluate Stored Facts"** (`evaluate_stored_facts.yml`): the job fails when any host+policy combination was not evaluated and stored (it ended green with a debug line); the combinations that were evaluated are still stored. `target_policy` no longer evaluates the named policy against hosts of another operating system, and a run that matches no host fails. A remediation item is set `resolved` only by a complete assessment (verdict true, no failed control, coverage 100, no section unassessed); "no violation" from an incomplete one is `needs_reassessment` (`in_progress` and `accepted_risk` stay).
- **Stored facts are keyed on the inventory name** (`collect_all_facts.yml`, and the legacy insert in `aac_gather_facts.yml`), not on the host-reported `ansible_hostname`; the reported name stays in the snapshot (`facts.ansible_facts.hostname`). A host whose inventory name differs from its reported short name starts a new series in `compliance_facts` and `remediation_status` under the inventory name; earlier snapshots and baselines stay under the old one.
- **Report files are private.** The CIS, STIG and PQC assessment playbooks write the OPA input and the report `0600` in a `0700` directory (they were written with default permissions in a `0755` directory). An existing report directory is changed to `0700` on the next run.
- The CIS RHEL 9, STIG and PQC playbooks refuse a report that does not state its counts as numbers and `compliant` as a boolean, instead of defaulting them to 0 and false. The CIS Linux mapper treats a world-writable list with no count as an incomplete sweep.
- Tests: `tests/test_store_results_verdict.py` (the role's computation, database and OPA replaced), `tests/test_fact_to_verdict_playbooks.py`, `tests/stig_mapper/test_mapper_missing_evidence.py`, `tests/pqc_mapper/test_partial_collection.py`, `tests/cis_mapper/test_no_evidence.py`; `tests/stig_mapper/check_no_pass_without_evidence.py` runs the empty-evidence check against the policies (needs `opa`).
### Fixed — installer passwords never travel on a command line; no default database password in the demo check

- `scripts/install.sh` forwarded the AAP, database and reader passwords to `configure_aap.sh` and `install_postgres.sh` as arguments, where they were visible in the process list. They now go to the child in its environment (`AAC_AAP_PASSWORD`, `AAC_PG_PASSWORD`, `AAC_READER_PASSWORD`). The three variables are also the preferred way to give the passwords to `install.sh` itself; the `--aap-password`, `--pg-password` and `--reader-password` flags still work, and the usage examples no longer show them.
- `install_postgres.sh` reads `AAC_PG_PASSWORD` and `AAC_READER_PASSWORD`. It used to reset `READER_PASSWORD` to empty at start, so the "export READER_PASSWORD" hint in its own error message could not work.
- `fresh_install_05_install_aac.yml` passes the vaulted database password to `install.sh` in the environment, not as `--pg-password`.
- `scripts/check_rhpds_demo.sh` fell back to a database password assembled from string pieces at runtime when `--pg-password` was not given. There is no default now: without `--pg-password` or `AAC_PG_PASSWORD` the database checks fail as "not run".
- `tests/test_installer_passwords_not_on_argv.py` keeps these true.
- `.github/dependabot.yml`: the weekly Python group no longer filters on update type, so range (`>=`) requirements join the one grouped pull request (ten separate ones arrived on 2026-11-30). `.github/CODEOWNERS`: the rule for `/demos/`, a directory that no longer exists, is removed.

### Added — check mode for the playbooks that change managed hosts

- `--check` is supported for `apply_remediation.yml`, `crypto_miner_detection_remediation.yml`, `remediate_ocp_nerc_cip.yml` and the five Windows Server 2022 hardening playbooks; `docs/reference/CHECK_MODE.md` says what each previews and what it cannot. Assessment playbooks are out of scope.
- **Fixed: a check-mode run of the crypto miner playbook reported every host clean.** The detection commands were skipped under `--check`, so the summary was built from nothing. They now run (they are read-only), removals are previewed, and the play ends failed when a miner is found.
- `apply_remediation.yml` with `dry_run=false` under `--check` now previews the generated tasks against the host and writes no audit record; before, it failed on a missing task file.
- The Windows hardening playbooks say under `--check` how many command tasks cannot be previewed, and no longer print "hardening complete".
- `tests/test_check_mode_support.py` keeps the list and the task markings true.

### Added — CIS M365 v7: opt-in shape capture (`m365_shape_capture`)

- `m365_shape_capture: true` (default `false`) makes the `m365_assessment` role record, after collection, the shape of every collected fact and nothing else: JSON types, list lengths, field-name unions and field types, and distinct values only for an allowlist of closed configuration enums, booleans and numeric settings (`aac.m365.m365_fact_shape`). Names, addresses, domains, ids, mailbox data and free text are never recorded. Output: `<m365_shape_capture_dir>/m365_fact_shape_<UTC>.json`, the job artifact `m365_fact_shape` (`set_stats`) and the job output. One real run with it on settles the collector shapes that could not be confirmed without a tenant (enum serialisation, `AllowedDomains`, `RecipientTags`, `AssignedRoles`, `SetSCL`, `transferMethods`, Graph beta fields).

### Fixed — CIS M365 v7 collector: single-row results, stored counts, field names, published DNS, attestations

- **Single-row PowerShell results no longer pass.** `ConvertTo-Json` turned a cmdlet that returned one row into a bare object, and the policy, iterating it, passed: with only the Default policy present (the usual tenant) 2.1.1-2.1.4, 2.1.6, 2.1.7, 2.1.11-2.1.15, 1.3.3, 6.2.1-6.2.3, 6.3.1, 6.3.2 and 6.5.3 could not fail. Every query in `aac.m365` now declares its shape (`pwsh.py`): collections are always lists (zero rows `[]`, so a tenant with no audit-bypass mailbox now passes 6.1.3 instead of reporting it unavailable), organisation-level settings are always one object, and anything else is recorded unavailable. Output is written with `-EnumsAsStrings`, and JSON that would be truncated at the depth limit is "evidence missing" instead of evidence.
- **Stored counts.** `passed_controls` used to be controls_evaluated minus the ids named in violations, so every control blocked by a missing fact was stored as passed (129 "passed" for a tenant where nothing was collected). Counts now come from the new `aac.m365.m365_result_counts` filter: the policy's per-control `control_results` when the report carries it, otherwise its messages, and a control that was not evaluated is never a pass (`metadata.not_evaluated_count`, `metadata.count_basis`). The attestation row now counts attested controls as passed. Expect lower `passed_controls` and `compliance_percentage` for M365 rows.
- **Facts the corrected policy reads.** The Defender collector adds `dkim_signing_configs` (`Get-DkimSigningConfig`: 2.1.9 needs signing enabled per domain, not only the published selector records) and `atp_protection_rules` (`Get-ATPProtectionPolicyRule`: 2.4.2 needs the strict preset enabled in both protection stacks), and `eop_protection_rules` carries `RecipientDomainIs`. The Exchange collector adds `PersonalAccountCalendarsEnabled` to the OWA policies (6.3.2). The shape capture does not record recipient domains.
- **Field fixes from Microsoft's documentation:** 2.1.11 reads `FileTypes` (published also as `FileTypeFilter`, which the policy reads); 8.5.8 selects `AllowExternalNonTrustedMeetingChat`; 5.2.3.1/5.2.3.5/5.2.3.7/5.2.3.10 match the PascalCase authentication-method ids Graph returns; 5.1.4.1/5.1.4.4 read the `allowedToJoin` / `registeringUsers` membership type and 5.1.4.5 reads `localAdminPassword.isEnabled` from the device registration policy; `PersonalAccountsEnabled` is collected for 6.3.2.
- **2.1.8-2.1.10 read published DNS**, not the records Microsoft says a domain should publish (which always contained SPF). Needs `dnspython` in the execution environment; without it each customer domain is "evidence missing: DNS lookup not available". New module option `dns_timeout` on `m365_exchange_facts`.
- **Attestations:** new role variable `m365_attestations` (`[{control_id, observed, attested_by, attested_on, evidence_ref}]`, as `cis_windows_attestations`) reaches the policy as `input.attestations`; ids are checked against the policy's own ledger after evaluation.
- Unavailable reasons from the Exchange and Teams collectors now name every control they block (`(blocks …)`).
### Fixed — CIS RHEL 9: audit rules from their two sources, profile and attestations, large world-writable sweeps

- **Audit rules (CIS 6.2.3.x).** The collector read `auditctl -l || cat /etc/audit/rules.d/*.rules` as one text and the mapper put it into both `auditd.rules` (on disk) and `auditd.active_rules` (running), so the policy's "in both" test compared one source with itself: a rule loaded by hand and lost at reboot passed, and 6.2.3.34 / 6.2.3.35 (`-c`, `-e 2`) failed on correctly configured hosts because `auditctl -l` never prints those lines. `ansible/tasks/collect_linux_compliance_facts.yml` now collects the running rules (`auditctl -l`, plus `auditctl -s` enabled / failure) and the on-disk rules (`/etc/audit/rules.d/*.rules` in augenrules order) as two tagged blocks; the mapper fills each field only from its own block. "No rules" is an empty running list; a missing or failing `auditctl` or an unreadable rules file is not collected (evidence missing), never an empty list. `/etc/audit/audit.rules` is not read (augenrules builds it from rules.d; 6.2.3.36 compares the two). Stored rows collected before this change carry only the one-text `auditd_rules_raw` and now report 6.2.3.1-6.2.3.35 as evidence missing until the host is collected again; `auditd_rules_raw` itself is still collected for the STIG mapper and drift detection.
- **Profile and attestations.** New survey / extra variables `cis_rhel9_profile` (`level1_server` default, `level2_server`, `level1_workstation`, `level2_workstation`) and `cis_rhel9_attestations` (`{<name>: true}` or `{<name>: {attested: true, attested_by, attested_on, evidence_ref}}`, or a survey textarea holding that YAML / JSON) for "CIS RHEL 9 Assessment" (`cis_rhel9_assessment.yml`) and "AAC - Evaluate Stored Facts" (`evaluate_stored_facts.yml`, applied to the two CIS RHEL 9 registry entries only; `seed_phase2_templates.yml` adds both as survey questions to that template, so re-run the seeder). The assessment playbook validates them before collecting any fact. `ansible/tasks/cis_rhel9_profile_attest.yml` reads the allowed profiles and attestation names from the policy files and fails the play on an unknown profile, an unknown attestation name or a non-boolean value. Before, every run was Level 1 Server and every Manual recommendation failed as not attested. The stored metadata records the profile and the attested names; the CAA input carries the attestation records.
- **World-writable files (CIS 7.1.11).** A host with more than 100 world-writable files, or whose sweep timed out, reported 7.1.11 as evidence missing. The filesystem sweep now also lists world-writable files on every local filesystem (the old sweep covered `/` only); more than 100 is a failure with the true count and a 100-path sample, and a sweep that timed out or failed is not collected (`truncated: true`, with the paths found so far kept as evidence). The mapper also no longer fails to render a stored row without `world_writable_files`.
- `tests/cis_mapper` covers all three (fixture with differing audit sources, "No rules", failing `auditctl`, augenrules order, 250 world-writable files, timeouts, profile and attestation validation).

### Fixed — `winrm_eventlog` event source: quiet polls, hung calls and restarts no longer break the Windows drift watcher

- A poll that found no matching events was logged as a failed WinRM call: PowerShell exits 1 when the suppressed `Get-WinEvent` error is the last statement. The script now always exits 0 and prints PowerShell errors as `<<<PS_ERROR>>>` lines, which the plugin logs (except the routine "No events were found").
- The WinRM session has `operation_timeout_sec=15` / `read_timeout_sec=30`; without them one hung call stalled the poll loop silently for minutes and nothing fired until the activation was restarted.
- The first poll of each log only primes the RecordId bookmark. Every activation (re)start used to replay up to `max_events` historical events per log and launch the enforcement workflow once per replayed event. Both copies (`collections/ansible_collections/lab/eda` 1.0.1 and `extensions/eda`) carry the change; the Windows Event Log decision environment picks it up on its next build.

### Fixed — facts-collection seeder attaches the Compliance DB credential to "AAC - Store Sidecar Dataset"

- `seed_facts_collection_template.yml` created the Sidecar template with the Vault credential only, so on installs that keep secrets in credentials the nightly sidecar job failed with `'compliance_db_password' is undefined`. The seeder now looks up "AAC Compliance DB Password" (`aap_db_credential_name`) and attaches it on every run, so templates seeded earlier are fixed by re-running it.

### Changed — public-cut tree sweep (2026-10-23)

- Lab addresses leave the tree: the install-config hygiene gate, the security scan and
  `scripts/validate_rego_library.py` read them from the `LAB_ADDRESSES` Actions secret
  (comma-separated) instead of naming them; `.github/security-denylist.txt` no longer lists them.
- Lab hostname defaults in `seed_inventory_groups.yml` (`seed_rhel9_hosts`) and
  `seed_mythos_patch_workflow.yml` (`mythos_default_target_host`) are variables with neutral defaults.
- Personal paths removed from two rotation playbooks, `scripts/update_mcp_https.sh`
  (`AAC_PROJECT_PATH`, defaults to the repo) and four documents; three one-time Rego v1
  migration scripts deleted.
- Sales-demos pack comments name the platform, not a person, and no longer describe this
  repository as private; a partner name dropped from a schema comment; install-guide curl
  examples use `$AAP_ADMIN_PASSWORD`.

### Added — OpenShift Local (CRC) evaluation install guide: AAP 2.7 and Automation Orchestrator

- `install/openshift-local/README.md` (v2.0): one RHEL 9 host, OpenShift Local, AAP 2.7 with the Red Hat operator and Automation Orchestrator with its operator and a PostgreSQL for it, from five shipped manifests (`stable-2.7` subscription and a single-node platform CR with Lightspeed off; the Orchestrator subscription, its database with the two Secrets the CR reads, and the `AutomationOrchestrator` CR with the outbound allow list). Covers the hostpath permission fix, admin passwords, the gateway token, entitlement, connecting the Orchestrator to the platform, verification and the three things that break after a CRC restart. AAC itself is deferred to `install/existing-aap/extended/`, with the three values that guide needs from this install. Evaluation tier in `SUPPORT_MATRIX.md`; a row in the install chooser.

### Added — PQC Readiness collector (the policy had no facts; now it has them)

- **"AAC - PQC Readiness Assessment"** (`ansible/playbooks/pqc_readiness_assessment.yml`, seeded by `seed_pqc_readiness_template.yml`) feeds the library's `frameworks/federal/pqc` policy (FIPS 203/204/205, NIST IR 8547, EO 14412 / OMB M-26-15, CNSA 2.0) from real hosts. The collector (`ansible/tasks/collect_pqc_crypto_facts.yml`) reads, read-only, a Linux host's certificate public-key and signature algorithms, SSH host-key types, sshd's effective key-exchange list and the key-exchange group each listening TLS port negotiates, plus the crypto policy, FIPS state and whether OpenSSL offers ML-KEM; the mapper (`ansible/tasks/pqc_build_opa_input.yml`) turns them into the policy's `crypto_inventory` rows with the single-token algorithm spellings it classifies, and adds the site's program attestations from `ansible/vars/pqc_attestations.yml` (example shipped; every boolean false until a named person verifies it). Absent attestations stay absent, so the policy fails closed. Wiring: `pqc: compliance` in `opa_framework_map`, a `pqc` loader key on opa-compliance and a catalog row. `tests/pqc_mapper/` proves the playbook sends what the policy reads (the fixture evaluates 14 controls on the federal profile with 17 inventory rows, 10 quantum-vulnerable, 3 PQC, 9 violations; those counts are from 2026-10-21, and at library commit `98c3291f` the same fixture gives 18 controls and 11 violations) and that a hostile host string is copied, never evaluated. Known limits: Linux only; the TLS probe reads what a local `openssl s_client` negotiates, not every group the listener offers; certificates inside keystores are not read; OpenSSH's `sntrup761x25519` hybrid is quantum-resistant but not a FIPS PQC algorithm and is counted as neither vulnerable nor protected. Doc: `docs/frameworks/PQC_READINESS.md`.

### Changed — CIS pfSense assessment sends the CIS pfSense Firewall v1.1.1 evidence

- `ansible/playbooks/cis_pfsense_assessment.yml` now also sends `syslog`, `hasync` and `openvpn` (passed through when the device config has them), the text of `/etc/ssh/sshd_config` (CIS 1.1) and `/etc/motd` (CIS 1.3) read from the device, and an `attest` object for the seven review-only recommendations plus `ipv6_required` (1.6). Attestations come from the new `pfsense_attest` extra var (a mapping, or a survey textarea holding YAML/JSON); it defaults to empty, so those controls fail as "not attested" until someone signs them off. A section or file that cannot be read is left out so the policy reports evidence missing. The stored policy version now comes from the policy's own `benchmark` field, and the stored metadata records the attestations. The payload is a superset of what the v1.0.0 policy reads, so scores at the current library pin are unchanged. Harness: `tests/pfsense_collector/`. Operator impact: once the library pin carries v1.1.1, set `pfsense_attest` for the controls a person has reviewed.

### Added — CIS Linux collector supplement (RHEL 9 family, Fedora, Ubuntu 22.04, AL2023)

- The shared Linux collector (`ansible/tasks/collect_linux_compliance_facts.yml`) gathers nine new read-only blocks: boot/AIDE/core-dump state, running network kernel parameters with IPv6/wireless/firewall state, local user and group hygiene (names only, no hashes), umask/TMOUT/INACTIVE, package signing keys and repositories, storage encryption (LUKS, crypttab, swap, FIPS), service certificates, `authorized_keys` fingerprints, and file modes for GRUB, banners, cron and audit files. The shared mapper (`ansible/tasks/cis_linux_build_opa_input.yml`) now emits `boot_security`, the network section, `user_group`, `storage_encryption`, `certificates`, `authorized_keys` and the missing `initial_setup`, `cron`, `pam` and `auditd` fields. On the synthetic RHEL 9 fixture, `assessment_coverage_percentage` goes from 79 to 100 and `sections_not_assessed` from 3 sections to none. Facts stored before this change still render, and the new sections stay NOT ASSESSED until the host is collected again. Operator impact: hosts that were scored on partial input will now show real findings in those sections.

### Added — estate continuity (retired vs disappeared vs not responding)

- **"AAC - Estate Continuity Check"** (`ansible/playbooks/estate_continuity_check.yml`, seeded daily at 03:00 UTC by `seed_estate_continuity_schedule.yml`). Accounts for every host the estate is expected to contain: evaluated recently, explained (stopped, retired under a decommission record) or reported (missing, removed without a record, running but in no inventory, unreachable, failing, never targeted, retired but still answering). The decision is the rego library's `estate_continuity.main` policy; the playbook gathers inventory presence, EC2 state, evidence age, the last job outcome, decommission records and AAP host deletions, then stores one evidence row per host. A new `host_registry` table remembers hosts after the inventory and the provider have forgotten them. Decommission records go in `ansible/vars/decisions/estate_continuity.yml`. Docs: `docs/operations/ESTATE_CONTINUITY.md`.

### Added — the findings workbook (generic, decision-aware reporting)

- **`scripts/findings_workbook.py` + "AAC - Compliance Findings Workbook"**
  (`ansible/playbooks/compliance_findings_workbook.yml`): one report for ANY
  framework — Summary, Findings (one row per control × subject with a stable
  finding identity, explainable risk, remediation, owner, decision, delta, age
  and an evidence pointer), Unassessable (split by cause: benchmark manual /
  attestation required / collector not built / facts not collected / not
  evaluated, with who acts), Decisions, Delta (new / fixed / regressed /
  still open vs the previous run) and Passed. Written as `.xlsx` (standard
  library emitter, no new EE package), one CSV per sheet, HTML, Markdown and
  JSON. Column contract published in `docs/operations/FINDINGS_WORKBOOK_CONTRACT.md`
  and pinned by test so it cannot drift from the code.
- **Decisions files** (`ansible/vars/decisions/<framework>.yml`,
  `examples/decisions_example.yml`): owner, remediate / accept / review,
  justification, named approver, expiry and risk override per finding, plus
  default owners by section. Joined to live findings on every run; evidence is
  never edited and the workbook is never hand-edited. Accepted deviations
  export as OPA waiver entries (`--emit-waivers`).
- **CIS M365 assessment now applies security exception waivers** at persist
  time (same OPA `exceptions` decision as `aac_store_results`); waived findings
  are stored in `metadata.waivers_applied`, visible and never hidden, and the
  row's `compliant` / `violation_count` are recomputed from the active set.
  `m365_waivers_enabled` (default true).
- **`seed_report_templates.yml`** registers the report job templates on the
  controller (create-or-update by name, with surveys): Sync Compliance
  Findings, Compliance Findings Workbook, Risk Scoring, Mitigation Guidance,
  Closure Report, M365 CIS Findings Report, M365 CIS Violations Report.

### Changed — `aac.cis_facts` becomes `aac.host_facts` 2.0.0, the one copy of the gatherer roles (reorganisation R2 / extraction plan E0)

- **Collection renamed** `collections/ansible_collections/aac/cis_facts` → `aac/host_facts`; fact
  keys `cis_<area>_facts` → `host_<area>_facts` in all eleven roles and their READMEs; `galaxy.yml`
  2.0.0 with a framework-neutral description. CIS, STIG and NERC CIP all consume the same host
  facts, so the collection is named for the host. Done now because nothing calls it yet: no
  playbook, role or Rego file read the old keys, so the rename has no consumer to break.
- **Two legacy task fixes ported** from the removed `ansible/roles/gather_*` copies: the sticky-bit /
  world-writable analysis in `gather_filesystem_config` and the log-file permission analysis in
  `gather_logging_config`. The collection versions used `&`, `0o007` and `'%04o' | format()` on an
  octal *string*, which Jinja cannot render, so those facts were never collected; the ported logic
  reads the octal digits directly (verified: 1777 sticky, 0777 world-writable, 0660 group-writable).
- The collection README states it is the source of truth. Wiring it in as the gatherer behind
  `aac_facts_collector` is the next extraction step (E2), not this change.

### Changed

- **M365 CSV results export** (`scripts/m365_findings_report.py`): the DETAIL
  section is now one column per field (category, control, status, level,
  assessment, risk, basis, where, action, method, detail) instead of a
  sentence to parse.

### Changed — the demos split (restructure Phase 6)

- **Demo content moved to the [aac-demos](https://github.com/ynotbhatc/aac-demos)
  repository** (which pins this repo as its `product/` submodule at release tags):
  the entire `demos/` tree, the 7 demo EDA rulebooks, the RHPDS provisioning stack
  (10 playbooks + seed script + install guide — RHPDS is demo delivery), the 19
  demo job-template CaC entries, demo customer profiles, the demo bundle
  validator, and the two demo guides. `demo-datacenter` became its own
  repository ([aac-demo-datacenter](https://github.com/ynotbhatc/aac-demo-datacenter)).
- The core/demos boundary gate is now zero-tolerance (job-template path strings
  included); the install-config hygiene gate no longer scans a demos/ root.
- Last unified state is tagged `v2.9.0-pre-split`.

All notable changes to Ansible Automated Compliance (AAC).

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning is [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Two numbering schemes existed before 2.8.0, and this file is the one that
> continues.** This changelog and `CLAUDE.md` tracked a `2.x` lineage (2.0.0 →
> 2.7.0). The GitHub *releases* used an unrelated `0.x` scheme — "Beta Release
> 0.2" (tag `AnsibleAutomatedCompliance`, 2026-02-27) and "R0_2_0" (tag
> `PreRelease`, 2026-05-14) — with tag names that describe neither the version
> nor each other. Nothing reconciled them, and no release was ever cut from the
> `2.x` line.
>
> From 2.8.0 the `2.x` lineage is authoritative: `VERSION` holds it, this file
> records it, and the git tag is `vMAJOR.MINOR.PATCH`. The two `0.x` releases
> are left in place as historical artifacts rather than renamed. See
> `RELEASING.md`.

**On the policy library.** `policies/` is a git submodule with its own history.
Each release below records the commit it pins, which is the only version of the
policy content a given AAC release actually ships.

---

## [Unreleased]

### Changed — CIS RHEL 9 assessments follow the library's CIS v3.0.0 rebuild

- The `policies/` pin moves to rego `001dbe08`, where RHEL 9 is CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0 (352 recommendations; profiles `level1_server` (default), `level2_server`, `level1_workstation`, `level2_workstation`). Every recommendation fails closed: a field the collector did not gather is reported as "evidence missing", never passed.
- The shared Linux collector (`ansible/tasks/collect_linux_compliance_facts.yml`) gains seven read-only blocks: kernel module availability / deny-listing / load state; running and persisted (systemd-sysctl precedence) kernel parameters; RPM package state and versions plus systemctl unit state (including `.socket` units); crypto policy, dnf, faillock / pwhistory, authselect, chrony, MTA listeners, firewalld zones, GDM dconf, `su` pam_wheel, `augenrules --check` and AIDE rules; file modes for SSH, sudo, critical account files, GRUB, rsyslog, audit tools and `/var/log`; password state and aging (no hashes), shells, root umask and root PATH ownership; one bounded sweep per local filesystem for unowned / ungrouped files, non-sticky world-writable directories and privileged (SUID/SGID) commands. Each block keeps the existing contract (`end:ok`, watchdog, `missing_cmd` / `truncated` never read as a pass).
- The shared mapper (`ansible/tasks/cis_linux_build_opa_input.yml`) emits the v3 input shapes from those blocks, plus mapper-only fields from evidence already collected (banner sensitive-information flags, banner / cron allow-deny groups, GID 0 accounts and groups, login.defs UMASK, rsyslog `config_raw`, separate rescue / emergency sulogin flags, the forwarding and route_localnet parameters). Package booleans are emitted only where the RPM database manages the system.
- On the synthetic RHEL 9 fixture `level2_server` goes from 99 pass / 253 fail (184 evidence missing) with the old mapper to 271 pass / 81 fail (1 evidence missing: 2.4.1.7, `/etc/cron.yearly` is absent, as on stock RHEL 9.8, and the library reads only its mode; the mapper reports `cron_yearly_exists: false`). A real RHEL 9.8 host run on 2026-10-22 found four more gaps, fixed here: a faillock.conf / pwhistory.conf whose lines are all comments read as not collected (now `no active settings`), unset TMOUT and GDM idle-delay read as missing (now 0, a fail), wireless driver modules were not collected, and an incomplete filesystem sweep (rootless podman storage) dropped known non-zero unowned counts (now kept as a lower bound with `truncated: true`; the privileged-command list carries a sentinel that no audit rule matches). Stored-facts rows collected before this change report the new fields as evidence missing until they are collected again.
- `tests/cis_nginx_1_20_test.rego` is re-pointed at the library's CIS NGINX v3.1.0 input contract (the v1.x helper rules it called were removed).

### Fixed — assessments that save facts on the controller failed with "sudo: command not found"

- Seven playbooks run with `become: yes` and delegate a task to `localhost`, typically "Save facts to local file". The delegated task inherited `become`, and the current execution environment has no `sudo`, so the task failed after the host had been assessed. The nightly AWS-lab run on 2026-10-17 hit it on Amazon Linux 2023. All 21 such tasks now set `become: false`; a scan of every play with `become: yes` finds no remaining localhost-delegated task without an explicit `become`.


### Fixed — the nightly AWS-lab CIS assessments had not reached an AWS host since 2026-09-29

Found 2026-10-14, fixed 2026-10-16. The nightly parent workflow reported success throughout because the child's failures feed only "always" edges.

- **Stale addresses.** Starting the lab syncs the EC2 inventory source as a launch dependency while the instances are still stopped, so every host got its private address; the 300-second inventory cache made the gather and the assessments reuse that sync. The source is now seeded as code (`seed_aws_lab_inventory_source.yml`) with `update_cache_timeout: 0`.
- **Wrong key.** The RHEL 9 and Amazon Linux assessment templates connected with the on-premises SSH key; the instances accept only the AWS lab key. The Ubuntu assessment had no signing key for its certification row and failed closed. Both corrected on the lab controller (the templates are not defined as code).
- **Junk evidence and a lab left running.** The "Store Compliance Results" node wrote placeholder rows with no hostname into the evidence store on every run (each assessment already stores its own row), and the stop node hung off its success path, so a failed assessment would have left the AWS lab running. `seed_cis_compliance_workflow.yml` now builds start → assessments → (always) stop, with no store node, resolves every object by name (its old ids had been reused by unrelated objects), and includes the Amazon Linux assessment.
- **The failure was invisible.** A parent workflow reports success when a child fails on an "always" edge. The platform readiness check gains `readiness_required_recent_workflows`: each named workflow's newest run must have succeeded within `readiness_recent_workflow_hours` (default 26), checked directly.
- **Review follow-up.** The stop node waits for all six assessments (`all_parents_must_converge: true`; with the default, the first assessment to finish, even a quick failure, would stop the hosts under the other five). A separate stop node on the start job's failure edge stops instances that a failed start left running, since no assessment runs and the converge node never fires. The EC2 source is looked up inside its inventory, so a same-named source in another inventory is never the one patched.


### Fixed — PostgreSQL tasks use `login_db` (community.postgresql 4.x removed `db`)

- 191 `postgresql_query` / `postgresql_script` / `postgresql_user` tasks across 61 playbooks and roles passed the database as `db:`. community.postgresql 4.0 removed that parameter ("Unsupported parameters for (community.postgresql.postgresql_query) module: db"), so any execution environment built with the current collection failed at the first database task; `login_db` is accepted by every supported version. Mechanical rewrite, no other change. Found by a reviewer running against a freshly built EE.


### Fixed — M365 persist preflight names the blank variable

- `aac.m365.m365_assessment` preflight: a debug line now says which of `m365_opa_url`, `pg_host`, `m365_db_user`, `m365_db_password` is BLANK (never the values) before the assertion fires; the failure message names the right variable (`m365_db_user`, which now defaults to `compliance_db_user` when set, else `postgres`) and the usual cause — an optional survey question left blank passes `""`, and the role fails closed on purpose (#626). A customer site hit the assertion "with all variables set" because the message pointed at `compliance_db_user`, a name the role never read.


### Fixed — CIP-010 baseline capture against the shipped schema

- `ansible/playbooks/cip_010_baseline_capture.yml` read and wrote columns the evidence table never had (`host`, `details`, `captured_at`, `score`, `passing_controls`, `trigger`), so every check-mode run failed and no capture could find its own row. It now reads `hostname` / `metadata` / `evaluation_timestamp`, stores both the baseline and the deviation check through `aac_store_results` (hash chain, append-only writer), records the capture as one control so the fail-closed nonempty gate accepts it, honours `pg_*` as well as `compliance_db_*`, and publishes `cip010_has_deviations` / `cip010_unauthorized` / `cip010_evidence_row_id` for workflows.


### Added
- **Install preflight: podman ≥ 5.8.2-6 gate for container-host topologies.**
  Rootless podman below that build could hard-link the host's `/dev/null` during
  image layer normalization and strip its world-write bits, breaking
  sudo/ssh/systemd redirects and surfacing as intermittent AAP gateway
  503 "No Healthy Upstream" errors that reinstalls only temporarily mask
  (root-caused by Red Hat engineering on a customer POC, 2026-09; fixed in
  podman 5.8.2-6.el9_8). `install_preflight.yml` now fails closed on vulnerable
  podman for `topology: containers` profiles; OpenShift profiles record n/a.
- **Install preflight: /dev/null integrity check for container-host topologies.**
  Companion to the podman gate: asserts /dev/null is a character device, mode
  666, hard-link count exactly 1. Links created by *pre-fix* podman extractions
  persist under the service account's container storage even after updating
  podman — and any /home permission-hardening sweep then chmods the shared
  inode, re-breaking /dev/null host-wide. Field-derived from the same customer
  POC: their org policy strips o+w under /home, which collided with the leftover
  link. Fails closed on `topology: containers`; n/a elsewhere.

### Fixed
- `RELEASING.md` v1.1 — the versioning section argued for a `0.x` lineage, based
  on the GitHub release titles rather than on this file, which has tracked `2.x`
  since 2.0.0. Two snippets were also not runnable as written.
- **Removed `collections/requirements.yml`**, which required `redhat.openshift`
  at project-sync time. AAP performs that install as root into the shared
  project cache, leaving `root:awx` directories the controller's task container
  cannot clear; the next sync then fails in `shutil.rmtree`, the project goes to
  `error`, and every job template using it fails at `elapsed: 0.07` before
  running anything. The collection was never used — every OpenShift object is
  read and written with `kubernetes.core`, which is a declared requirement of
  the EE. The
  recurring outage bought nothing. `collections/README.md` records why nothing
  should be added there again.

---

## [2.8.0] — 2026-08-29

First tagged release in 3.5 months. 257 pull requests since 2.7.0, which is itself the
finding that prompted the release process in `RELEASING.md`: work was shipping
continuously to `main` with no cut, no version, and no way for anyone to say
which build they were running.

Policy submodule pinned at `75bb5f1`.

### Added

**Compliance content**
- `aac.m365` Ansible collection — Microsoft 365 CIS benchmark: identity, admin
  centre, Intune, SharePoint and Teams collectors; results persisted to
  PostgreSQL with a Grafana dashboard.
- TSA Pipeline Security Directives registered as a framework.
- Kubernetes and OpenShift STIG wired into the framework catalog.
- `geisa.device_management` collection and GEISA device provisioning.

**Compliance Attestation Authority (CAA)**
- `compliance_certifications` schema and writer role.
- Cosign key-based signing of certification rows.
- CAA writes auto-derived from the framework catalog rather than hand-wired.
- CIS RHEL 8/9, NERC-CIP + CIP-015 INSM, and Digital Sovereignty wired as
  fleet-scoped CAA rows.

**OpenShift Compliance Operator**
- Collation of `ocp4-nerc-cip` results into AAC evidence.
- Gated drift remediation for CIP-010 R3.
- Unified NERC-CIP Grafana dashboard spanning host-based and cluster results.

**Demos**
- Windows Golden Image — drift detection and auto-remediation.
- AMI Golden Meter drift, with both webhook and EDA-triggered paths.
- Mythos patch lifecycle, with evidence provenance.
- RHEL 10 Showcase Lab — five AAP customer use cases.
- CIP-010 baseline capture and drift detection, single-click driver.

**Install and operations**
- Profile-driven install with preflight and verify gates.
- Single operator-owned install inventory (see **Changed**).
- Post-boot recovery hook — a reboot no longer leaves AAC down.
- Disk-backed OPA via initContainer, so loaded policies survive a restart.
- Domain execution environments for sovereignty, Windows and AMI.

**AI**
- Ansible Lightspeed remediation drafting. Proposal only: drafts are marked
  `evidence_source: ai_generated`, never applied, never scored, and never
  written into the evidence series.

**Validation — the layer that had none**
- `.github/workflows/ansible-validation.yml`: YAML parse, `ansible-playbook
  --syntax-check`, Jinja renderability, and repository hygiene policy on every
  PR touching `ansible/`.
- `.github/workflows/install-config-hygiene.yml`: no site addresses or
  credentials in shipped files, and operator config must stay untracked.
- `scripts/check_jinja_renderable.py`: every Jinja expression must lex.
- `scripts/check_playbook_contracts.py`: `hosts:` variables must be supplied by
  something.
- Policy rules backing these live in the library under `enforcement/repo/` and
  `enforcement/ansible/`, with unit tests.

### Changed

- **Install configuration is now one operator-owned file.**
  `install/aac-install-inventory`, patterned on the AAP containerized
  installer's `inventory`. Precedence is `profiles/<env>.yml` → `site_config.yml`
  → inventory/`-e`, with the operator's file winning. Previously profile
  defaults silently overrode the operator's own values, because `include_vars`
  outranks inventory variables in Ansible's precedence table.
- **`env_profile` no longer defaults to `lab`.** An unset profile fails the run
  with instructions instead of quietly pointing the install at the maintainer's
  lab.
- Framework-key bridges moved out of the policy library into this repository,
  keeping the library vendor-neutral.

### Removed

- **`ansible/vars/site_config.yml` and `ansible/vars/vault_secrets.yml` are no
  longer tracked.** Only their `.example` templates ship. Both were tracked
  *and* listed in `.gitignore`, which does nothing for an already-tracked file:
  the tracked copies carried lab addresses and three working credentials, every
  clone inherited them, and every local edit was a staged lab value waiting to
  be committed.

  **Upgrade step:** run `./scripts/aac-configure.sh` after pulling. It creates
  all three config files from their templates and never overwrites an existing
  one. 174 playbooks read `site_config.yml`, so a fresh clone will not run until
  this is done — the same contract the AAP installer has.

### Fixed

- **Shipped credentials removed.** The maintainer's Grafana password appeared in
  20 files; an AAP admin password sat in a copy-paste command in an install
  README; an Ansible Vault password — the credential protecting every other
  credential — was hardcoded as a default in `bootstrap_rhpds_environment.yml`;
  and a database password was shared by every RHPDS environment. One script
  built its password by concatenating three string literals at runtime, hiding
  it from a secret scan without making it any less hardcoded.
- **47 fail-open secret defaults** became `| mandatory`. On a correctly
  configured install nothing changes; on a misconfigured one the run now stops
  instead of authenticating with a password baked into the repository.
- **Lab addresses removed** from install READMEs, demo scripts and operator
  tooling, and from a generated auditor-facing document.
- **Six Jinja templates that could never render** — tasks that failed the moment
  they were reached. Two were in fact-gathering roles that had therefore never
  produced facts. Causes included `&` used as a bitwise operator (Jinja has
  none), `0o007` literals, `stat.mode` treated as decimal when it is an octal
  string, and escaped quotes inside Jinja expressions in block scalars.
- **An `ansible-lint` crash** that had been masking all of the above: a Jinja
  lexer error aborted the run and its traceback replaced every other finding.
- Playbooks that could not parse, including the documented CIS fact-collection
  entry point, whose `shell:` values contained awk programs with `': '` that
  YAML read as mappings.
- `loop_var` at task level instead of under `loop_control` in the CIP-008
  incident-response playbook.
- Two task files misfiled in `ansible/playbooks/` moved to `ansible/tasks/`.
- Grafana datasource health check that reported a false negative on every run.
- `framework` column omitted from evidence INSERTs, where it is `NOT NULL`.

### Security

- No credential literal, and no address belonging to one environment, may appear
  in a shipped file. Enforced in CI, not by convention.
- Operator config files must not be tracked by git. Enforced in CI, because a
  `.gitignore` entry cannot express it.
- A secret must not have a fallback default. Enforced in CI.

### Known limitations

Stated because a release that only lists wins is not a useful record.

- **Three roles cannot run.** `compliance_base`, `fisma_compliance` and
  `nerc_cip_compliance` include 18 task files that do not exist;
  `nerc_cip_compliance` contains only `main.yml`. `./scripts/validate_playbooks.sh`
  exits non-zero for this reason alone. Consider whether
  `nerc_cip_compliance` should exist at all — NERC-CIP assessment is already
  delivered through the playbook + OPA path.
- **The delivery layer is thinly tested.** 221 playbooks, 9 tests. The CI gates
  added here check structure, not behaviour.
- **`install/mac-aap/**` is allowlisted** by the hygiene gate. It is maintainer
  laptop tooling that legitimately carries lab identifiers, but it ships in a
  repository customers clone.
- `policy_sha` is NULL on assessment rows written by template 18, so those rows
  cannot state which policy version produced them.
- License mismatch: this repository is MIT, the policy library is Apache-2.0.

---

## [2.7.0] — 2026-06-26

### Added
- **EU Cyber Resilience Act (CRA) policy framework** — Regulation (EU) 2024/2847. 17 modules / 244 control checks / 65 tests / COVERAGE.md v0.5. Manufacturer + authorised representative + importer + distributor + online marketplace + OSS steward + FOSS exclusion + Annex II/IV/VII content + Article 11 substantial-modification + Article 14 24h/72h/14d cascade + evidence bridges to SLSA + ISO 27001 crypto. Endpoint `/v1/data/cra/main/compliance_report`.
- **`/main/compliance_report` contract on 30 frameworks** (was 6) — every framework with a `<key>.main` package now exposes the universal contract `{framework, compliant, total_controls, violations, violation_count, module_summary}`. Includes NIST 800-53 Rev 5 (7 families), NIST CSF 2.0 (all 6 functions), NIS2, CFR Part 11, FedRAMP, NIST AI RMF, DORA, HITRUST, NIST 800-82, NY DFS, SEC Cyber, SWIFT CSP, TISAX, CCPA, CSA CCM, EU AI Act, ISO 27701, NCSC CAF, NIST 800-171, STIG Kubernetes, STIG OpenShift 4.
- **mac-aap install** — third named AAP instance via OpenShift Local (CRC). `install/mac-aap/` runbook + Containerfiles + scripts + 4 demos (Day-2 Lifecycle, Golden Image, AI Governance, NIST OCP Assessment). All AAC services (OPA × 3, PostgreSQL, MCP, Grafana, Smart Meter sim) deployed as OpenShift resources inside CRC.
- **Headless-Chrome dashboard validator** — `install/mac-aap/scripts/check-dashboards-rendered.sh` loads each Grafana panel via `/d-solo/` and inspects the rendered DOM for "No data" markers. CI workflow `validate-mac-aap-dashboards.yml` runs static SQL validator on every dashboard JSON change.
- **Lab10 RHEL 10 Showcase demo on mac-aap** — `install/mac-aap/playbooks/seed_lab10_macaap.yml` wires the 8 Lab10 templates + workflow against the refactored topology-agnostic originals.
- **CAA (Certifiable Audit Artifact) item 2** — `compliance_certifications` schema + writer role for storing per-system certifications.
- **Vault file separation** — `vault_secrets.lab.yml.example` + `vault_secrets.rhpds.yml.example` for per-cluster credential isolation.
- **AAC strategic docs** — Certifiable Audit Results Status, Hybrid Certified Tools Architecture, Tool Certification Roadmap, Salesforce 3-Year AAP Adoption Timeline.

### Changed
- **Topology-agnostic playbook refactor** — 43 playbooks across 5 PRs (#236, #238, #239, #240, #241): Lab10 step playbooks + daily health-check + verify_installation + comply preflight + sentinel preflight + 8 report / notification playbooks + 8 credential-rotation playbooks + 19 seed_* template/workflow seeders. Pattern: drop `vars_files: vault_secrets.yml`, replace `{{ aac_host }}:port` with canonical site_config URL vars (`opa_security_url`, `opa_compliance_url`, `opa_ot_url`, `grafana_url`, `mcp_url`, `smart_meter_*_url`, `aap_url`, `pg_host`), parameterise `vault_aap_local_mcp_token` → `aap_token` extra_var. Surface of playbooks touching `{{ aac_host }}` went from **45 → 20**.
- **Mac-aap Lab10 forks consolidated** — `install/mac-aap/playbooks/lab10_*_macaap.yml` (3 forks) deleted; mac-aap seeder now points at the refactored originals in `ansible/playbooks/`.
- **`opa_framework_map`** — added `cra: compliance` so generic_framework_assessment can resolve CRA queries to opa-compliance (:8182).
- **Policies submodule pointer** advanced to include the rego_policy_libraries CRA + contract-expansion merges.
- **README badges** updated: Frameworks 55+ → 65+, Rego Policies 444+ → 505+.

### Documentation
- **`docs/` restructured** — 78-file flat directory categorized into `install/`, `integration/`, `architecture/`, `frameworks/`, `operations/`, `reference/`, `strategy/`. New `docs/README.md` index.

### Operational
- `aap-demo/` (RedHatOfficial clone for mac-aap install) added to `.gitignore`.

---

## [2.6.0] — 2026-04-28

### Added
- NCSC CAF 4.0 — 23 Cyber Outcomes (16 technical + 7 governance)
- Technical Debt scoring — per-domain hourly rates, OT/IT budget separation, 17 frameworks in debt heatmap
- Digital Sovereignty framework — 7 domains (Data Residency, Encryption, Sovereignty Level)
- DORA, NIS2, NY DFS, SEC Cyber, SWIFT CSP, HITRUST, TISAX, CFR Part 11, CIS GCP policies
- Config-as-code RHPDS bootstrap via `infra.aap_configuration` (13 YAML files)
- EDA Golden Image Enforcement — file-watch → drift detect → rollback → notify pipeline
- MCP governance policy (`governance/mcp/mcp_governance.rego`) — tool-call authorization
- OIDC token validation policy (`governance/oidc/oidc_token_validation.rego`)
- OSCAL 1.1.2 export playbook (`export_oscal_assessment.yml`) + Python mapper
- Single-workflow RHPDS provisioning ("AAC - Full RHPDS Provisioning" — 7-node chain)
- Per-cluster SSH credential support for parallel RHPDS provisioning
- Community files: CONTRIBUTING.md, SECURITY.md, CHANGELOG.md, issue templates, CODE_OF_CONDUCT.md
- opcr.io publishing via GitHub Actions

### Changed
- Repository structure simplified from ~30 top-level directories to ~10
- EE image upgraded to `quay.io/rh-ee-tcoulter/aac-compliance-ee:v1.2.0`
- AAP API path updated for 2.6: `/api/controller/v2/` (was `/api/v2/`)
- OPA version pinned to 1.10.0 across all CI and deployment

### Fixed
- Sovereignty Level Grafana panel — `textMode` value not name
- SOX package collision — renamed to avoid OPA eval_conflict_error
- NERC-CIP simplified package — `package nerc.cip.simplified` to avoid conflict with main
- EDA activation project=null bug — activations recreated with proper project/rulebook links

---

## [2.5.0] — 2026-03-28

### Added
- CIS RHEL 9 v2.0.0 — 338/338 controls (100%) across 14 modules
- Three-container OPA architecture (security :8181, compliance :8182, OT :8183)
- NERC-CIP CIP-002 through CIP-015 + INSM (CIP-015)
- AMI / NIST IR 7628 smart meter compliance
- IEC 62443 — all 51 System Requirements, SL 1–4 tiering
- PostgreSQL 15 compliance_results schema with JSONB violations
- Grafana compliance dashboards
- EDA integration for continuous drift detection

---

## [2.0.0] — 2025-12-01

### Added
- Initial multi-framework release (CIS RHEL 9, ISO 27001, SOC 2, PCI-DSS)
- OPA policy-as-code evaluation engine
- AAP 2.5 integration

---

> **On the older `2.x` entries.** 2.0.0 through 2.7.0 were recorded here but
> never tagged, so there is no release to link them to and no way to check out
> exactly what any of them shipped. 2.8.0 is the first entry in this lineage
> with a git tag behind it. That gap is the reason `RELEASING.md` exists.

[Unreleased]: https://github.com/ansible-automated-compliance/aac/compare/v2.8.0...HEAD
[2.8.0]: https://github.com/ansible-automated-compliance/aac/releases/tag/v2.8.0
