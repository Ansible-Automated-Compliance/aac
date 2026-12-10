# PQC certificate issuance — a replacement certificate from the site's own CA

**Version:** v1.0
**Date:** 2026-12-07
**Authors:** Tim Coulter · Claude (Anthropic)

The PQC Readiness assessment ([PQC_READINESS.md](PQC_READINESS.md)) reports the certificates a host
holds and serves. Closing a certificate finding means replacing the certificate, and in a governed
estate the replacement comes from the certificate authority the site already runs, through the
certificate lifecycle tooling it already has. This page describes the step that does it:

| | |
|---|---|
| Playbook (job template entry point) | `ansible/playbooks/pqc_issue_certificate.yml` |
| Role | `aac.pqc.issue_certificate` (`collections/ansible_collections/aac/pqc/roles/issue_certificate/`) |
| Filters | `collections/ansible_collections/aac/pqc/plugins/filter/pqc_certificate.py` |
| Tests | `tests/pqc_issuance/test_issue_certificate.py` |

## What one run does

1. **Validate.** An unknown provider, an unknown key algorithm, a missing input or a value that is
   not a plain name fails the play before anything is read or written.
2. **Capability.** The host's OpenSSL must be able to generate the requested key
   (`openssl list -key-managers`). When it cannot, the play stops with the OpenSSL version in the
   message. No other algorithm is ever substituted. ML-DSA needs OpenSSL 3.5 or later on the host.
3. **Key and CSR on the host.** `openssl genpkey` writes the private key beside the key it will
   replace, into a file created first with its final owner and mode (default `root:root`, `0600`).
   The key is never read back, copied, fetched or printed; every task that touches it is `no_log`.
   The CSR (public) is what leaves the host.
4. **Provider.** `pqc_ca_provider` selects a task file that takes the CSR and returns a certificate
   chain: `acme`, `vault` or `local_ca`. A provider answer that contains anything but certificates
   (a private key, for example) is refused.
5. **Verify before touching the live files.** The chain must verify against the trust anchor the
   operator supplies (`openssl verify`), and the certificate must carry the public key of the key
   generated on this host. A failure here removes the staged files; the installed pair is untouched.
6. **Install with a backup.** The current certificate, key and chain file are copied (`cp -a`) to a
   `0700` backup directory; each new file is renamed over the live one, so the service never reads
   a half-written file. Then the service's own configuration test (when given), the reload, and a
   TLS handshake to the listener: the certificate served must be the one just issued (SHA-256
   fingerprint). Any failure after the backup restores the previous files, reloads the service and
   fails the job.
7. **Evidence.** A structured record of what was replaced (below).

`--check` (AAP job type **Check**) runs steps 1 and 2, reads the installed certificate and reports
the plan. No key is generated, no CA is contacted, nothing is changed.

**No compliance decision is made here.** The role issues the algorithm it is asked for
(`pqc_cert_key_algorithm`, no default). Whether that algorithm is acceptable is the OPA policy's
decision, made when "AAC - PQC Readiness Assessment" reads the host again.

### Key algorithms

`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204), and for a CA that signs only classical keys
`RSA-2048`, `RSA-3072`, `RSA-4096`, `ECDSA-P256`, `ECDSA-P384`, `ECDSA-P521`. A classical key is
issued only when it is asked for by name, and the assessment then reports it.

**Why the `openssl` command and not `community.crypto` for the key.** The documentation of
`community.crypto.openssl_privatekey` (collection 3.6.0) lists `ML-DSA-44`, `ML-DSA-65` and
`ML-DSA-87`, added in 3.3.0, and states they need the Python `cryptography` library 47.0.0 or later
on the host that makes the key
(<https://docs.ansible.com/ansible/latest/collections/community/crypto/openssl_privatekey_module.html>).
The role's requirement is the host's OpenSSL only, the same binary the service uses, so one code
path serves every key type and the capability check asks the component that will do the work.

## Providers

"Run here" means run by `tests/pqc_issuance/` on a development machine with OpenSSL 3.6.2: the role
itself, through `ansible-playbook`, with a local connection, files in a temporary directory, an
`openssl s_server` on a loopback port as the service and a CA created in the same directory. No
managed host, AAP job, CA service, Vault or ACME endpoint was involved.

| Provider | How the CSR is signed | Status |
|---|---|---|
| `local_ca` | `openssl x509 -req` on a designated CA host (delegated), with the operator's CA certificate and key | **Run here**: an ML-DSA-65 CA signing an ML-DSA-65 CSR; an ECDSA P-384 CA with a passphrase-protected key signing an ML-DSA-87 CSR; an RSA CA signing an ECDSA P-256 CSR. Rollback, a chain that does not verify, check mode and a host without ML-DSA were run too. Not run as an AAP job or against a separate CA host. |
| `vault` | `POST <mount>/sign/<role>` or `<mount>/sign-verbatim[/<role>]` on HashiCorp Vault PKI, `ansible.builtin.uri` from the execution environment | **Written from documentation, not yet run against that CA.** Task file checked statically only. |
| `acme` | `community.crypto.acme_certificate` with the CSR, from the execution environment | **Written from documentation, not yet run against any ACME CA.** Task file checked statically only. |

### `acme`

The generic provider: any CA with an ACME (RFC 8555) endpoint. The module runs in the execution
environment with the ACME account key; the CA receives the CSR and nothing else.

**What the operator provides**

| Variable | What |
|---|---|
| `pqc_acme_directory` | The CA's ACME directory URL (`https`). No default: the module's own default is a public staging CA. |
| `pqc_acme_account_key_src` or `pqc_acme_account_key_content` | The ACME account key (RSA, or EC P-256/P-384/P-521, per the module documentation). A file injected by an AAP credential, or the key text from the vault. The module documentation notes that key *content* is written to a temporary file; prefer the file. |
| `pqc_acme_challenge` | `http-01`, `dns-01` or `no challenge` |
| `pqc_acme_http01_webroot` | `http-01`: the directory on the managed host served at `http://<name>/`. The role writes the token under `.well-known/acme-challenge/` and removes it afterwards. |
| `pqc_acme_dns01_tasks` | `dns-01`: the operator's task file that publishes the TXT records in `pqc_acme_dns_records` (`{record name: [values]}`) with the site's DNS module; `pqc_acme_dns01_cleanup_tasks` removes them. The role ships no DNS integration. |
| `pqc_acme_eab_kid`, `pqc_acme_eab_key` | External account binding, when the CA requires it. The account is then registered with `community.crypto.acme_account`. |

**Challenge types.** The module documents `http-01`, `dns-01`, `dns-account-01`, `dns-persist-01`,
`tls-alpn-01` and `no challenge`
(<https://docs.ansible.com/ansible/latest/collections/community/crypto/acme_certificate_module.html>).
The role offers `http-01`, `dns-01` and `no challenge` (for a private CA that authorises the account
through external account binding or validates the names beforehand). `tls-alpn-01` is refused: it
needs the listener that is being re-keyed.

**CAs that document an ACME endpoint** (each page read on 2026-12-07):

| CA | What its documentation says | Page |
|---|---|---|
| DigiCert CertCentral | "Use the ACME Directory URL to connect your ACME client to CertCentral"; credentials are a directory URL, a key identifier and an HMAC key, "the External Account Binding (EAB) credentials". The page does not list challenge types. | <https://docs.digicert.com/en/certcentral/automate-certificate-lifecycle/third-party-acme-client-integration/add-acme-credentials-for-enterprise-and-non-subscription-accounts.html> |
| Venafi TLS Protect (Trust Protection Platform; now CyberArk Certificate Manager, Self-Hosted) | An ACME service in which the platform "represents the CA"; `http-01` and `dns-01`; base URI `https://<server_url>/vacme/v2/<tpp_sub_folder>/`; elliptic-curve keys for the account or the certificate. | <https://docs.venafi.com/Docs/25.1/TopNav/Content/ACME/cco-ACME-about.php> |
| HashiCorp Vault PKI | ACME directories at `/pki/acme/directory` and per issuer and role; `http-01`, `dns-01` and `tls-alpn-01`; external account binding. | <https://developer.hashicorp.com/vault/api-docs/secret/pki/issuance>, <https://developer.hashicorp.com/vault/docs/secrets/pki/acme> |
| Smallstep step-ca | "`step-ca` supports the Automated Certificate Management Environment (ACME) protocol"; `http-01`, `dns-01`, `tls-alpn-01`, `device-attest-01`. | <https://smallstep.com/docs/step-ca/acme-basics/> |

**Not confirmed: Red Hat Certificate System / Dogtag.** The Red Hat Certificate System 10 *Planning,
Installation and Deployment Guide* has a chapter titled "Setting up PKI ACME responder"
(<https://docs.redhat.com/en/documentation/red_hat_certificate_system/10/html/planning_installation_and_deployment_guide/setting_up_acme_responder>),
and the Dogtag PKI wiki lists pages for an ACME responder and its HTTP-01 and DNS-01 challenges
(<https://github.com/dogtagpki/pki/wiki/PKI-ACME-Responder>). The Red Hat page could not be opened
while this document was written (the site refused the request), so only its title is confirmed
and its content is not cited. Read the chapter before relying on this provider with that CA.

**ML-DSA through ACME: what the documentation says.**

- **Vault: no.** "Currently, ML-DSA backed CAs are not supported for the ACME issuance protocol"
  (the issuance page above) and "ACME currently does not support ML-DSA key types" (the ACME page).
  For an ML-DSA certificate from Vault use the `vault` provider.
- **DigiCert, Venafi, step-ca: not stated.** None of the pages above mentions ML-DSA. Whether
  those CAs sign a CSR that carries an ML-DSA public key over ACME is unverified.
- **The module: not stated.** The `acme_certificate` documentation does not list the CSR key types
  it accepts. Whether it passes an ML-DSA CSR through with the `cryptography` version in the
  execution environment is unverified.

When a CA refuses the CSR the play fails with the CA's message and the installed certificate is
untouched. The role does not retry with another algorithm.

### `vault`

Vault signs the CSR; it never generates or sees the private key. The request is one HTTPS call from
the execution environment with the token in a request header (`no_log`).

| Variable | What |
|---|---|
| `pqc_vault_addr`, `pqc_vault_mount` | Vault's address (`https`) and the PKI mount (default `pki`) |
| `pqc_vault_endpoint`, `pqc_vault_role` | `sign` with a role (the role's constraints apply), or `sign-verbatim` (the CSR is signed as submitted; a role is optional) |
| `pqc_vault_token` | From an AAP credential or the vault. Give it a policy that allows `update` on that one path. |
| `pqc_vault_namespace`, `pqc_vault_ttl`, `pqc_vault_ca_cert` | Optional: namespace, requested lifetime, CA bundle for Vault's own TLS certificate |

**What Vault can sign, according to its documentation** (read on 2026-12-07):

- **ML-DSA issuers exist.** The PKI API documents `key_type` for generating a root, an intermediate
  or a key as "must be `rsa`, `ed25519`, `ec`, or `ml-dsa`", with the parameter set "`ml-dsa-44`,
  `ml-dsa-65`, or `ml-dsa-87`" (<https://developer.hashicorp.com/vault/api-docs/secret/pki>). The
  release notes list "The PKI secrets engine supports Module-Lattice-Based Digital Signature
  Algorithm (ML-DSA) X.509 certificates" as new in Vault 2.2.0
  (<https://developer.hashicorp.com/vault/docs/updates/release-notes>).
- **Limits stated for ML-DSA:** "ML-DSA and Ed25519 cannot be used with OCSP. ML-DSA also cannot be
  used with the issuance protocol ACME"
  (<https://developer.hashicorp.com/vault/docs/secrets/pki/considerations>).
- **Unverified: signing a CSR that carries an ML-DSA public key.** The `sign` and `sign-verbatim`
  sections of the API documentation say nothing about the key type in the CSR. Which role
  `key_type` admits an ML-DSA CSR, and whether an RSA or ECDSA issuer will sign one (or an ML-DSA
  issuer an RSA or ECDSA one), is not stated there and was not tested.
- **Unverified: edition.** Whether ML-DSA in the PKI engine is in the Community edition or only in
  Vault Enterprise was not settled from the documentation.

The role verifies what comes back in every case: the chain against the trust anchor and the
certificate against the host's key.

### `local_ca`

For a lab, and for a site with its own CA kept on a host it controls. The CA key stays where it
lives: `openssl x509 -req` runs on `pqc_local_ca_host` (a host in the inventory, reached with its
own machine credential) and reads the key by path. A passphrase goes to `openssl` on standard
input (`-passin stdin`), never on the command line or in the environment.

| Variable | What |
|---|---|
| `pqc_local_ca_host` | Inventory name of the CA host |
| `pqc_local_ca_cert_path`, `pqc_local_ca_key_path` | The CA certificate and key on that host |
| `pqc_local_ca_key_passphrase` | Optional, from the vault |
| `pqc_local_ca_chain_path` | Intermediates to hand out, when the signing CA is not itself the trust anchor |
| `pqc_local_ca_days`, `pqc_local_ca_digest` | Lifetime (default 90 days); digest for an RSA or ECDSA CA (leave empty for an ML-DSA CA) |

The certificate's extensions come from the role's variables, not from the CSR: `CA:FALSE`,
`digitalSignature` (plus `keyEncipherment` for an RSA key), `serverAuth`, the subject alternative
names in `pqc_cert_san_dns` and `pqc_cert_san_ip`. The serial number is 128 random bits. An ML-DSA
CA needs OpenSSL 3.5 or later on the CA host; the role checks before it signs.

An offline CA that no host can reach is outside this provider: sign the CSR by the site's own
procedure. This provider is for a CA key that is online on a controlled host.

## Variables every run needs

All variables and defaults: `collections/ansible_collections/aac/pqc/roles/issue_certificate/defaults/main.yml`.

```yaml
# group_vars/app_servers/vars.yml
pqc_cert_key_algorithm: ML-DSA-65
pqc_cert_path: /etc/pki/tls/certs/app.example.com.pem
pqc_cert_key_path: /etc/pki/tls/private/app.example.com.key
pqc_cert_common_name: app.example.com
pqc_cert_san_ip: ["192.0.2.10"]
pqc_cert_trust_anchor_path: /etc/pki/ca-trust/source/anchors/example-root.pem
pqc_cert_service_config_test: [nginx, -t]
pqc_cert_service_name: nginx.service
pqc_cert_listener_port: 443

pqc_ca_provider: vault
pqc_vault_addr: https://ca.example.com:8200
pqc_vault_mount: pki
pqc_vault_role: <role-name>
pqc_vault_token: "{{ vault_pqc_vault_token }}"   # vault-encrypted, or injected by an AAP credential
```

Secrets (`pqc_vault_token`, `pqc_acme_account_key_content`, `pqc_acme_eab_key`,
`pqc_local_ca_key_passphrase`) come from an AAP credential or vault-encrypted variables. None has a
value in this repository.

`pqc_cert_listener_host` is the address the listener is bound to as seen from the managed host
(default `127.0.0.1`); set it when the service listens on one address only.

## Evidence

The role publishes one record per host, under one name in two places:

- the host fact `pqc_certificate_issuance`, for the tasks that follow in the same play;
- job statistics (`set_stats`) keyed by host, which AAP keeps as the job's artifacts and passes to
  the next workflow node.

```json
{
  "schema": "aac.pqc.certificate_issuance/1",
  "outcome": "replaced",
  "host": "app01",
  "timestamp": "20261207T181500Z",
  "provider": "local_ca",
  "requested_key_algorithm": "ML-DSA-65",
  "subject": "CN=app.example.com",
  "old": {"serial": "…", "key_algorithm": "rsaEncryption", "key_bits": 2048,
          "signature_algorithm": "sha256WithRSAEncryption", "issuer": "…", "not_after": "…", "fingerprint_sha256": "…"},
  "new": {"serial": "…", "key_algorithm": "ML-DSA-65", "key_bits": null,
          "signature_algorithm": "ML-DSA-65", "issuer": "…", "not_after": "…", "fingerprint_sha256": "…"},
  "certificate_path": "…", "listener": "127.0.0.1:443", "openssl_version": "…",
  "backup_dir": "…", "detail": {}
}
```

`outcome` is `replaced`, `check_mode`, `not_issued` (the provider or the verification failed; the
live files were not touched) or `rolled_back`. Algorithm names are recorded as OpenSSL prints them.
The record states facts and carries no verdict.

**Where it is not stored, and why.** The product's evidence writers are `aac_store_results` and
`aac_store_certification`; both store assessment results. There is no role that stores remediation
evidence, and playbooks do not carry SQL, so this step does not write to the database itself. The
change reaches `compliance_results` through the next PQC Readiness assessment of the host, which
reads the new certificate from the file and from the listener. A role that stores remediation
records is the follow-up that would let this record be stored directly.

## Tested how

`tests/pqc_issuance/test_issue_certificate.py`, 67 tests:

- **Filters** (Python only): algorithm table, capability parsing, subject and subject-alternative-name
  strings, extension file, certificate summary, PEM handling, the evidence record.
- **Task files, read statically**: every task that touches a private key or a secret is `no_log`;
  no shell, `argv` only; no secret on a command line, in the environment or in a URL; the private
  key is never read back or handed to a provider; tasks in the execution environment set
  `become: false`; every provider has a task file and an unknown one is refused first.
- **The role, run** (see "Run here" above): ML-DSA-65 under an ML-DSA-65 CA; ML-DSA-87 under an
  ECDSA CA whose key has a passphrase; ECDSA under an RSA CA; check mode; a failing configuration
  test and a listener that keeps serving the old certificate (both rolled back to the identical
  previous pair); a chain that does not verify (never installed); an unknown provider; an OpenSSL
  without ML-DSA (stops, no substitute). The private key and the passphrase are searched for in the
  `-vvv` job output and are absent.

The ML-DSA runs need OpenSSL 3.5 or later where the tests run. Without it they skip with the
reason "OpenSSL 3.5 or later with ML-DSA is not installed on this runner"; the classical runs need
OpenSSL 3 and still execute. That reason is not on the allowed-skip list of
`.github/workflows/python-tests.yml`, so on such a runner the workflow's unexpected-skip check
fails until a maintainer adds it (the workflow is a protected path).

## Known limits (v1.0)

- Not yet run as an AAP job, against a managed RHEL host, or with `systemd` as the reload path.
  No job template is seeded for the playbook yet.
- `acme` and `vault` have not been run against a CA. The statements about each CA above are from
  its documentation.
- Linux hosts with the `openssl` command. A Windows certificate store, a Java key store, an NSS
  database or a network device needs its own install step; the provider interface (CSR in, chain
  out) is reusable for them.
- One certificate and key pair per run, in PEM files. The listener's key-exchange group is not
  changed by this role.
- The backup directory holds the previous private key (mode `0700`, beside the key). It is kept by
  default so an operator can return to it; `pqc_cert_keep_backup: false` removes it after a
  verified install.
- Revocation of the replaced certificate is the CA's procedure and is not done here.

---

*Co-authored by Claude (Anthropic).*
