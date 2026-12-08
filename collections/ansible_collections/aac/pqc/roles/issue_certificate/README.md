# aac.pqc.issue_certificate

Replaces a TLS certificate on a managed Linux host with one issued by the
site's CA. Entry point: `ansible/playbooks/pqc_issue_certificate.yml`. Full
description, provider status and what each CA documents:
`docs/frameworks/PQC_CERTIFICATE_ISSUANCE.md`.

```yaml
- hosts: app_servers
  become: true
  gather_facts: false
  roles:
    - role: aac.pqc.issue_certificate
      vars:
        pqc_ca_provider: local_ca            # acme | vault | local_ca
        pqc_cert_key_algorithm: ML-DSA-65    # no default; never replaced by another algorithm
        pqc_cert_path: /etc/pki/tls/certs/app.example.com.pem
        pqc_cert_key_path: /etc/pki/tls/private/app.example.com.key
        pqc_cert_trust_anchor_path: /etc/pki/ca-trust/source/anchors/example-root.pem
        pqc_cert_service_name: nginx.service
        pqc_cert_listener_port: 443
        pqc_local_ca_host: ca01
        pqc_local_ca_cert_path: /etc/pki/CA/issuing.pem
        pqc_local_ca_key_path: /etc/pki/CA/private/issuing.key
        pqc_local_ca_key_passphrase: "{{ vault_pqc_local_ca_key_passphrase }}"
```

## Rules the role keeps

- **The private key is made on the host and stays there.** Never read back,
  copied, fetched or printed; every task that touches it is `no_log`.
- **No fallback.** When the host's OpenSSL cannot generate the requested key
  the play stops. A classical key is issued only when asked for by name.
- **No secret on a command line.** `argv` only, no shell; a CA key passphrase
  goes to `openssl` on standard input, a Vault token in a request header.
- **Nothing live is touched until the chain verifies** against the operator's
  trust anchor and the certificate matches the host's key.
- **Any failure after the backup restores the previous pair** and reloads.
- **No compliance decision.** The OPA policy decides at the next assessment.

## Providers

A provider is a task file in `tasks/providers/`. It is given `_pqc_csr_pem`
(the CSR text) and sets `_pqc_issued` (`leaf`, `chain`: PEM certificates) and
`_pqc_provider_detail` (facts for the evidence record). To add one, add the
file and its name to `_pqc_providers` in `vars/main.yml`;
`tests/pqc_issuance/` fails until both agree.

## Result

Host fact and job statistic `pqc_certificate_issuance` (schema
`aac.pqc.certificate_issuance/1`). All variables: `defaults/main.yml`.
