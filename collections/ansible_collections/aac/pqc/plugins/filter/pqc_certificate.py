# -*- coding: utf-8 -*-
"""Filters for the aac.pqc.issue_certificate role.

    {{ 'ML-DSA-65' | aac.pqc.pqc_key_spec }}                 how to generate that key with openssl
    {{ key_managers | aac.pqc.pqc_openssl_can('ML-DSA-65') }} can this OpenSSL generate it
    {{ {'CN': 'app.example.com'} | aac.pqc.pqc_subject }}     -subj string
    {{ dns | aac.pqc.pqc_san(ips) }}                          subjectAltName value
    {{ spec | aac.pqc.pqc_leaf_extensions(san) }}             extension file for the local CA
    {{ x509_text | aac.pqc.pqc_cert_summary }}                what a certificate is
    {{ pem | aac.pqc.pqc_pem_certificates }}                  the certificates in a PEM bundle
    {{ pem | aac.pqc.pqc_pem_fingerprint }}                   SHA-256 of the first certificate
    {{ before | aac.pqc.pqc_issuance_record(after, ...) }}    the evidence record

NO COMPLIANCE DECISION IS MADE HERE. `pqc_key_spec` says how to make the key
that was asked for; whether that algorithm is acceptable is decided by the OPA
policy (policies/frameworks/federal/pqc) when the host is assessed again. An
algorithm with no entry below is refused: nothing is ever substituted.

Nothing here reads a private key. `pqc_pem_certificates` refuses a bundle that
contains one, so a provider that returns key material fails the play.
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import hashlib
import ipaddress
import re

# What the role can be asked for, and the `openssl genpkey` arguments that make
# it. key_manager is the name `openssl list -key-managers` prints for an
# OpenSSL that can generate the key.
KEY_ALGORITHMS = {
    "ML-DSA-44": {"family": "ML-DSA", "key_manager": "ML-DSA-44",
                  "genpkey_args": ["-algorithm", "ML-DSA-44"]},
    "ML-DSA-65": {"family": "ML-DSA", "key_manager": "ML-DSA-65",
                  "genpkey_args": ["-algorithm", "ML-DSA-65"]},
    "ML-DSA-87": {"family": "ML-DSA", "key_manager": "ML-DSA-87",
                  "genpkey_args": ["-algorithm", "ML-DSA-87"]},
    "RSA-2048": {"family": "RSA", "key_manager": "RSA",
                 "genpkey_args": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]},
    "RSA-3072": {"family": "RSA", "key_manager": "RSA",
                 "genpkey_args": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]},
    "RSA-4096": {"family": "RSA", "key_manager": "RSA",
                 "genpkey_args": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"]},
    "ECDSA-P256": {"family": "EC", "key_manager": "EC",
                   "genpkey_args": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                                    "-pkeyopt", "ec_param_enc:named_curve"]},
    "ECDSA-P384": {"family": "EC", "key_manager": "EC",
                   "genpkey_args": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384",
                                    "-pkeyopt", "ec_param_enc:named_curve"]},
    "ECDSA-P521": {"family": "EC", "key_manager": "EC",
                   "genpkey_args": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521",
                                    "-pkeyopt", "ec_param_enc:named_curve"]},
}

OUTCOMES = ("replaced", "check_mode", "not_issued", "rolled_back")
RECORD_SCHEMA = "aac.pqc.certificate_issuance/1"

_DNS_NAME = re.compile(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_RDN_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9.]*$")
_PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.S)


class PqcCertificateError(ValueError):
    """A value the role must refuse. The message is shown to the operator."""


def pqc_key_spec(algorithm):
    """How to generate the requested key. An unknown name is refused, never replaced."""
    name = str(algorithm or "").strip()
    if name not in KEY_ALGORITHMS:
        raise PqcCertificateError(
            "pqc_cert_key_algorithm '%s' is not one this role generates. Choose one of: %s. "
            "Nothing is substituted for an unknown algorithm." % (name, ", ".join(sorted(KEY_ALGORITHMS))))
    spec = dict(KEY_ALGORITHMS[name])
    spec["genpkey_args"] = list(spec["genpkey_args"])
    spec["name"] = name
    return spec


def pqc_openssl_can(key_managers_output, algorithm):
    """True when `openssl list -key-managers` names the key manager the algorithm needs.

    OpenSSL prints each key manager's names in braces:
        IDs: { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ default
    An OpenSSL without the `list -key-managers` command (1.1.1) prints none, so
    the answer is False: the role then stops, it does not guess.
    """
    wanted = pqc_key_spec(algorithm)["key_manager"].upper()
    for group in re.findall(r"\{([^}]*)\}", str(key_managers_output or "")):
        names = [n.strip().upper() for n in group.split(",")]
        if wanted in names:
            return True
    return False


def pqc_subject(subject):
    """An `openssl req -subj` string from an ordered mapping, e.g. {'CN': 'app.example.com', 'O': 'Example'}."""
    if not isinstance(subject, dict) or not subject:
        raise PqcCertificateError("the certificate subject must be a non-empty mapping such as {'CN': 'app.example.com'}")
    parts = []
    for rdn_type, value in subject.items():
        rdn_type, value = str(rdn_type), str(value)
        if not _RDN_TYPE.match(rdn_type):
            raise PqcCertificateError("subject attribute '%s' is not a plain attribute name" % rdn_type)
        if not value or re.search(r"[\x00-\x1f\x7f]", value):
            raise PqcCertificateError("subject attribute %s is empty or contains a control character" % rdn_type)
        # in -subj, '/' separates attributes, '+' joins a multi-valued one, '\' escapes
        parts.append("/%s=%s" % (rdn_type, re.sub(r"([\\/+])", r"\\\1", value)))
    return "".join(parts)


def pqc_san(dns_names, ip_addresses=None):
    """A subjectAltName value: DNS:app.example.com,IP:192.0.2.10. Every entry is checked."""
    entries = []
    for name in dns_names or []:
        name = str(name)
        if not _DNS_NAME.match(name) or len(name) > 253:
            raise PqcCertificateError("subject alternative name '%s' is not a DNS name" % name)
        entries.append("DNS:" + name)
    for address in ip_addresses or []:
        try:
            entries.append("IP:" + str(ipaddress.ip_address(str(address))))
        except ValueError:
            raise PqcCertificateError("subject alternative name '%s' is not an IP address" % address)
    if not entries:
        raise PqcCertificateError("at least one subject alternative name (pqc_cert_san_dns or pqc_cert_san_ip) is required")
    return ",".join(entries)


def pqc_leaf_extensions(spec, san):
    """The extension file the local CA signs a TLS server certificate with.

    The extensions come from the role's variables, never from the CSR, so a
    request cannot ask the CA for more than a server certificate (CA:TRUE, other
    key usages). RSA keys also get keyEncipherment for RSA key transport.
    """
    if not re.match(r"^[A-Za-z0-9:.,*-]+$", str(san)):
        raise PqcCertificateError("subject alternative names must come from the pqc_san filter")
    usage = "digitalSignature"
    if spec.get("family") == "RSA":
        usage += ",keyEncipherment"
    return "\n".join([
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical," + usage,
        "extendedKeyUsage=serverAuth",
        "subjectAltName=" + str(san),
        "subjectKeyIdentifier=hash",
        "authorityKeyIdentifier=keyid",
        "",
    ])


def pqc_cert_summary(x509_text):
    """Read what `openssl x509 -noout -serial -subject -issuer -enddate -fingerprint -sha256
    -nameopt RFC2253 -text` printed. A field OpenSSL did not print is left out, not filled in."""
    text = str(x509_text or "")
    out = {}
    for key, pattern in (
            ("serial", r"^serial=(.+)$"),
            ("subject", r"^subject=(.*)$"),
            ("issuer", r"^issuer=(.*)$"),
            ("not_after", r"^notAfter=(.+)$"),
            ("fingerprint_sha256", r"^sha256 Fingerprint=(.+)$"),
            ("key_algorithm", r"^\s*Public Key Algorithm:\s*(.+)$"),
            ("signature_algorithm", r"^\s*Signature Algorithm:\s*(.+)$")):
        m = re.search(pattern, text, re.M | re.I)
        if m:
            out[key] = m.group(1).strip()
    bits = re.search(r"Public-Key:\s*\((\d+) bit", text)
    if bits:
        out["key_bits"] = int(bits.group(1))
    if "serial" in out:
        out["serial"] = out["serial"].upper()
    if "fingerprint_sha256" in out:
        out["fingerprint_sha256"] = out["fingerprint_sha256"].upper()
    return out


def pqc_pem_certificates(pem):
    """The CERTIFICATE blocks of a PEM bundle, in order, each normalised to end with a newline.

    Refuses a bundle with no certificate, and one that carries anything that is
    not a certificate: a provider must return certificates only, and a private
    key in its answer means the key was not generated on the host.
    """
    if isinstance(pem, (list, tuple)):
        pem = "\n".join(str(p) for p in pem)
    blocks = _PEM_BLOCK.findall(str(pem or ""))
    other = sorted({label for label, _body in blocks if label != "CERTIFICATE"})
    if other:
        raise PqcCertificateError(
            "the provider returned PEM blocks that are not certificates (%s); refusing to install them"
            % ", ".join(other))
    if not blocks:
        raise PqcCertificateError("the provider returned no certificate")
    certs = []
    for _label, body in blocks:
        body = "".join(body.split())
        try:
            base64.b64decode(body, validate=True)
        except Exception:
            raise PqcCertificateError("the provider returned a certificate that is not valid base64")
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        certs.append("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(lines))
    return certs


def pqc_pem_fingerprint(pem):
    """SHA-256 of the first certificate in a PEM text, as OpenSSL prints it (AA:BB:...).

    Used on what `openssl s_client` prints, to compare the certificate a listener
    serves with the one that was installed. No certificate found gives ''.
    """
    m = re.search(r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", str(pem or ""), re.S)
    if not m:
        return ""
    try:
        der = base64.b64decode("".join(m.group(1).split()), validate=True)
    except Exception:
        return ""
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def pqc_issuance_record(before, after=None, outcome="", host="", provider="", requested_key_algorithm="",
                        cert_path="", listener="", openssl_version="", timestamp="", backup_dir="",
                        detail=None):
    """The evidence record of one run: what was replaced, by what, from which provider.

    `before` and `after` are pqc_cert_summary results ({} when there was no
    certificate, or none was installed). Only facts are recorded; the record says
    nothing about whether either algorithm is acceptable.
    """
    if outcome not in OUTCOMES:
        raise PqcCertificateError("outcome must be one of %s, got '%s'" % (", ".join(OUTCOMES), outcome))
    before = dict(before or {})
    after = dict(after or {})
    if outcome == "replaced" and not after.get("serial"):
        raise PqcCertificateError("a 'replaced' record needs the new certificate")

    def side(cert):
        return {k: cert.get(k) for k in ("serial", "key_algorithm", "key_bits", "signature_algorithm",
                                         "issuer", "not_after", "fingerprint_sha256")}

    return {
        "schema": RECORD_SCHEMA,
        "outcome": outcome,
        "changed": outcome == "replaced",
        "host": str(host),
        "timestamp": str(timestamp),
        "provider": str(provider),
        "requested_key_algorithm": str(requested_key_algorithm),
        "certificate_path": str(cert_path),
        "listener": str(listener),
        "subject": after.get("subject") or before.get("subject"),
        "old": side(before),
        "new": side(after),
        "openssl_version": str(openssl_version),
        "backup_dir": str(backup_dir),
        "detail": dict(detail or {}),
    }


class FilterModule(object):
    def filters(self):
        return {
            "pqc_key_spec": pqc_key_spec,
            "pqc_openssl_can": pqc_openssl_can,
            "pqc_subject": pqc_subject,
            "pqc_san": pqc_san,
            "pqc_leaf_extensions": pqc_leaf_extensions,
            "pqc_cert_summary": pqc_cert_summary,
            "pqc_pem_certificates": pqc_pem_certificates,
            "pqc_pem_fingerprint": pqc_pem_fingerprint,
            "pqc_issuance_record": pqc_issuance_record,
        }
