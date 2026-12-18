# -*- coding: utf-8 -*-
"""Controller-side parsers for the PQC Readiness cryptographic inventory.

    {{ raw | aac.pqc.pqc_collector_lines('ios') }}      raw = {command: output or None}
    {{ raw | aac.pqc.pqc_collector_lines('windows') }}  raw = list of collector lines
    {{ raw | aac.pqc.pqc_collector_lines('aap') }}      raw = {plan, reads, ssh_client}
    {{ api_results | aac.pqc.pqc_aap_plan(settings) }}  the endpoints of an AAP deployment
    {{ raw | aac.pqc.pqc_collector_lines('bigip') }}    raw = {iControl REST endpoint: JSON reply or None}
    {{ raw | aac.pqc.pqc_collector_lines('panos') }}    raw = {XML API show command: reply text or None}

Each parser returns lines in the protocol ansible/tasks/pqc_build_opa_input.yml
already maps (the Linux collector, collect_pqc_crypto_facts.yml, speaks it
natively):

    alg|<asset>|<usage>|<algorithm>          one crypto_inventory row
    cert|<asset>|<key algorithm>|<bits>|<curve>|<signature algorithm>
    sshkey|<asset>|<type>|<bits>     kex|<algorithm>
    tls13|<asset>|yes|no|unknown             measured TLS 1.3 support
    info|<key>|<value>                       system_info, informational
    missing_cmd|..  unparsed|..  unsized|..  unknown_group|..  unsafe_name|..   collector notes
    end:ok                                   only when the parser ran to the end

RENAMES ONLY. A parser turns a vendor spelling into the spelling the policy
(policies/frameworks/federal/pqc/pqc_main.rego) tokenises, and files each name
under the usage it has in the protocol that printed it. It never decides
whether an algorithm is acceptable. A name it has no rename for is emitted as
printed, so the policy reports it as unrecognised, and a collector note says
so. A size the device did not print is never filled in.

Adding a platform (NX-OS, ASA, Junos): write `_parse_<platform>(raw)` that
returns such lines and register it in PARSERS. The mapper does not change.

Every output format below was written from the vendor documentation named
beside it. None was captured from a device: these parsers have not been run
against a real Windows host, Cisco device, F5 BIG-IP or Palo Alto firewall.
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import hashlib
import re

USAGES = ("key_establishment", "signature", "symmetric", "hashing")

# IANA "Internet Key Exchange Version 2 (IKEv2) Parameters", Transform Type 4
# (Key Exchange Method Transform IDs), read 2026-12-03. 22, 23 and 24 are the
# RFC 5114 MODP groups with a prime-order subgroup: the modulus size is what
# the policy sizes, so they are spelt by modulus.
IKE_GROUPS = {
    1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048",
    15: "MODP-3072", 16: "MODP-4096", 17: "MODP-6144", 18: "MODP-8192",
    19: "ECP-256", 20: "ECP-384", 21: "ECP-521",
    22: "MODP-1024", 23: "MODP-2048", 24: "MODP-2048",
    25: "ECP-192", 26: "ECP-224",
    27: "brainpoolP224r1", 28: "brainpoolP256r1", 29: "brainpoolP384r1",
    30: "brainpoolP512r1", 31: "Curve25519", 32: "Curve448",
    35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024",
}

# `esp-aes` with no key size. The Cisco IOS Security Command Reference
# (crypto ipsec transform-set,
# https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/a1/sec-a1-cr-book/sec-cr-c3.html)
# is reported to describe esp-aes as the 128-bit transform and to give 128 bits
# as the default of esp-gcm / esp-gmac, but that sentence could not be read
# from the page itself when this parser was written (2026-12-03). Until someone
# has read it, a transform without a size is emitted without one ("AES"), which
# the policy reports as "size not stated" under the nss profile. Set to 128
# once the sentence is confirmed; nothing else changes.
IOS_ESP_DEFAULT_AES_BITS = None

_HASH_SUFFIX = {
    "SHA": "SHA1", "SHA1": "SHA1", "SHA256": "SHA256", "SHA384": "SHA384",
    "SHA512": "SHA512", "SHA224": "SHA224", "MD5": "MD5",
}
_SUITE_KEX = ("ECDHE", "ECDH", "DHE", "DH", "RSA", "PSK", "SRP")
_SUITE_AUTH = ("RSA", "ECDSA", "DSS", "PSK", "ANON")


# parser tag -> input.pqc.crypto_inventory[].protocol (tls | ssh | ike | x509 | code_signing | s_mime | other).
# A device key pair with no stated protocol ("mypubkey") is "other".
_TAG_PROTOCOL = {
    "ssh": "ssh", "sshcfg": "ssh",
    "ikev2": "ike", "ikev1": "ike", "ipsec": "ike",
    "https": "tls", "suite": "tls", "curve": "tls", "tlssuite": "tls",
    "mypubkey": "other", "key": "other",
    "tls": "tls", "ike": "ike", "x509": "x509",
}

# No algorithm name, key type, store path or command name this collector reports needs these characters.
_UNSAFE_FIELD = re.compile(r"""[{}()'"`$<>;]|[^\x20-\x7e]""")


class _Out(object):
    """Collects protocol lines; every device string goes through nm()."""

    def __init__(self):
        self.lines = []
        self._seen = set()

    def add(self, line):
        # Every line leaves through here, the ones this plugin builds and the ones it passes through.
        # A field that could be read as a template or a call (braces, parentheses, quotes, backtick, $, <, >,
        # ;) or that holds a non-printable byte is
        # replaced by unsafe:<hash> and noted, so no text a device or host chose can reach the
        # templating engine as an expression. The row stays; the policy reports the name as unrecognised.
        fields = str(line).split("|")
        tag = fields[0]
        clean = []
        hit = False
        for f in fields:
            if _UNSAFE_FIELD.search(f):
                hit = True
                clean.append("unsafe:" + hashlib.sha256(f.encode("utf-8", "replace")).hexdigest()[:16])
            else:
                clean.append(f)
        if hit:
            note = "unsafe_name|%s" % (tag if re.fullmatch(r"[a-z0-9_]{1,32}", tag) else "line")
            if note not in self._seen:
                self._seen.add(note)
                self.lines.append(note)
        line = "|".join(clean)
        if line not in self._seen:
            self._seen.add(line)
            self.lines.append(line)

    def nm(self, value, tag):
        value = "" if value is None else str(value).strip()
        if "|" in value or _UNSAFE_FIELD.search(value):
            self.add("unsafe_name|%s" % tag)
            return "unsafe:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]
        return value

    def alg(self, asset, usage, algorithm, tag):
        algorithm = self.nm(algorithm, tag).replace(" ", "-")
        if algorithm:
            # fifth field: the protocol the row serves (policy module v1.1 row context)
            self.add("alg|%s|%s|%s|%s" % (self.nm(asset, tag), usage, algorithm, _TAG_PROTOCOL.get(tag, "other")))

    def note(self, kind, *parts):
        self.add("|".join([kind] + [self.nm(p, kind) for p in parts]))


def ike_group_name(number, out, where):
    """IKE group number -> the policy's spelling; unknown numbers as printed."""
    try:
        return IKE_GROUPS[int(number)]
    except (KeyError, ValueError, TypeError):
        out.note("unknown_group", where, str(number))
        return "group%s" % number


def split_tls_suite(name):
    """Split a TLS cipher-suite name into the parts the NAME states.

    Handles the IANA form Schannel prints (TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_AES_256_GCM_SHA384, and the older Windows form with a curve suffix,
    ..._SHA384_P384) and the Cisco IOS form (ecdhe-rsa-aes-gcm-sha2,
    tls13-aes256-gcm-sha384, 3des-ede-cbc-sha). Returns a dict with kex, auth,
    cipher, hash, curve; a part the name does not state is ''. `hash` is
    'SHA2' when the name says only that (Cisco "sha2": family, no size).
    """
    toks = [t for t in re.split(r"[_\-]", name.upper()) if t]
    parts = {"kex": "", "auth": "", "cipher": "", "hash": "", "curve": ""}
    if toks and re.match(r"^TLS\d*$", toks[0]):
        toks = toks[1:]
    toks = [t for t in toks if t != "WITH"]
    if toks and re.match(r"^P(256|384|521)$", toks[-1]):
        parts["curve"] = toks.pop()
    if toks and toks[0] in _SUITE_KEX:
        parts["kex"] = toks.pop(0)
        if toks and toks[0] in _SUITE_AUTH:
            parts["auth"] = toks.pop(0)
    if toks and (toks[-1] in _HASH_SUFFIX or toks[-1] == "SHA2"):
        last = toks.pop()
        parts["hash"] = _HASH_SUFFIX.get(last, last)
    # renames the policy needs: 3DES-EDE is 3DES; RC4's key length is not part of its name
    if toks[:2] == ["3DES", "EDE"]:
        toks = ["3DES"] + toks[2:]
    if toks[:1] == ["RC4"] and toks[1:2] in (["128"], ["40"], ["56"]):
        toks = ["RC4"] + toks[2:]
    parts["cipher"] = "-".join(toks)
    return parts


def _suite_rows(out, asset, name, tag, skip_ecdhe=False):
    """Rows for one TLS cipher suite. The authentication part (RSA / ECDSA) is
    not a row: the key that signs is the certificate's, and the certificate
    rows carry it with its size."""
    p = split_tls_suite(name)
    if not p["cipher"]:
        out.note("unrenamed", tag, name)
        out.alg(asset, "symmetric", name, tag)
        return
    if p["kex"] and p["kex"] not in ("PSK", "SRP"):
        if p["curve"]:
            out.alg(asset, "key_establishment", "%s-%s" % (p["kex"], p["curve"]), tag)
        elif not (skip_ecdhe and p["kex"] in ("ECDHE", "ECDH")):
            out.alg(asset, "key_establishment", p["kex"], tag)
    out.alg(asset, "symmetric", p["cipher"], tag)
    if p["hash"] == "SHA2":
        out.note("unsized", tag, name, "hash printed as sha2 with no size")
    elif p["hash"]:
        out.alg(asset, "hashing", p["hash"], tag)


# ── minimal DER reader: the size of a PUBLIC key when IOS prints only its bytes ──

_EC_CURVE_OIDS = {
    "2a8648ce3d030107": "P256", "2b81040022": "P384", "2b81040023": "P521",
}


def _der_tlv(buf, pos):
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    return tag, buf[pos:pos + length], pos + length


def public_key_token(hex_text):
    """'RSA-2048' / 'ECDSA-P384' from a DER SubjectPublicKeyInfo in hex, or ''."""
    try:
        buf = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", hex_text))
        _tag, spki, _end = _der_tlv(buf, 0)
        _tag, algid, pos = _der_tlv(spki, 0)
        _tag, oid, apos = _der_tlv(algid, 0)
        if oid.hex() == "2a864886f70d010101":           # rsaEncryption
            _tag, bits, _end = _der_tlv(spki, pos)
            _tag, rsakey, _end = _der_tlv(bits[1:], 0)
            _tag, modulus, _end = _der_tlv(rsakey, 0)
            return "RSA-%d" % int.from_bytes(modulus, "big").bit_length()
        if oid.hex() == "2a8648ce3d0201":               # id-ecPublicKey
            _tag, curve, _end = _der_tlv(algid, apos)
            return "ECDSA-" + _EC_CURVE_OIDS[curve.hex()]
    except Exception:  # noqa: BLE001 - any malformed input means "size not read"
        return ""
    return ""


# ── Cisco IOS / IOS-XE ───────────────────────────────────────────────────────

IOS_COMMANDS = (
    "show ip ssh",
    "show crypto key mypubkey all",
    "show crypto ikev2 proposal",
    "show crypto isakmp policy",
    "show crypto ipsec transform-set",
    "show crypto pki certificates verbose",
    "show ip http server secure status",
)


def _ios_ssh(text, out):
    # Cisco "Secure Shell Configuration Guide" (SSH algorithms for Common
    # Criteria certification): `show ip ssh` prints one comma-separated list
    # per line: "Hostkey Algorithms:", "Encryption Algorithms:",
    # "MAC Algorithms:", "KEX Algorithms:". Names are OpenSSH-style and are
    # copied as printed.
    lists = (
        ("KEX Algorithms", "ssh:kex", "key_establishment"),
        ("Hostkey Algorithms", "ssh:hostkey_algorithms", "signature"),
        ("Encryption Algorithms", "ssh:encryption", "symmetric"),
        ("MAC Algorithms", "ssh:mac", "hashing"),
    )
    for label, asset, usage in lists:
        m = re.search(r"^\s*%s\s*:\s*(\S.*)$" % re.escape(label), text, re.M | re.I)
        if not m:
            out.note("not_printed", "show ip ssh", label)
            continue
        for a in re.split(r"[,\s]+", m.group(1).strip()):
            out.alg(asset, usage, a, "ssh")
    # "IOS Keys in SECSH format(ssh-rsa, base64 encoded): <name>" / "Modulus Size : 2048 bits"
    kt = re.search(r"IOS Keys in SECSH format\(\s*([A-Za-z0-9\-]+)", text)
    mod = re.search(r"Modulus Size\s*:\s*(\d+)\s*bits", text)
    if kt and mod and kt.group(1).lower() == "ssh-rsa":
        out.alg("ssh:hostkey", "signature", "RSA-%s" % mod.group(1), "ssh")
    dh = re.search(r"Minimum expected Diffie Hellman key size\s*:\s*(\d+)", text)
    if dh:
        out.add("info|ssh_dh_min_bits|%s" % dh.group(1))


def _ios_mypubkey(text, out):
    # Cisco "Configure CA Signed Certificates with IOS XE PKI" (doc 220422):
    #   Key name: rsaKey
    #   Key type: RSA KEYS      2048 bits
    #   Key type: EC KEYS      p521 curve
    #    Usage: General Purpose Key | Signature Key | Encryption Key
    #    Key Data:
    #     30820122 300D0609 ...
    # Older IOS prints "Key type: RSA KEYS" with no size; the size is then read
    # from the public key bytes under "Key Data:".
    for block in re.split(r"(?m)^(?=\s*Key name\s*:)", text):
        nm_ = re.search(r"Key name\s*:\s*(\S+)", block)
        kt = re.search(r"Key type\s*:\s*(RSA|EC)\s+KEYS\s*(.*)$", block, re.M | re.I)
        if not nm_:
            continue
        asset = "key:" + nm_.group(1)
        if not kt:
            out.note("unparsed", "show crypto key mypubkey all", nm_.group(1))
            continue
        family, rest = kt.group(1).upper(), kt.group(2)
        tok = ""
        bits = re.search(r"(\d+)\s*bits?", rest)
        curve = re.search(r"p(256|384|521)\s*curve", rest, re.I)
        if family == "RSA" and bits:
            tok = "RSA-" + bits.group(1)
        elif family == "EC" and curve:
            tok = "ECDSA-P" + curve.group(1)
        else:
            data = re.search(r"Key Data\s*:\s*\n((?:[ \t]+[0-9A-Fa-f ]+\n?)+)", block)
            tok = public_key_token(data.group(1)) if data else ""
        if not tok:
            tok = "RSA" if family == "RSA" else "ECDSA"
            out.note("unsized", "show crypto key mypubkey all", nm_.group(1), "key size not printed")
        use = re.search(r"Usage\s*:\s*(.+)$", block, re.M)
        usage = "key_establishment" if use and "encryption" in use.group(1).lower() else "signature"
        out.alg(asset, usage, tok, "mypubkey")


_IKEV2_ENC = (
    (r"^AES-(CBC|GCM|CTR|CCM)-(128|192|256)$", r"AES-\2-\1"),   # size-after-mode -> size first
    (r"^3DES$", "3DES"), (r"^DES$", "DES"),
)
_IKEV2_HASH = {   # integrity transforms are HMACs (RFC 7296 section 3.3.2)
    "SHA512": "HMAC-SHA-512", "SHA384": "HMAC-SHA-384", "SHA256": "HMAC-SHA-256",
    "SHA1": "HMAC-SHA1", "SHA96": "HMAC-SHA1-96", "MD5": "HMAC-MD5", "MD596": "HMAC-MD5-96",
}


def _ios_ikev2(text, out):
    # Cisco IOS Security Command Reference, show crypto ikev2 proposal:
    #   IKEv2 proposal: pr1
    #        Encryption : 3DES AES-CBC-192
    #        Integrity  : MD596
    #        PRF        : MD5
    #        DH Group   : DH_GROUP_768_MODP/Group 1 DH_GROUP_1536_MODP/Group 5
    name = "default"
    for line in text.splitlines():
        m = re.match(r"\s*IKEv2 proposal\s*:\s*(\S+)", line)
        if m:
            name = m.group(1)
            continue
        m = re.match(r"\s*(Encryption|Integrity|PRF|DH Group)\s*:\s*(.*)$", line)
        if not m:
            continue
        asset = "ikev2:proposal:" + name
        field, value = m.group(1), m.group(2).strip()
        if field == "DH Group":
            groups = re.findall(r"Group\s+(\d+)", value)
            if not groups and value:
                out.note("unparsed", "show crypto ikev2 proposal", value)
            for g in groups:
                out.alg(asset, "key_establishment", ike_group_name(g, out, asset), "ikev2")
            continue
        for tok in value.split():
            up = tok.upper()
            if up == "NONE":        # an AEAD proposal has no separate integrity transform
                continue
            if field == "Encryption":
                alg = tok
                for pat, rep in _IKEV2_ENC:
                    if re.match(pat, up):
                        alg = re.sub(pat, rep, up)
                        break
                out.alg(asset, "symmetric", alg, "ikev2")
            elif field == "Integrity":
                out.alg(asset, "hashing", _IKEV2_HASH.get(up, tok), "ikev2")
            else:
                out.alg(asset, "hashing", "PRF-" + _IKEV2_HASH.get(up, tok), "ikev2")


def _ios_isakmp(text, out):
    # Cisco IOS Security Command Reference, show crypto isakmp policy:
    #   Protection suite of priority 15
    #        encryption algorithm:   AES - Advanced Encryption Standard (256 bit keys).
    #        hash algorithm:         Secure Hash Standard 2 (384 bit)
    #        authentication method:  Rivest-Shamir-Adleman Signature
    #        Diffie-Hellman group:   #14 (2048 bit)
    # IKEv1 "Secure Hash Standard" with no size is SHA-1 (RFC 2409 section 5).
    name = "default"
    for line in text.splitlines():
        m = re.match(r"\s*(?:Protection suite of priority\s+(\d+)|(Default protection suite))", line)
        if m:
            name = m.group(1) or "default"
            continue
        m = re.match(r"\s*(encryption algorithm|hash algorithm|authentication method|Diffie-Hellman group)\s*:\s*(.*)$", line)
        if not m:
            continue
        asset = "ikev1:policy:" + name
        field, value = m.group(1), m.group(2).strip()
        low = value.lower()
        if field == "encryption algorithm":
            bits = re.search(r"\((\d+) bit keys\)", value)
            if low.startswith("aes"):
                alg = "AES-" + bits.group(1) if bits else "AES"
            elif "three key triple des" in low or low.startswith("3des"):
                alg = "3DES"
            elif low.startswith("des"):
                alg = "DES"
            else:
                alg = value
                out.note("unrenamed", "show crypto isakmp policy", value)
            out.alg(asset, "symmetric", alg, "ikev1")
        elif field == "hash algorithm":
            bits = re.search(r"\((\d+) bit\)", value)
            if low.startswith("secure hash standard 2") and bits:
                alg = "SHA-" + bits.group(1)
            elif low.startswith("secure hash standard"):
                alg = "SHA1"
            elif low.startswith("message digest 5"):
                alg = "MD5"
            else:
                alg = value
                out.note("unrenamed", "show crypto isakmp policy", value)
            out.alg(asset, "hashing", alg, "ikev1")
        elif field == "authentication method":
            if "rivest-shamir-adleman" in low or low.startswith("rsa"):
                # the key and its size are in `show crypto key mypubkey all`
                out.alg(asset, "key_establishment" if "encryption" in low else "signature", "RSA", "ikev1")
            elif "ecdsa" in low:
                out.alg(asset, "signature", "ECDSA", "ikev1")
            elif "pre-shared" in low:
                out.add("info|%s|pre-shared key" % out.nm(asset + ":authentication", "ikev1"))
            else:
                out.alg(asset, "signature", value, "ikev1")
                out.note("unrenamed", "show crypto isakmp policy", value)
        else:
            g = re.search(r"#?\s*(\d+)", value)
            if g:
                out.alg(asset, "key_establishment", ike_group_name(g.group(1), out, asset), "ikev1")
            else:
                out.note("unparsed", "show crypto isakmp policy", value)


_ESP_HMAC = {"sha": "HMAC-SHA1", "md5": "HMAC-MD5", "sha256": "HMAC-SHA-256",
             "sha384": "HMAC-SHA-384", "sha512": "HMAC-SHA-512"}


def _aes(bits, mode=""):
    bits = bits or IOS_ESP_DEFAULT_AES_BITS
    return "-".join([p for p in ("AES", str(bits) if bits else "", mode) if p])


def _ios_transform_sets(text, out):
    # Cisco IOS Security Command Reference, show crypto ipsec transform-set:
    #   Transform set combined-des-md5: { esp-des esp-md5-hmac  }
    #      will negotiate = { Tunnel,  },
    # A key size follows the transform ("esp-gcm 256", "esp-aes 256") or sits
    # inside it ("esp-256-aes", the form this command has printed for AES).
    for m in re.finditer(r"Transform set\s+(\S+?)\s*:\s*\{([^}]*)\}", text):
        asset = "ipsec:transform-set:" + m.group(1)
        toks = m.group(2).split()
        i = 0
        while i < len(toks):
            printed = toks[i]
            t = printed.lower()
            size = ""
            if i + 1 < len(toks) and re.match(r"^(128|192|256)$", toks[i + 1]):
                size = toks[i + 1]
                i += 1
            i += 1
            inner = re.match(r"^esp-(128|192|256)-(aes|gcm|gmac)$", t)
            if inner:
                size, t = inner.group(1), "esp-" + inner.group(2)
            hm = re.match(r"^(?:esp|ah)-(sha|md5|sha256|sha384|sha512)-hmac$", t)
            if t == "esp-aes":
                out.alg(asset, "symmetric", _aes(size), "ipsec")
            elif t == "esp-gcm":
                out.alg(asset, "symmetric", _aes(size, "GCM"), "ipsec")
            elif t == "esp-gmac":
                out.alg(asset, "hashing", _aes(size, "GMAC"), "ipsec")
            elif t == "esp-3des":
                out.alg(asset, "symmetric", "3DES", "ipsec")
            elif t == "esp-des":
                out.alg(asset, "symmetric", "DES", "ipsec")
            elif hm:
                out.alg(asset, "hashing", _ESP_HMAC[hm.group(1)], "ipsec")
            elif t.startswith("comp-"):
                out.add("info|%s|%s" % (out.nm(asset + ":compression", "ipsec"), out.nm(t, "ipsec")))
            else:
                # esp-null, esp-seal, anything newer: as printed, the policy reports it
                out.alg(asset, "symmetric", printed, "ipsec")
                out.note("unrenamed", "show crypto ipsec transform-set", t)
            if t in ("esp-aes", "esp-gcm", "esp-gmac") and not size and not IOS_ESP_DEFAULT_AES_BITS:
                out.note("unsized", "show crypto ipsec transform-set", m.group(1), t + " printed with no key size")


def _ios_pki(text, out):
    # Cisco IOS Security Command Reference / PKI configuration guides,
    # show crypto pki certificates verbose:
    #   Certificate                      (or "CA Certificate", "Router Self-Signed Certificate")
    #     Certificate Serial Number (hex): 01
    #     Subject Key Info:
    #       Public Key Algorithm: rsaEncryption
    #       RSA Public Key: (2048 bit)
    #     Signature Algorithm: SHA256 with RSA Encryption
    #     Associated Trustpoints: TP-example
    # The EC form ("EC Public Key: (384 bit)") is an assumption by analogy; IOS
    # generates EC keys only on P-256, P-384 and P-521 (crypto key generate ec
    # keysize), so the size names the curve. Subject and issuer are not read.
    for block in re.split(r"(?m)^(?=\S.*Certificate\s*$)", text):
        serial = re.search(r"Certificate Serial Number(?: \(hex\))?\s*:\s*(\S+)", block)
        alg = re.search(r"Public Key Algorithm\s*:\s*(\S.*)$", block, re.M)
        if not serial:
            continue
        tp = re.search(r"Associated Trustpoints\s*:\s*(\S+)", block)
        asset = out.nm("pki:%s:%s" % (tp.group(1) if tp else "-", serial.group(1)), "pki")
        key = re.search(r"^\s*(RSA|EC|ECDSA|DSA)\s+Public Key\s*:\s*\((\d+) bit\)", block, re.M | re.I)
        sig = re.search(r"Signature Algorithm\s*:\s*(\S.*)$", block, re.M)
        if not alg and not key:
            out.add("cert|%s|unparsable|||" % asset)
            continue
        printed = alg.group(1).strip() if alg else ""
        family = (key.group(1).upper() if key else "") or ("RSA" if "rsa" in printed.lower() else "")
        bits = key.group(2) if key else ""
        curve = ""
        if family == "RSA":
            name = "rsaEncryption"
        elif family in ("EC", "ECDSA") or printed.lower().startswith("ec"):
            name = "id-ecPublicKey"
            curve = "P-" + bits if bits in ("256", "384", "521") else ""
        elif family == "DSA":
            name = "dsaEncryption"
        else:
            name = printed
        out.add("cert|%s|%s|%s|%s|%s" % (asset, out.nm(name, "pki"), bits, curve,
                                         out.nm(sig.group(1) if sig else "", "pki")))


def _ios_https(text, out):
    # Cisco "Disable TLS 1.1 on Catalyst 9000" (doc 223097) and the HTTP
    # Services command reference, show ip http server secure status:
    #   HTTP secure server status: Enabled
    #   HTTP secure server ciphersuite:  rsa-aes-cbc-sha2 ... tls13-aes256-gcm-sha384
    #   HTTP secure server TLS version:  TLSv1.3 TLSv1.2
    status = re.search(r"HTTP secure server status\s*:\s*(\S+)", text)
    out.add("info|https_server|%s" % out.nm(status.group(1).lower() if status else "not printed", "https"))
    if not status or status.group(1).lower() != "enabled":
        return
    suites = re.search(r"HTTP secure server ciphersuite\s*:\s*(.*)$", text, re.M)
    if suites:
        for s in suites.group(1).split():
            _suite_rows(out, "https:suite:" + s, s, "https")
    else:
        out.note("not_printed", "show ip http server secure status", "ciphersuite")
    vers = re.search(r"HTTP secure server TLS version\s*:\s*(.*)$", text, re.M)
    if vers and vers.group(1).strip():
        printed = vers.group(1).split()
        out.add("info|https_tls_versions|%s" % out.nm(" ".join(printed), "https"))
        out.add("tls13|https|%s" % ("yes" if "TLSv1.3" in printed else "no"))
    else:
        out.add("tls13|https|unknown")
        out.note("not_printed", "show ip http server secure status", "TLS version")


_IOS_SECTIONS = (
    ("show ip ssh", _ios_ssh),
    ("show crypto key mypubkey all", _ios_mypubkey),
    ("show crypto ikev2 proposal", _ios_ikev2),
    ("show crypto isakmp policy", _ios_isakmp),
    ("show crypto ipsec transform-set", _ios_transform_sets),
    ("show crypto pki certificates verbose", _ios_pki),
    ("show ip http server secure status", _ios_https),
)

# What IOS / IOS-XE prints INSTEAD of a show command's output when it does not run the command.
# A reply that holds one of these is a refusal (missing_cmd), never an empty answer: parsed as
# output it would give no row, and the class would look read and empty.
#   the CLI parser     "% Invalid input detected at '^' marker.", "% Incomplete command.",
#                      "% Ambiguous command: ...", "% Unknown command or computer name, ..."
#   AAA (TACACS+ command authorization, or a parser view without the command)
#                      "Command authorization failed." (no "%"), "% Authorization failed.",
#                      "Command rejected: ...", "% Permission denied", "% Access denied"
#   other errors       "% Error ...", "%<FACILITY> Error: ...", "ERROR: ..."
# The list is the error replies the cisco.ios terminal plugin treats as a failed command
# (plugins/terminal/ios.py, terminal_stderr_re: "% ?Error", "ERROR:", "invalid input",
# "(?:incomplete|ambiguous) command", "Command authorization failed", "Command Rejected:",
# "% Invalid", "% ?(\S+) ?Error:"), plus the AAA and parser forms above that it does not name.
# Matched at the start of a line only: `show crypto key mypubkey all` prints data lines that
# begin with "%" ("% Key pair was generated at: ..."), and they are output, not a refusal.
_IOS_REFUSAL = re.compile(
    r"^[ \t]*(?:"
    r"% ?(?:Invalid|Incomplete|Ambiguous|Unknown|Unrecognized)\b"
    r"|%?[ \t]*(?:Command )?authorization failed"
    r"|%?[ \t]*Command rejected"
    r"|%?[ \t]*(?:Permission|Access) denied"
    r"|%?[ \t]*Not authorized"
    r"|% ?Error\b"
    r"|% ?\S+ ?Error:"
    r"|ERROR:"
    r")",
    re.I | re.M)


def _ios_refused(text):
    """True when the reply is not the command's output: nothing came back, or IOS refused it."""
    return not isinstance(text, str) or bool(_IOS_REFUSAL.search(text))


def _parse_ios(raw):
    """raw: {command: output text, or None when the device refused the command}."""
    out = _Out()
    out.add("info|platform|ios")
    if not isinstance(raw, dict):
        out.note("unparsed", "ios", "collector result is not a mapping of command to output")
        out.add("end:skipped")
        return out.lines
    answered = 0
    for command, parser in _IOS_SECTIONS:
        text = raw.get(command)
        if _ios_refused(text):
            out.note("missing_cmd", command)
            continue
        answered += 1
        parser(text, out)
    # a device that answered nothing was not read: no end:ok, so no inventory
    out.add("end:ok" if answered else "end:skipped")
    return out.lines


# ── F5 BIG-IP (iControl REST, GET only) ──────────────────────────────────────
#
# Property names are the ones in F5's iControl REST API reference
# (https://clouddocs.f5.com/api/icontrol-rest/, pages APIRef_tm_ltm_virtual,
# APIRef_tm_ltm_profile_client-ssl, APIRef_tm_ltm_profile_server-ssl,
# APIRef_tm_ltm_cipher_group, APIRef_tm_ltm_cipher_rule, APIRef_tm_sys_file_ssl-cert,
# APIRef_tm_sys_file_ssl-key, APIRef_tm_sys_httpd, APIRef_tm_sys_sshd,
# APIRef_tm_net_ipsec_ike-peer, APIRef_tm_net_ipsec_ipsec-policy; read 2026-12-07).
# dhGroups and signatureAlgorithms of a cipher rule are the REST spelling of the tmsh
# properties dh-groups and signature-algorithms shown in F5's "Integrating PQC on the
# client-side" manual chapter (BIG-IP 17.5.1), which is also the source of the hybrid group
# names X25519KYBER768 (17.5.0 and later) and X25519MLKEM768 (17.5.1 and later). Group names
# are copied as the device prints them; none is renamed here.
#
# NOT RUN AGAINST A BIG-IP: tested against fixtures built from that documentation.

BIGIP_ENDPOINTS = (
    "ltm/virtual",
    "ltm/profile/client-ssl",
    "ltm/profile/server-ssl",
    "ltm/cipher/group",
    "ltm/cipher/rule",
    "sys/file/ssl-cert",
    "sys/file/ssl-key",
    "sys/httpd",
    "sys/sshd",
    "net/ipsec/ike-peer",
    "net/ipsec/ipsec-policy",
)

# A token of a cipher string that names ONE suite (F5 / OpenSSL spelling), as opposed to a
# keyword (DEFAULT, HIGH, ECDHE, ECDHE+AES-GCM) whose members depend on the software release.
_SUITE_CIPHER = re.compile(r"^(AES(128|256)(-(GCM|CBC|CCM|CCM8))?|DES-CBC3|3DES(-CBC)?|DES(-CBC)?|RC4|"
                           r"CAMELLIA(128|256)(-CBC)?|CHACHA20-POLY1305|NULL)$")


def _items(doc):
    """The objects of an iControl REST collection reply; a single-object reply is one item."""
    if not isinstance(doc, dict):
        return []
    items = doc.get("items")
    if isinstance(items, list):
        return [i for i in items if isinstance(i, dict)]
    return [] if "items" in doc else [doc]


def _path(obj):
    """fullPath of an object or of a reference ({name, partition}); '' when neither is stated."""
    if isinstance(obj, str):
        return obj
    if not isinstance(obj, dict):
        return ""
    if obj.get("fullPath"):
        return str(obj["fullPath"])
    if obj.get("name"):
        name = str(obj["name"])
        if name.startswith("/"):
            return name
        return "/%s/%s" % (obj.get("partition") or "Common", name)
    return ""


def _words(value):
    """A tmsh list as REST returns it: a JSON array, or the text '{ a b }' / 'a b'."""
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if str(v).strip()]
    if isinstance(value, str):
        return [w for w in re.split(r"[\s{}]+", value) if w]
    return []


def _stated(value):
    return isinstance(value, str) and value.strip() and value.strip().lower() != "none"


def _cipher_string_rows(out, asset, text, where, tag="tls", skip_ecdhe=False):
    """Rows for an OpenSSL-style cipher string (F5 `ciphers`, cipher rule `cipher`, httpd
    `ssl-ciphersuite`). Returns True when a TLS 1.3 suite is named.

    A token that names one suite gives the rows its name states. A token that excludes
    (! or -) is recorded, not a row. Any other token is a keyword: the configuration does not
    name its members, so it is emitted as printed (the policy reports it as unrecognised) with a
    note. The collector never expands a keyword from a table of its own.
    """
    tls13 = False
    excluded = []
    for tok in [t for t in re.split(r"[:,\s]+", text.strip()) if t]:
        if tok.startswith("@"):
            continue
        if tok[0] in "!-":
            excluded.append(tok)
            continue
        name = tok.lstrip("+")
        p = split_tls_suite(name)
        is13 = bool(re.match(r"^TLS(13|_?1_?3)?[-_]", name.upper())) and not p["kex"]
        if not (_SUITE_CIPHER.match(p["cipher"]) and (p["hash"] or is13)) or "+" in name:
            out.alg(asset, "symmetric", name, tag)
            out.note("unrenamed", where, name, "keyword, members not named in the configuration")
            continue
        if is13:
            tls13 = True
        elif p["kex"] in ("ECDHE", "ECDH") and skip_ecdhe:
            pass        # the cipher rule's dhGroups rows carry the groups ECDHE runs on
        elif p["kex"] and p["kex"] not in ("PSK", "SRP"):
            out.alg(asset, "key_establishment", p["kex"], tag)
        elif not p["kex"]:
            # a suite name with no key-exchange part below TLS 1.3 is RSA key transport
            out.alg(asset, "key_establishment", "RSA", tag)
        cipher = {"DES-CBC3": "3DES-CBC"}.get(p["cipher"], p["cipher"])
        cipher = re.sub(r"^(AES|CAMELLIA)(128|256)", r"\1-\2", cipher)
        out.alg(asset, "symmetric", cipher, tag)
        if p["hash"]:
            out.alg(asset, "hashing", p["hash"], tag)
    if excluded:
        out.add("info|%s|%s" % (out.nm(asset + ":excluded", tag), out.nm(" ".join(excluded), tag)))
    return tls13


def _list_rows(out, asset, text, usage, where, tag="tls"):
    """Rows for a colon-separated list of names (cipher rule dhGroups, signatureAlgorithms):
    each name as printed; DEFAULT is a keyword and is noted as one."""
    for tok in [t for t in re.split(r"[:,\s]+", text.strip()) if t]:
        if tok[0] in "!-":
            continue
        out.alg(asset, usage, tok, tag)
        if tok.upper() == "DEFAULT":
            out.note("unrenamed", where, tok, "keyword, members not named in the configuration")


def _bigip_version(raw):
    for doc in raw.values():
        if isinstance(doc, dict):
            m = re.search(r"[?&]ver=([0-9][0-9.]*)", str(doc.get("selfLink", "")))
            if m:
                return m.group(1)
    return ""


def _bigip_ssl_profile(out, kind, prof, groups, rules, raw):
    asset = "%s:%s" % (kind, _path(prof))
    where = "ltm profile %s" % ("client-ssl" if kind == "clientssl" else "server-ssl")
    named13 = False
    if _stated(prof.get("ciphers")):
        named13 = _cipher_string_rows(out, asset, prof["ciphers"], where + " ciphers") or named13
    group = prof.get("cipherGroup")
    if _stated(group):
        out.add("info|%s|%s" % (out.nm(asset + ":cipher_group", "tls"), out.nm(group, "tls")))
        g = groups.get(group if group.startswith("/") else "/Common/" + group)
        if g is None:
            out.note("not_read", "cipher group", group, "referenced by %s and not in the ltm cipher group reply" % asset)
        else:
            for ref in g.get("allow") or []:
                rname = _path(ref)
                r = rules.get(rname)
                if r is None:
                    out.note("not_read", "cipher rule", rname, "referenced by %s and not in the ltm cipher rule reply" % group)
                    continue
                if _stated(r.get("cipher")):
                    named13 = _cipher_string_rows(out, asset, r["cipher"], "ltm cipher rule cipher",
                                                  skip_ecdhe=_stated(r.get("dhGroups"))) or named13
                if _stated(r.get("dhGroups")):
                    _list_rows(out, asset, r["dhGroups"], "key_establishment", "ltm cipher rule dh-groups")
                else:
                    out.note("not_printed", "ltm cipher rule", rname, "dhGroups")
                if _stated(r.get("signatureAlgorithms")):
                    _list_rows(out, asset, r["signatureAlgorithms"], "signature", "ltm cipher rule signature-algorithms")
            other = ["%s=%s" % (k, " ".join(_path(x) for x in g.get(k) or [])) for k in ("exclude", "require") if g.get(k)]
            if other:
                out.add("info|%s|%s" % (out.nm(asset + ":cipher_group_rules", "tls"), out.nm("; ".join(other), "tls")))
    if not _stated(prof.get("ciphers")) and not _stated(group):
        out.note("not_printed", where, _path(prof), "ciphers and cipherGroup")
    opts = prof.get("tmOptions", prof.get("options"))
    if opts is None:
        out.note("not_printed", where, _path(prof), "tmOptions")
    else:
        out.add("info|%s|%s" % (out.nm(asset + ":options", "tls"), out.nm(" ".join(_words(opts)) or "none", "tls")))
    if kind == "clientssl":
        if opts is None:
            state = "unknown"
        elif "no-tlsv1.3" in [o.lower() for o in _words(opts)]:
            state = "no"
        else:
            # not disabled; "yes" only when the profile also names a TLS 1.3 suite
            state = "yes" if named13 else "unknown"
        out.add("tls13|%s|%s" % (out.nm(asset, "tls"), state))
    certs = []
    for ckc in prof.get("certKeyChain") or []:
        if isinstance(ckc, dict) and _stated(ckc.get("cert")):
            certs.append(ckc["cert"])
    if not certs and _stated(prof.get("cert")):
        certs.append(prof["cert"])
    if certs:
        out.add("info|%s|%s" % (out.nm(asset + ":certificates", "tls"), out.nm(" ".join(certs), "tls")))


def _bigip_tls(raw, out):
    groups = {_path(g): g for g in _items(raw.get("ltm/cipher/group"))}
    rules = {_path(r): r for r in _items(raw.get("ltm/cipher/rule"))}
    used = {"clientssl": {}, "serverssl": {}}
    have_virtuals = isinstance(raw.get("ltm/virtual"), dict)
    profiles = {"clientssl": {_path(p): p for p in _items(raw.get("ltm/profile/client-ssl"))},
                "serverssl": {_path(p): p for p in _items(raw.get("ltm/profile/server-ssl"))}}
    for vs in _items(raw.get("ltm/virtual")):
        ref = vs.get("profilesReference")
        if not isinstance(ref, dict) or not isinstance(ref.get("items"), list):
            out.note("not_read", "virtual server", _path(vs), "its profile list is not in the reply")
            continue
        for pr in ref["items"]:
            for kind in used:
                if _path(pr) in profiles[kind]:
                    used[kind].setdefault(_path(pr), []).append(_path(vs))
    for kind, endpoint in (("clientssl", "ltm/profile/client-ssl"), ("serverssl", "ltm/profile/server-ssl")):
        if not isinstance(raw.get(endpoint), dict):
            continue
        unattached = 0
        for name in sorted(profiles[kind]):
            vss = used[kind].get(name)
            # with the virtual server list unread, which profiles serve traffic is not known: all are reported
            if have_virtuals and not vss:
                unattached += 1
                continue
            _bigip_ssl_profile(out, kind, profiles[kind][name], groups, rules, raw)
            if vss:
                shown = " ".join(vss[:20]) + (" +%d more" % (len(vss) - 20) if len(vss) > 20 else "")
                out.add("info|%s|%s" % (out.nm("%s:%s:virtual_servers" % (kind, name), "tls"), out.nm(shown, "tls")))
        out.add("info|%s_profiles_not_on_a_virtual_server|%d" % (kind, unattached))


_F5_KEY_FAMILY = (("rsa", "RSA", "rsaEncryption"), ("ec", "ECDSA", "id-ecPublicKey"), ("dsa", "DSA", "dsaEncryption"))


def _bigip_certs(raw, out):
    certs = _items(raw.get("sys/file/ssl-cert"))
    for c in certs:
        asset = out.nm("cert:" + _path(c), "x509")
        kt = str(c.get("keyType") or "").lower()
        fam = next((f for f in _F5_KEY_FAMILY if kt.startswith(f[0])), None)
        bits = str(c.get("certificateKeySize") or "")
        curve = c.get("certificateKeyCurveName")
        curve = curve if _stated(curve) else ""
        if c.get("isBundle") in ("true", True):
            out.note("not_read", "certificate bundle", _path(c), "a bundle holds several certificates and the reply describes one")
        if not fam:
            out.add("cert|%s|unparsable|||" % asset)
            continue
        if fam[1] == "ECDSA" and not curve:
            curve = "P-" + bits if bits in ("256", "384", "521") else ""
        # sys file ssl-cert has no signature algorithm property: the last field stays empty
        out.add("cert|%s|%s|%s|%s|" % (asset, fam[2], bits if fam[1] != "ECDSA" else "", out.nm(curve, "x509")))
        if c.get("expirationString"):
            out.add("info|%s|%s" % (out.nm("expiry:" + asset, "x509"), out.nm(c["expirationString"], "x509")))
    if certs:
        out.note("not_printed", "sys file ssl-cert", "signature algorithm")


def _bigip_keys(raw, out):
    for k in _items(raw.get("sys/file/ssl-key")):
        asset = "key:" + _path(k)
        kt = str(k.get("keyType") or "").lower()
        fam = next((f for f in _F5_KEY_FAMILY if kt.startswith(f[0])), None)
        bits = str(k.get("keySize") or "")
        curve = k.get("curveName") if _stated(k.get("curveName")) else ""
        if not fam:
            out.note("unparsed", "sys file ssl-key", _path(k), "keyType")
            continue
        if fam[1] == "ECDSA":
            tok = "ECDSA-" + (curve or ("P" + bits if bits in ("256", "384", "521") else ""))
        else:
            tok = "%s-%s" % (fam[1], bits)
        if tok.endswith("-"):
            tok = fam[1]
            out.note("unsized", "sys file ssl-key", _path(k), "key size not printed")
        out.alg(asset, "signature", tok, "key")
        if _stated(k.get("securityType")):
            out.add("info|%s|%s" % (out.nm(asset + ":security_type", "key"), out.nm(k["securityType"], "key")))


def _bigip_httpd(raw, out):
    doc = raw.get("sys/httpd")
    if not isinstance(doc, dict):
        return
    if _stated(doc.get("sslCiphersuite")):
        _cipher_string_rows(out, "mgmt:httpd", doc["sslCiphersuite"], "sys httpd ssl-ciphersuite")
    else:
        out.note("not_printed", "sys httpd", "sslCiphersuite")
    proto = doc.get("sslProtocol")
    if _stated(proto):
        out.add("info|httpd_ssl_protocol|%s" % out.nm(proto, "tls"))
        toks = proto.split()
        if "-TLSv1.3" in toks:
            state = "no"
        elif "TLSv1.3" in toks or "+TLSv1.3" in toks:
            state = "yes"
        else:
            state = "unknown"       # "all": what it includes depends on the release
        out.add("tls13|mgmt:httpd|%s" % state)
    else:
        out.add("tls13|mgmt:httpd|unknown")
        out.note("not_printed", "sys httpd", "sslProtocol")
    if _stated(doc.get("sslCertfile")):
        out.add("info|httpd_certificate|%s" % out.nm(doc["sslCertfile"], "tls"))


_SSHD_LISTS = {"ciphers": ("ssh:encryption", "symmetric"), "macs": ("ssh:mac", "hashing"),
               "hostkeyalgorithms": ("ssh:hostkey_algorithms", "signature")}


def _bigip_sshd(raw, out):
    doc = raw.get("sys/sshd")
    if not isinstance(doc, dict):
        return
    # `include` is sshd_config text; with no directive there the daemon's own defaults apply,
    # and the configuration does not print them
    found = set()
    inc = doc.get("include") if _stated(doc.get("include")) else ""
    for line in re.split(r"[\r\n]+|\\n", inc):
        m = re.match(r"\s*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms)\s+(\S.*)$", line, re.I)
        if not m:
            continue
        key = m.group(1).lower()
        found.add(key)
        for a in [x for x in re.split(r"[,\s]+", m.group(2).strip()) if x]:
            if key == "kexalgorithms":
                out.add("kex|%s" % out.nm(a, "ssh"))
            else:
                out.alg(_SSHD_LISTS[key][0], _SSHD_LISTS[key][1], a, "ssh")
    for key, label in (("kexalgorithms", "KexAlgorithms"), ("ciphers", "Ciphers"), ("macs", "MACs")):
        if key not in found:
            out.note("not_printed", "sys sshd include", label)
    if doc.get("fipsCipherVersion") not in (None, ""):
        out.add("info|sshd_fips_cipher_version|%s" % out.nm(doc["fipsCipherVersion"], "ssh"))


_IKE_HASH = {"md5": "MD5", "sha1": "SHA1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
_IKE_HMAC = {"md5": "HMAC-MD5", "sha1": "HMAC-SHA1", "sha256": "HMAC-SHA-256", "sha384": "HMAC-SHA-384",
             "sha512": "HMAC-SHA-512"}


def _f5_cipher(out, asset, value, where):
    """aes256 -> AES-256, aes-gcm256 -> AES-256-GCM, 3des -> 3DES; anything else as printed."""
    v = str(value).lower()
    m = re.match(r"^aes(?:-(gcm|gmac))?(128|192|256)?$", v)
    if m:
        if not m.group(2):
            out.note("unsized", where, asset, "%s printed with no key size" % v)
        return "-".join([x for x in ("AES", m.group(2), (m.group(1) or "").upper()) if x])
    return {"3des": "3DES", "des": "DES"}.get(v, str(value))


def _f5_group(out, asset, value):
    m = re.match(r"^(modp|ecp)(\d+)$", str(value).lower())
    return "%s-%s" % (m.group(1).upper(), m.group(2)) if m else str(value)


def _bigip_ipsec(raw, out):
    for peer in _items(raw.get("net/ipsec/ike-peer")):
        asset = "ike:peer:" + _path(peer)
        where = "net ipsec ike-peer"
        versions = [v.lower() for v in _words(peer.get("version"))]
        out.add("info|%s|%s" % (out.nm(asset + ":version", "ike"), out.nm(" ".join(versions) or "not printed", "ike")))
        if peer.get("phase1EncryptAlgorithm"):
            out.alg(asset, "symmetric", _f5_cipher(out, asset, peer["phase1EncryptAlgorithm"], where), "ike")
        if peer.get("phase1HashAlgorithm"):
            h = str(peer["phase1HashAlgorithm"])
            out.alg(asset, "hashing", (_IKE_HMAC if "v2" in versions else _IKE_HASH).get(h.lower(), h), "ike")
        if peer.get("prf") and "v2" in versions:
            h = str(peer["prf"])
            out.alg(asset, "hashing", "PRF-" + _IKE_HMAC.get(h.lower(), h), "ike")
        if peer.get("phase1PerfectForwardSecrecy"):
            out.alg(asset, "key_establishment", _f5_group(out, asset, peer["phase1PerfectForwardSecrecy"]), "ike")
        auth = str(peer.get("phase1AuthMethod") or "").lower()
        m = re.match(r"^ecdsa-(256|384|521)$", auth)
        if auth == "pre-shared-key":
            out.add("info|%s|pre-shared key" % out.nm(asset + ":authentication", "ike"))   # the key is never read
        elif auth == "rsa-signature":
            out.alg(asset, "signature", "RSA", "ike")          # the size is on the certificate row
        elif auth == "dss":
            out.alg(asset, "signature", "DSA", "ike")
        elif m:
            out.alg(asset, "signature", "ECDSA-P" + m.group(1), "ike")
        elif auth:
            out.alg(asset, "signature", peer["phase1AuthMethod"], "ike")
            out.note("unrenamed", where, peer["phase1AuthMethod"])
        for field in ("phase1EncryptAlgorithm", "phase1HashAlgorithm", "phase1PerfectForwardSecrecy", "phase1AuthMethod"):
            if not peer.get(field):
                out.note("not_printed", where, _path(peer), field)
    for pol in _items(raw.get("net/ipsec/ipsec-policy")):
        asset = "ipsec:policy:" + _path(pol)
        where = "net ipsec ipsec-policy"
        enc = str(pol.get("ikePhase2EncryptAlgorithm") or "")
        auth = str(pol.get("ikePhase2AuthAlgorithm") or "")
        if str(pol.get("protocol") or "esp").lower() != "ah":
            if enc:
                out.alg(asset, "symmetric", _f5_cipher(out, asset, enc, where), "ike")
            else:
                out.note("not_printed", where, _path(pol), "ikePhase2EncryptAlgorithm")
        if not auth:
            out.note("not_printed", where, _path(pol), "ikePhase2AuthAlgorithm")
        elif re.match(r"^aes-gmac", auth.lower()):
            out.alg(asset, "hashing", _f5_cipher(out, asset, auth, where), "ike")
        elif re.match(r"^aes-gcm", auth.lower()):
            if auth.lower() != enc.lower():       # with AES-GCM the cipher authenticates; same name, one row
                out.alg(asset, "symmetric", _f5_cipher(out, asset, auth, where), "ike")
        else:
            out.alg(asset, "hashing", _IKE_HMAC.get(auth.lower(), auth), "ike")
        pfs = str(pol.get("ikePhase2PerfectForwardSecrecy") or "")
        if pfs.lower() in ("", "none"):
            out.add("info|%s|%s" % (out.nm(asset + ":pfs", "ike"), "none" if pfs else "not printed"))
        else:
            out.alg(asset, "key_establishment", _f5_group(out, asset, pfs), "ike")


_BIGIP_SECTIONS = (_bigip_tls, _bigip_certs, _bigip_keys, _bigip_httpd, _bigip_sshd, _bigip_ipsec)


def _parse_bigip(raw):
    """raw: {endpoint (BIGIP_ENDPOINTS): the JSON reply of GET /mgmt/tm/<endpoint>, or None
    when the device did not return it}."""
    out = _Out()
    out.add("info|platform|bigip")
    if not isinstance(raw, dict):
        out.note("unparsed", "bigip", "collector result is not a mapping of endpoint to reply")
        out.add("end:skipped")
        return out.lines
    answered = 0
    for endpoint in BIGIP_ENDPOINTS:
        if isinstance(raw.get(endpoint), dict):
            answered += 1
        else:
            out.note("missing_cmd", "GET /mgmt/tm/" + endpoint)
    version = _bigip_version(raw)
    if version:
        out.add("info|tmos_version|%s" % out.nm(version, "bigip"))
    for section in _BIGIP_SECTIONS:
        try:
            section(raw, out)
        except Exception as exc:  # noqa: BLE001 - a reply in an unexpected shape is evidence missing, never a crash
            out.note("section_error", section.__name__.lstrip("_"), type(exc).__name__)
    # a device that returned nothing was not read: no end:ok, so no inventory
    out.add("end:ok" if answered else "end:skipped")
    return out.lines


# ── Palo Alto PAN-OS (XML API, operational show commands only) ──────────────
#
# Element names, with their source (read 2026-12-07):
#   ssl-tls-service-profile, profiles/decryption (ssl-protocol-settings), network/ike/
#   crypto-profiles/ike-crypto-profiles and ipsec-crypto-profiles, network/ike/gateway,
#   certificate: Palo Alto Networks' own object specifications,
#   github.com/PaloAltoNetworks/pan-os-codegen, specs/ (the source of its Terraform provider).
#   deviceconfig/system/ssh/profiles/mgmt-profiles/server-profiles (ciphers, kex, mac,
#   default-hostkey key-type) and deviceconfig/system/ssh/mgmt/server-profile: PAN-OS 11.1 CLI
#   Quick Start, "Refresh SSH Keys and Configure Key Options for Management Interface
#   Connection" (the set commands are the configuration path).
#   IKEv2 post-quantum settings: the FEATURES are in Palo Alto's Quantum Security
#   administration guide (RFC 8784 PPK on the IKE gateway, PAN-OS 11.1; RFC 9370 additional
#   key exchange rounds 1-7 on the IKE and IPsec crypto profiles and "Enable Post-Quantum Key
#   Exchange" on the gateway, PAN-OS 11.2). That guide shows the web interface only. The
#   ELEMENT names used here (protocol/ikev2/pq-ppk with enabled, negotiation-mode, keys;
#   protocol/ikev2/pq-kem with enable, block-vulnerable-cipher; ake/ake-1..ake-7) were NOT
#   found in vendor documentation: they are taken from an open-source PAN-OS configuration
#   parser (github.com/hunt41lb/atlas, lib/panw-parser). Because of that, any element under an
#   IKE gateway's ikev2 block or under a crypto profile that this parser has no reader for is
#   reported by name as an unparsed note, so a setting spelt differently is on record and not
#   silently missed. The names of the KEMs in a round are copied as the device prints them.
#
# The running configuration holds password hashes, pre-shared keys and private keys. This
# parser copies algorithm names, object names and certificate public parts only.
#
# NOT RUN AGAINST A FIREWALL: tested against fixtures built from that documentation.

PANOS_COMMANDS = ("show config running", "show system info")

_SIG_OIDS = {
    "2a864886f70d010104": "md5WithRSAEncryption", "2a864886f70d010105": "sha1WithRSAEncryption",
    "2a864886f70d01010b": "sha256WithRSAEncryption", "2a864886f70d01010c": "sha384WithRSAEncryption",
    "2a864886f70d01010d": "sha512WithRSAEncryption", "2a864886f70d01010e": "sha224WithRSAEncryption",
    "2a864886f70d01010a": "rsassaPss",
    "2a8648ce3d0401": "ecdsa-with-SHA1", "2a8648ce3d040301": "ecdsa-with-SHA224",
    "2a8648ce3d040302": "ecdsa-with-SHA256", "2a8648ce3d040303": "ecdsa-with-SHA384",
    "2a8648ce3d040304": "ecdsa-with-SHA512",
    "2b6570": "ED25519", "2b6571": "ED448",
    "608648016503040311": "ML-DSA-44", "608648016503040312": "ML-DSA-65", "608648016503040313": "ML-DSA-87",
}


def _der_raw(buf, pos):
    """(tag, whole TLV bytes, content bytes, next position)"""
    tag, content, end = _der_tlv(buf, pos)
    return tag, buf[pos:end], content, end


def certificate_fields(pem):
    """(key algorithm, bits, curve, signature algorithm) of an X.509 certificate in PEM, in the
    spelling of the cert| line; None when it cannot be read. Public part only."""
    import base64
    try:
        m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S)
        der = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
        _tag, _raw, cert, _end = _der_raw(der, 0)
        _tag, _raw, tbs, pos = _der_raw(cert, 0)
        _tag, _raw, sigalg, _end = _der_raw(cert, pos)
        _tag, _raw, sigoid, _end = _der_raw(sigalg, 0)
        pos = 0
        tag, _raw, _c, nxt = _der_raw(tbs, pos)
        if tag == 0xA0:                     # [0] version
            pos = nxt
        for _skip in range(5):              # serial, signature, issuer, validity, subject
            _tag, _raw, _c, pos = _der_raw(tbs, pos)
        _tag, spki, _c, _end = _der_raw(tbs, pos)
        tok = public_key_token(spki.hex())
        sig = _SIG_OIDS.get(sigoid.hex(), "")
        if tok.startswith("RSA-"):
            return ("rsaEncryption", tok[4:], "", sig)
        if tok.startswith("ECDSA-P"):
            return ("id-ecPublicKey", "", "P-" + tok[7:], sig)
    except Exception:  # noqa: BLE001 - any malformed input means "not read"
        return None
    return None


def _xml_root(text):
    """The parsed reply, or None. A document that declares a DTD or an entity is refused."""
    if not isinstance(text, str) or "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        try:
            from defusedxml import ElementTree as ET
        except ImportError:
            from xml.etree import ElementTree as ET
        root = ET.fromstring(text.encode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if root.tag == "response" and root.get("status") != "success":
        return None
    return root


def _members(el, name):
    node = el.find(name) if el is not None else None
    if node is None:
        return None
    vals = [m.text.strip() for m in node.findall("member") if m.text and m.text.strip()]
    if not vals and node.text and node.text.strip():
        vals = [node.text.strip()]
    return vals


def _text(el, path):
    node = el.find(path) if el is not None else None
    return node.text.strip() if node is not None and node.text and node.text.strip() else ""


_PAN_FLAGS = (
    ("keyxchg-algo-rsa", "key_establishment", "RSA"), ("keyxchg-algo-dhe", "key_establishment", "DHE"),
    ("keyxchg-algo-ecdhe", "key_establishment", "ECDHE"),
    ("enc-algo-3des", "symmetric", "3DES"), ("enc-algo-rc4", "symmetric", "RC4"),
    ("enc-algo-aes-128-cbc", "symmetric", "AES-128-CBC"), ("enc-algo-aes-256-cbc", "symmetric", "AES-256-CBC"),
    ("enc-algo-aes-128-gcm", "symmetric", "AES-128-GCM"), ("enc-algo-aes-256-gcm", "symmetric", "AES-256-GCM"),
    ("enc-algo-chacha20-poly1305", "symmetric", "CHACHA20-POLY1305"),
    ("auth-algo-md5", "hashing", "MD5"), ("auth-algo-sha1", "hashing", "SHA1"),
    ("auth-algo-sha256", "hashing", "SHA256"), ("auth-algo-sha384", "hashing", "SHA384"),
)
_PAN_FLAG_NAMES = {f[0] for f in _PAN_FLAGS}


def _panos_protocol_settings(out, asset, settings, where):
    """ssl-tls-service-profile/protocol-settings and decryption/ssl-protocol-settings: one
    yes/no element per algorithm. The running configuration prints an element only when it was
    set; an algorithm whose element is absent is at the release's default, which the
    configuration does not state, so it is noted and never assumed."""
    if settings is None:
        out.note("not_printed", where, asset, "protocol settings, every algorithm at the release default")
        out.add("tls13|%s|unknown" % out.nm(asset, "tls"))
        return
    absent = []
    for element, usage, name in _PAN_FLAGS:
        v = _text(settings, element).lower()
        if v == "yes":
            out.alg(asset, usage, name, "tls")
        elif v != "no":
            absent.append(element)
    for child in list(settings):
        if child.tag not in _PAN_FLAG_NAMES and child.tag not in ("min-version", "max-version"):
            out.note("unparsed", where, asset, child.tag)
    if absent:
        out.note("not_printed", where, asset, " ".join(absent))
    lo, hi = _text(settings, "min-version"), _text(settings, "max-version")
    out.add("info|%s|min=%s max=%s" % (out.nm(asset + ":tls_versions", "tls"),
                                       out.nm(lo or "not printed", "tls"), out.nm(hi or "not printed", "tls")))
    # "max" is the highest version the release supports, which the configuration does not name
    state = "yes" if hi == "tls1-3" else ("no" if hi in ("tls1-0", "tls1-1", "tls1-2") else "unknown")
    out.add("tls13|%s|%s" % (out.nm(asset, "tls"), state))


def _pan_scopes(root):
    """(label, element) of every place that holds shared or per-vsys objects."""
    cfg = root if root.tag == "config" else root.find(".//config")
    scopes = []
    if cfg is None:
        return None, scopes
    shared = cfg.find("shared")
    if shared is not None:
        scopes.append(("shared", shared))
    for dev in cfg.findall("devices/entry"):
        for vsys in dev.findall("vsys/entry"):
            scopes.append((vsys.get("name") or "vsys", vsys))
    return cfg, scopes


def _panos_tls(cfg, scopes, out):
    mgmt = [_text(dev, "deviceconfig/system/ssl-tls-service-profile") for dev in cfg.findall("devices/entry")]
    for label, scope in scopes:
        for prof in scope.findall("ssl-tls-service-profile/entry"):
            asset = "ssl-tls-service-profile:%s:%s" % (label, prof.get("name"))
            _panos_protocol_settings(out, asset, prof.find("protocol-settings"), "ssl-tls-service-profile")
            cert = _text(prof, "certificate")
            if cert:
                out.add("info|%s|%s" % (out.nm(asset + ":certificate", "tls"), out.nm(cert, "tls")))
        for prof in scope.findall("profiles/decryption/entry"):
            asset = "decryption-profile:%s:%s" % (label, prof.get("name"))
            _panos_protocol_settings(out, asset, prof.find("ssl-protocol-settings"), "decryption profile")
    out.add("info|mgmt_ssl_tls_service_profile|%s" % out.nm(" ".join(m for m in mgmt if m) or "none set", "tls"))


def _panos_certs(cfg, scopes, out):
    for label, scope in scopes:
        for c in scope.findall("certificate/entry"):
            asset = out.nm("certificate:%s:%s" % (label, c.get("name")), "x509")
            fields = certificate_fields(_text(c, "public-key"))
            alg = _text(c, "algorithm")
            if fields:
                out.add("cert|%s|%s|%s|%s|%s" % ((asset,) + fields))
                if not fields[3]:
                    out.note("unparsed", "certificate", asset, "signature algorithm")
            elif alg:
                # the element states the key type only: a row with no size, and a note
                out.alg(asset, "signature", {"EC": "ECDSA"}.get(alg.upper(), alg.upper()), "x509")
                out.note("unsized", "certificate", asset, "public-key not readable, key size and signature algorithm not read")
            else:
                out.add("cert|%s|unparsable|||" % asset)
            exp = _text(c, "not-valid-after")
            if exp:
                out.add("info|%s|%s" % (out.nm("expiry:" + asset, "x509"), out.nm(exp, "x509")))


def _pan_group(out, asset, value):
    m = re.match(r"^group(\d+)$", value.lower())
    return ike_group_name(m.group(1), out, asset) if m else value


def _pan_cipher(value):
    v = value.lower()
    return {"3des": "3DES", "des": "DES"}.get(v, value.upper() if v.startswith("aes-") else value)


def _pan_ake(out, asset, profile, where):
    ake = profile.find("ake")
    if ake is None:
        return
    for rnd in list(ake):
        if not re.match(r"^ake-[1-7]$", rnd.tag):
            out.note("unparsed", where, asset, "ake/" + rnd.tag)
            continue
        vals = [m.text.strip() for m in rnd.findall("member") if m.text and m.text.strip()]
        if not vals and rnd.text and rnd.text.strip():
            vals = [rnd.text.strip()]
        for v in vals:
            if v.lower() != "none":
                out.alg("%s:%s" % (asset, rnd.tag), "key_establishment", _pan_group(out, asset, v), "ike")


def _panos_ike(cfg, scopes, out):
    for dev in cfg.findall("devices/entry"):
        ike = dev.find("network/ike")
        if ike is None:
            continue
        for prof in ike.findall("crypto-profiles/ike-crypto-profiles/entry"):
            asset = "ike-crypto-profile:%s" % prof.get("name")
            where = "ike crypto profile"
            for v in _members(prof, "encryption") or []:
                out.alg(asset, "symmetric", _pan_cipher(v), "ike")
            for v in _members(prof, "hash") or []:
                if v.lower() != "non-auth":            # an AEAD proposal has no separate integrity transform
                    out.alg(asset, "hashing", _IKE_HMAC.get(v.lower(), v), "ike")
            for v in _members(prof, "dh-group") or []:
                out.alg(asset, "key_establishment", _pan_group(out, asset, v), "ike")
            for field in ("encryption", "hash", "dh-group"):
                if _members(prof, field) is None:
                    out.note("not_printed", where, asset, field)
            _pan_ake(out, asset, prof, where)
            for child in list(prof):
                if child.tag not in ("encryption", "hash", "dh-group", "ake", "lifetime", "authentication-multiple"):
                    out.note("unparsed", where, asset, child.tag)
        for prof in ike.findall("crypto-profiles/ipsec-crypto-profiles/entry"):
            asset = "ipsec-crypto-profile:%s" % prof.get("name")
            where = "ipsec crypto profile"
            for proto in ("esp", "ah"):
                node = prof.find(proto)
                if node is None:
                    continue
                for v in _members(node, "encryption") or []:
                    out.alg(asset, "symmetric", _pan_cipher(v), "ike")
                for v in _members(node, "authentication") or []:
                    if v.lower() != "none":
                        out.alg(asset, "hashing", _IKE_HMAC.get(v.lower(), v), "ike")
            if prof.find("esp") is None and prof.find("ah") is None:
                out.note("not_printed", where, asset, "esp and ah")
            g = _text(prof, "dh-group")
            if g and g.lower() != "no-pfs":
                out.alg(asset, "key_establishment", _pan_group(out, asset, g), "ike")
            else:
                out.add("info|%s|%s" % (out.nm(asset + ":pfs", "ike"), out.nm(g or "not printed", "ike")))
            _pan_ake(out, asset, prof, where)
            for child in list(prof):
                if child.tag not in ("esp", "ah", "dh-group", "ake", "lifetime", "lifesize"):
                    out.note("unparsed", where, asset, child.tag)
        for gw in ike.findall("gateway/entry"):
            asset = "ike-gateway:%s" % gw.get("name")
            where = "ike gateway"
            out.add("info|%s|%s" % (out.nm(asset + ":version", "ike"),
                                    out.nm(_text(gw, "protocol/version") or "not printed", "ike")))
            profs = [_text(gw, "protocol/%s/ike-crypto-profile" % v) for v in ("ikev1", "ikev2")]
            out.add("info|%s|%s" % (out.nm(asset + ":ike_crypto_profile", "ike"),
                                    out.nm(" ".join(p for p in profs if p) or "not printed", "ike")))
            if gw.find("authentication/pre-shared-key") is not None:
                out.add("info|%s|pre-shared key" % out.nm(asset + ":authentication", "ike"))   # the key is never read
            cert = _text(gw, "authentication/certificate/local-certificate/name")
            if cert:
                out.add("info|%s|certificate %s" % (out.nm(asset + ":authentication", "ike"), out.nm(cert, "ike")))
            v2 = gw.find("protocol/ikev2")
            ppk = v2.find("pq-ppk") if v2 is not None else None
            if ppk is None:
                out.add("info|%s|not configured" % out.nm(asset + ":pq_ppk", "ike"))
            else:
                # RFC 8784: whether it is on, the negotiation mode and how many keys; never a key
                out.add("info|%s|enabled=%s negotiation-mode=%s keys=%d" % (
                    out.nm(asset + ":pq_ppk", "ike"), out.nm(_text(ppk, "enabled") or "not printed", "ike"),
                    out.nm(_text(ppk, "negotiation-mode") or "not printed", "ike"), len(ppk.findall("keys/entry"))))
            kem = v2.find("pq-kem") if v2 is not None else None
            if kem is None:
                out.add("info|%s|not configured" % out.nm(asset + ":pq_kem", "ike"))
            else:
                out.add("info|%s|enable=%s block-vulnerable-cipher=%s" % (
                    out.nm(asset + ":pq_kem", "ike"), out.nm(_text(kem, "enable") or "not printed", "ike"),
                    out.nm(_text(kem, "block-vulnerable-cipher") or "not printed", "ike")))
            for child in (list(v2) if v2 is not None else []):
                if child.tag not in ("pq-ppk", "pq-kem", "ike-crypto-profile", "dpd", "require-cookie", "ikev2-fragment"):
                    out.note("unparsed", where, asset, "ikev2/" + child.tag)


def _panos_ssh(cfg, scopes, out):
    for dev in cfg.findall("devices/entry"):
        ssh = dev.find("deviceconfig/system/ssh")
        active = _text(ssh, "mgmt/server-profile") if ssh is not None else ""
        if not active:
            # with no profile selected the management SSH service runs on the release defaults
            out.note("not_printed", "deviceconfig system ssh", "mgmt server-profile")
            continue
        out.add("info|mgmt_ssh_server_profile|%s" % out.nm(active, "ssh"))
        prof = None
        for e in ssh.findall("profiles/mgmt-profiles/server-profiles/entry"):
            if e.get("name") == active:
                prof = e
        if prof is None:
            out.note("not_read", "ssh service profile", active, "selected for management and not in the configuration")
            continue
        for element, label in (("kex", "kex"), ("ciphers", "ciphers"), ("mac", "mac")):
            vals = _members(prof, element)
            if vals is None:
                out.note("not_printed", "ssh service profile", active, label)
                continue
            for v in vals:
                if element == "kex":
                    out.add("kex|%s" % out.nm(v, "ssh"))
                elif element == "ciphers":
                    out.alg("ssh:encryption", "symmetric", v, "ssh")
                else:
                    out.alg("ssh:mac", "hashing", v, "ssh")
        kt = prof.find("default-hostkey/key-type")
        kinds = list(kt) if kt is not None else []
        if not kinds:
            out.note("not_printed", "ssh service profile", active, "default-hostkey")
        for k in kinds:
            out.add("sshkey|%s|%s|%s" % (out.nm("ssh:mgmt:hostkey", "ssh"), out.nm(k.tag.upper(), "ssh"),
                                         out.nm((k.text or "").strip(), "ssh")))


_PANOS_SECTIONS = (_panos_tls, _panos_certs, _panos_ike, _panos_ssh)


def _parse_panos(raw):
    """raw: {command (PANOS_COMMANDS): the XML API reply text, or None when it was not returned}."""
    out = _Out()
    out.add("info|platform|panos")
    if not isinstance(raw, dict):
        out.note("unparsed", "panos", "collector result is not a mapping of command to reply")
        out.add("end:skipped")
        return out.lines
    info = _xml_root(raw.get("show system info"))
    if info is None:
        out.note("missing_cmd", "show system info")
    else:
        for key in ("sw-version", "model"):
            v = _text(info, ".//system/" + key)
            if v:
                out.add("info|%s|%s" % (key.replace("-", "_"), out.nm(v, "panos")))
    root = _xml_root(raw.get("show config running"))
    cfg, scopes = _pan_scopes(root) if root is not None else (None, [])
    if cfg is None:
        # without the configuration nothing was read: no end:ok, so no inventory
        out.note("missing_cmd", "show config running")
        out.add("end:skipped")
        return out.lines
    for section in _PANOS_SECTIONS:
        try:
            section(cfg, scopes, out)
        except Exception as exc:  # noqa: BLE001 - an unexpected shape is evidence missing, never a crash
            out.note("section_error", section.__name__.lstrip("_"), type(exc).__name__)
    out.add("end:ok")
    return out.lines


# ── Windows (Schannel, certificate store, OpenSSH for Windows) ───────────────

# Microsoft Learn, "Protocols in TLS/SSL (Schannel SSP)": TLS 1.3 is supported
# from Windows 11 and Windows Server 2022 (build 20348); earlier releases do
# not support it whatever the registry says.
WINDOWS_TLS13_MIN_BUILD = 20348

_PASS_THROUGH = ("cert", "sshkey", "kex", "missing_cmd", "truncated", "unsafe_name",
                 "sshd_t_unavailable", "untrusted_path", "section_error", "not_read", "info")
_SSHCFG = {"ciphers": ("ssh:encryption", "symmetric"), "macs": ("ssh:mac", "hashing"),
           "hostkeyalgorithms": ("ssh:hostkey_algorithms", "signature")}


def _parse_windows(raw):
    """raw: the lines ansible/tasks/collect_pqc_windows_facts.yml emitted.

    suite|<name>          Get-TlsCipherSuite (IANA suite name)
    curve|<name>          Get-TlsEccCurve, in preference order
    proto|<protocol>|<Server|Client>|<Enabled>|<DisabledByDefault>   Schannel registry
    os_build|<n>          sshcfg|<ciphers|macs|hostkeyalgorithms>|<algorithm>
    cert / sshkey / kex / notes: already in the protocol, copied.
    """
    out = _Out()
    out.add("info|platform|windows")
    lines = [str(x) for x in raw] if isinstance(raw, (list, tuple)) else []
    curves = [l.split("|")[1] for l in lines if l.startswith("curve|") and len(l.split("|")) > 1 and l.split("|")[1]]
    suites = []
    build = None
    tls13_server_enabled = ""
    protos = []
    for l in lines:
        p = l.split("|")
        tag = p[0]
        if tag in _PASS_THROUGH:
            out.add(l)
        elif tag == "suite" and len(p) >= 2 and p[1]:
            suites.append(p[1])
            # with the curve list collected, ECDHE is carried by the curve rows
            _suite_rows(out, "schannel:suite:" + p[1], p[1], "suite", skip_ecdhe=bool(curves))
        elif tag == "curve" and len(p) >= 2 and p[1]:
            out.alg("schannel:ecc_curves", "key_establishment", p[1], "curve")
        elif tag == "os_build" and len(p) >= 2:
            out.add("info|os_build|%s" % p[1])
            build = int(p[1]) if p[1].isdigit() else None
        elif tag == "proto" and len(p) >= 5:
            protos.append("%s/%s:enabled=%s,disabled_by_default=%s" % (p[1], p[2], p[3] or "os default", p[4] or "os default"))
            if p[1] == "TLS 1.3" and p[2] == "Server":
                tls13_server_enabled = p[3]
        elif tag == "sshcfg" and len(p) >= 3 and p[1] in _SSHCFG and p[2]:
            asset, usage = _SSHCFG[p[1]]
            out.alg(asset, usage, p[2], "sshcfg")
    if protos:
        out.add("info|schannel_protocols|%s" % "; ".join(protos))
    ok = "end:ok" in lines
    if ok:
        has13 = any(re.match(r"^TLS_(AES|CHACHA20)_", s) for s in suites)
        if tls13_server_enabled == "0":
            state = "no"
        elif build is None:
            state = "unknown"
        elif build < WINDOWS_TLS13_MIN_BUILD or not has13:
            state = "no"
        else:
            state = "yes"
        out.add("tls13|schannel|%s" % state)
    out.add("end:ok" if ok else "end:skipped")
    return out.lines


_TLS_BEFORE_1_3 = re.compile(r"^(SSLv3|TLSv1(\.[012])?)$")


def _linux_suite_rows(out, asset, protocol, name):
    """Rows for the cipher suite a Linux TLS listener NEGOTIATED (openssl s_client prints the
    OpenSSL name: TLS_AES_256_GCM_SHA384, ECDHE-RSA-AES256-GCM-SHA384, AES256-SHA).

    The cipher is a symmetric row and the hash the name states is a hashing row. The key exchange
    is never a row here: the collector's tls line carries the group that was actually negotiated
    (see _rsa_key_transport for the one handshake that has no group). The authentication part is
    not a row, for the reason given in _suite_rows.
    """
    p = split_tls_suite(name)
    if not p["cipher"]:
        out.note("unrenamed", "tlssuite", name)
        out.alg(asset, "symmetric", name, "tlssuite")
        return
    # OpenSSL spells triple DES in CBC mode DES-CBC3
    cipher = "3DES-CBC" if p["cipher"] == "DES-CBC3" else p["cipher"]
    out.alg(asset, "symmetric", cipher, "tlssuite")
    if p["hash"]:
        out.alg(asset, "hashing", p["hash"], "tlssuite")


def _rsa_key_transport(protocol, name):
    """True when the negotiated suite is RSA key transport: an OpenSSL suite name with no
    key-exchange part (AES256-GCM-SHA384, AES128-SHA), negotiated below TLS 1.3. That is the
    convention of OpenSSL's suite names. Such a handshake has no ephemeral key and no group, so
    the collector's tls line says unknown for it."""
    p = split_tls_suite(name)
    return bool(p["cipher"]) and not p["kex"] and bool(_TLS_BEFORE_1_3.match(protocol or ""))


def _parse_linux(raw):
    """raw: the lines ansible/tasks/collect_pqc_crypto_facts.yml emitted.

    The Linux collector speaks the line protocol itself, so every line is copied unchanged and
    in order, except the two kinds a shell block should not rename:
      sshcfg|<ciphers|macs|hostkeyalgorithms>|<algorithm>   sshd -T, as on Windows
      tlssuite|<port>|<protocol>|<suite>                    the suite a local listener negotiated
    A line of either kind that is not in that shape becomes a malformed| note, never a row.
    One rename on a copied line: tls|<port>|unknown|... becomes tls|<port>|RSA|... when the suite
    negotiated on that port is RSA key transport, because that is what established the key. The
    collector now prints tls_unprobed|<port>|<protocol> where it printed the group "unknown"; with
    an RSA key-transport suite on that port it becomes tls|<port>|RSA|<protocol>|no for the same
    reason (such a handshake has no group to read, and the key establishment was read). Every
    other tls_unprobed line, and every other incompleteness marker, is copied unchanged.
    """
    out = _Out()
    lines = [str(x) for x in raw] if isinstance(raw, (list, tuple)) else []
    rsa_ports = set()
    for l in lines:
        p = l.split("|")
        if p[0] == "tlssuite" and len(p) == 4 and p[1].isdigit() and _rsa_key_transport(p[2], p[3]):
            rsa_ports.add(p[1])
    for l in lines:
        p = l.split("|")
        tag = p[0]
        if tag == "tls" and len(p) >= 3 and p[2] == "unknown" and p[1] in rsa_ports:
            out.lines.append("|".join(p[:2] + ["RSA"] + p[3:]))
        elif tag == "tls_unprobed" and len(p) == 3 and p[1] in rsa_ports:
            out.lines.append("|".join(["tls", p[1], "RSA", p[2], "no"]))
        elif tag == "sshcfg":
            if len(p) == 3 and p[1] in _SSHCFG and p[2]:
                asset, usage = _SSHCFG[p[1]]
                out.alg(asset, usage, p[2], "sshcfg")
            else:
                out.note("malformed", "sshcfg")
        elif tag == "tlssuite":
            if len(p) == 4 and p[1].isdigit() and p[3]:
                _linux_suite_rows(out, "tls:" + p[1], p[2], p[3])
            else:
                out.note("malformed", "tlssuite")
        else:
            # already in the protocol: copied byte for byte (the collector's nm() and the
            # mapper's unsafe marking are the controls on these lines, as before)
            out.lines.append(l)
    return out.lines


# ── Ansible Automation Platform control plane (and AWX) ──────────────────────
#
# Field names, and where each was read (2026-12-07):
#   controller instances: hostname, ip_address, node_type, listener_port, protocol
#       AWX awx/api/serializers.py InstanceSerializer; Red Hat AAP 2.6 documentation, "Set up
#       VMs for use in mesh": "Listener port ... is equivalent to listener_port in the API.
#       The default value is 27199"
#   controller ping: version, ha, instances[], instance_groups[]   AWX awx/api/views/root.py
#   controller instance_groups: is_container_group                 AWX InstanceGroupSerializer
#   controller credentials (Machine type, namespace ssh): inputs ssh_key_data,
#       ssh_public_key_data, ssh_key_unlock, password are all `secret`, so the API returns the
#       literal $encrypted$ for each one that is set   awx-plugins credentials/plugins.py
#   gateway services: service_cluster, service_port, is_service_https; service_nodes: address,
#       service_cluster; service_clusters: service_type (controller | hub | eda | gateway)
#       the option documentation of the ansible.platform collection (service, service_node,
#       service_cluster modules)
# The gateway RESPONSE shape (results[], a cluster referenced by id) is taken from those
# options and the platform's list convention, not from a captured response: a reference is
# matched by id and by name, and a record without the expected field becomes a note.

_AAP_HOST_OK = re.compile(r"^(\[[0-9A-Fa-f:]{2,39}\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$")
_AAP_ROLE_OK = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_AAP_STARTTLS = ("", "smtp", "lmtp", "pop3", "imap", "ftp", "xmpp", "xmpp-server", "irc", "nntp",
                 "sieve", "ldap", "postgres", "mysql")
_AAP_API_READS = ("gateway_services", "gateway_service_nodes", "gateway_service_clusters",
                  "controller_ping", "controller_instances", "controller_instance_groups",
                  "controller_credentials")
_AAP_SECRET_INPUTS = (("ssh_key_data", "private key"), ("ssh_public_key_data", "signed certificate"),
                      ("password", "password"))
# ssh -G keyword -> (asset, usage). pubkeyacceptedkeytypes is the name before OpenSSH 8.5.
_SSH_CLIENT = {
    "kexalgorithms": ("ssh_client:kex", "key_establishment"),
    "ciphers": ("ssh_client:encryption", "symmetric"),
    "macs": ("ssh_client:mac", "hashing"),
    "hostkeyalgorithms": ("ssh_client:hostkey_algorithms", "signature"),
    "pubkeyacceptedalgorithms": ("ssh_client:pubkey_algorithms", "signature"),
    "pubkeyacceptedkeytypes": ("ssh_client:pubkey_algorithms", "signature"),
}


def _aap_role(value, fallback):
    value = str(value or "").strip().lower().replace(" ", "_")
    return value if _AAP_ROLE_OK.match(value) else fallback


def _aap_rows(api, key, out):
    """The records of one API read, or None (with a note) when it was not read."""
    r = api.get(key)
    if r is None:
        return None
    body = r.get("json")
    if r.get("status") != 200 or not isinstance(body, dict):
        out.note("not_read", "aap", "api " + key, "HTTP status %s" % out.nm(r.get("status", "none"), "aap"))
        return None
    rows = body.get("results")
    if not isinstance(rows, list):
        out.note("not_read", "aap", "api " + key, "the answer has no results list")
        return None
    if body.get("next"):
        out.note("truncated", "aap", "api " + key, "more records than one page, the rest were not read")
    return [x for x in rows if isinstance(x, dict)]


_AAP_URL = re.compile(r"^(https?)://(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$")
_AAP_MAX_ENDPOINTS = 64
# Never read, whoever names them: loopback, link-local (which holds 169.254.169.254, the
# metadata address of most clouds), unspecified and multicast addresses, and these metadata
# addresses that sit outside link-local (AWS IPv6, Alibaba Cloud, Oracle Cloud).
_AAP_METADATA_ADDRESSES = ("fd00:ec2::254", "100.100.100.200", "192.0.0.192")
_AAP_REFUSED_NAMES = ("localhost", "metadata.google.internal", "metadata")


def _aap_url_parts(url):
    """(scheme, host, port) of scheme://host[:port] with nothing else in it, or None. No
    userinfo, path, query or fragment is accepted."""
    m = _AAP_URL.match(str(url or "").strip())
    if not m:
        return None
    return m.group(1), m.group(2).lower(), int(m.group(3) or (443 if m.group(1) == "https" else 80))


def pqc_aap_token_target(url, job_id, controller_host):
    """Whether the API token may be sent to `url`: {"send": bool, "why": reason when not}.

    The token is a credential for ONE platform. It is sent only over https, and inside a job
    (job_id is set) only to the job's own controller: the host and port of `url` must equal those
    of controller_host (the CONTROLLER_HOST / AWX_HOST the platform injected). A URL that an
    inventory or a survey names can therefore not draw the token to another host. There is no
    setting that sends it in clear or elsewhere.
    """
    parts = _aap_url_parts(url)
    if parts is None:
        return {"send": False, "why": "the platform URL is not scheme://host with an optional port and nothing else"}
    if parts[0] != "https":
        return {"send": False, "why": "the platform URL given is http and the token is sent over https only"}
    if str(job_id or "").strip():
        own = str(controller_host or "").strip()
        m = re.match(r"^(?:(https?)://)?(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(?:/[^?#\s]*)?$", own)
        if not m:
            return {"send": False, "why": "this job has no controller address of its own to compare the platform URL with"}
        own_port = int(m.group(3) or (80 if m.group(1) == "http" else 443))
        if (m.group(2).lower(), own_port) != (parts[1], parts[2]):
            return {"send": False, "why": "the platform URL is not the controller this job runs in and the token is sent to that one only"}
    return {"send": True, "why": ""}


def _aap_resolve(host):
    """The addresses a host name resolves to here, in the resolver's order; [] when it does not
    resolve. Called once per planned name. The plan then hands the reader the address, so the
    name is not resolved again and the address that was checked is the one connected to."""
    import socket
    out = []
    try:
        for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            a = x[4][0].split("%")[0]
            if a not in out:
                out.append(a)
    except (OSError, UnicodeError):
        return []
    return out


def _aap_addresses(host):
    """(ip_address objects, is_literal) for a planned host."""
    import ipaddress
    bare = host[1:-1] if host.startswith("[") else host
    try:
        return [ipaddress.ip_address(bare)], True
    except ValueError:
        pass
    out = []
    for a in _aap_resolve(bare):
        try:
            out.append(ipaddress.ip_address(a))
        except ValueError:
            continue
    return out, False


def _aap_embedded(ip):
    """The address, and every IPv4 address an IPv6 address carries inside it, so that a
    transition form of a refused address is refused too: IPv4-mapped (::ffff:a.b.c.d),
    IPv4-compatible (::a.b.c.d), 6to4 (2002::/16) and Teredo (2001::/32: server and client).
    NAT64 is not decoded here: see _aap_refusal."""
    import ipaddress
    found = [ip]
    if ip.version != 6:
        return found
    n = int(ip)
    if ip.ipv4_mapped is not None:
        found.append(ip.ipv4_mapped)
    if n >> 32 == 0 and n > 1:
        found.append(ipaddress.IPv4Address(n))
    if ip.sixtofour is not None:
        found.append(ip.sixtofour)
    if ip.teredo is not None:
        found.extend(ip.teredo)
    return found


# RFC 6052 section 2.2: the prefix lengths an IPv4-embedded IPv6 address may have.
_AAP_NAT64_LENGTHS = (32, 40, 48, 56, 64, 96)
# The well-known prefix (RFC 6052) and the local-use prefix (RFC 8215). Refused whole unless the
# operator lists the site's own prefix inside them, because the layout of an address under
# 64:ff9b:1::/48 depends on a prefix length only the site knows.
_AAP_NAT64_RESERVED = ("64:ff9b::/96", "64:ff9b:1::/48")


def _aap_nat64_ipv4(ip, prefix_length):
    """The IPv4 address embedded in `ip` under a NAT64 prefix of this length (RFC 6052 section
    2.2): the 32 bits that follow the prefix, skipping the reserved octet u (bits 64 to 71)."""
    import ipaddress
    n = int(ip)
    without_u = ((n >> 64) << 56) | (n & ((1 << 56) - 1))            # 120 bits
    start = prefix_length if prefix_length <= 64 else prefix_length - 8
    return ipaddress.IPv4Address((without_u >> (120 - start - 32)) & 0xFFFFFFFF)


def _aap_nat64_prefixes(entries, out):
    """The networks of pqc_aap_nat64_prefixes; an entry that is not an RFC 6052 prefix is a note."""
    import ipaddress
    nets = []
    for e in entries if isinstance(entries, (list, tuple)) else []:
        try:
            n = ipaddress.ip_network(str(e).strip(), strict=True)
        except ValueError:
            n = None
        if n is None or n.version != 6 or n.prefixlen not in _AAP_NAT64_LENGTHS:
            out.note("unparsed", "aap", "pqc_aap_nat64_prefixes", "an entry is not an IPv6 prefix of length 32, 40, 48, 56, 64 or 96")
        else:
            nets.append(n)
    return nets


_AAP_REFUSED_ADDRESS = "refused: a loopback, link-local or cloud metadata address is never read"
_AAP_REFUSED_NAT64 = ("refused: the address is a NAT64 form of an IPv4 address and its prefix is not "
                      "listed in pqc_aap_nat64_prefixes")


def _aap_refusal(host, addresses, nat64=()):
    """Why this host is never read, or ''. addresses: every address it is or resolves to."""
    import ipaddress
    name = host.lower().rstrip(".")
    if name in _AAP_REFUSED_NAMES or name.endswith(".localhost"):
        return _AAP_REFUSED_ADDRESS

    def bad(ip):
        return (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast
                or any(ip == ipaddress.ip_address(x) for x in _AAP_METADATA_ADDRESSES))

    for outer in addresses:
        if any(bad(ip) for ip in _aap_embedded(outer)):
            return _AAP_REFUSED_ADDRESS
        if outer.version != 6:
            continue
        site = [n for n in nat64 if outer in n]
        if any(bad(_aap_nat64_ipv4(outer, n.prefixlen)) for n in site):
            return _AAP_REFUSED_ADDRESS
        if not site and any(outer in ipaddress.ip_network(x) for x in _AAP_NAT64_RESERVED):
            return _AAP_REFUSED_NAT64
    return ""


def _aap_allowlist(entries, out):
    """([domain suffixes], [networks]) from pqc_aap_allowed_endpoints."""
    import ipaddress
    domains, nets = [], []
    for e in entries:
        e = str(e or "").strip().lower()
        try:
            nets.append(ipaddress.ip_network(e[1:-1] if e.startswith("[") else e, strict=False))
            continue
        except ValueError:
            pass
        e = e.lstrip(".")
        if re.match(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", e):
            domains.append(e)
        else:
            out.note("unparsed", "aap", "pqc_aap_allowed_endpoints", "an entry is neither a domain name nor an address range")
    return domains, nets


def pqc_aap_plan(api_results, settings):
    """What to read for one Ansible Automation Platform deployment.

    api_results: the results of the uri loop in ansible/tasks/collect_pqc_aap_facts.yml (each
    with item.key, status, json); empty when the API was not read. settings: url (the platform
    URL), have_token (the API was read with the token), token_note (why it was not sent),
    read_mesh, database_host, database_port, extra_endpoints ([{role, host, port, starttls}]),
    allowed_endpoints (domain suffixes and address ranges), max_endpoints, nat64_prefixes (the
    site's NAT64 prefixes, RFC 6052 lengths).

    Returns {"endpoints": [{"host", "connect", "servername", "ports": ["443", "5432/postgres"],
                            "roles": {"443": "gateway"}}], "lines": [...]}: the TLS endpoints,
    grouped by host for the endpoint reader, and the lines that need no connection (what the API
    said, and what is not read). `host` labels the asset. `connect` is the ONE address the reader
    connects to: the literal, or the first address the name resolved to here, after every address
    it resolved to passed the checks below. `servername` is the name to ask for in the handshake.
    The reader is never given a name to resolve, so the address checked is the address read.
    DISCOVERY ONLY. Nothing here says whether an endpoint or an algorithm is acceptable.

    What the API names is data, not an instruction to connect. An endpoint that comes from an API
    record is read only when it is inside the allowlist (pqc_aap_allowed_endpoints; unset, the
    platform host and the hosts the operator named, each exactly, and nothing inferred) and under
    the limit (max_endpoints). No endpoint, from any source, is read at a loopback, link-local or
    cloud metadata address, in any IPv6 form that carries one, or by a name that does not resolve.
    A NAT64 address (64:ff9b::/96, 64:ff9b:1::/48) is refused unless its prefix is in
    nat64_prefixes; under a listed prefix the embedded IPv4 address is decoded for that prefix
    length and held to the same rule. A record whose address is the wildcard bind address
    (0.0.0.0, ::) names no reachable endpoint: it is a row labelled with the record's name. Each refusal is a not_read note AND an inventory row whose algorithm is
    `unreadable`, so a path that was not read reaches the policy. A path the platform itself
    records as having no TLS (an http platform URL, is_service_https false, receptor protocol ws)
    is an inventory row whose algorithm is `plaintext` beside its note: the fact is stated, the
    policy decides what it means. A record that cannot be turned into an endpoint at all (no
    address, a host that is not a host name) is a note.
    """
    out = _Out()
    settings = settings if isinstance(settings, dict) else {}
    api = {}
    for r in api_results if isinstance(api_results, (list, tuple)) else []:
        # a read that was skipped (no token, or the token was withheld) is covered by one note below
        if (isinstance(r, dict) and not r.get("skipped") and isinstance(r.get("item"), dict)
                and r["item"].get("key") in _AAP_API_READS):
            api[r["item"]["key"]] = r
    hosts = {}
    state = {"discovered": set(), "over": 0}
    try:
        limit = max(0, int(settings.get("max_endpoints", _AAP_MAX_ENDPOINTS)))
    except (TypeError, ValueError):
        limit = _AAP_MAX_ENDPOINTS

    url = _aap_url_parts(settings.get("url"))
    named = [str(settings.get("database_host") or "")]
    extra = settings.get("extra_endpoints")
    extra = extra if isinstance(extra, (list, tuple)) else []
    named += [str(e.get("host") or "") for e in extra if isinstance(e, dict)]
    stated = settings.get("allowed_endpoints")
    if isinstance(stated, (list, tuple)) and stated:
        domains, nets = _aap_allowlist(stated, out)
        exact = set()
    else:
        domains, nets = [], []
        exact = set(x.strip().lower() for x in named if x.strip())
    if url:
        exact.add(url[1])
    looked_up = {}
    pinned = {}
    nat64 = _aap_nat64_prefixes(settings.get("nat64_prefixes"), out)

    def addresses(host):
        if host not in looked_up:
            looked_up[host] = _aap_addresses(host)
        return looked_up[host]

    def allowed(host):
        ips, literal = addresses(host)
        bare = host[1:-1] if host.startswith("[") else host
        if host in exact or bare in exact:
            return True
        if not literal and any(host == d or host.endswith("." + d) for d in domains):
            return True
        return bool(ips) and all(any(ip in n for n in nets) for ip in ips)

    def add(role, host, port, starttls="", source="api", plaintext="", name=""):
        """Plan one endpoint, or put on record why it is not read. plaintext: the platform's own
        record says this path has no TLS; nothing is connected to, so the note states the record
        and that the connection was not observed (no ';' in it: _Out.add hashes a field with one). name: what
        the record calls itself, used as the label when its address is a wildcard bind address."""
        role = _aap_role(role, "service")
        host = str(host or "").strip().lower()
        if ":" in host and not host.startswith("["):
            host = "[%s]" % host
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = 0
        starttls = str(starttls or "")
        if not _AAP_HOST_OK.match(host) or not 0 < port < 65536 or starttls not in _AAP_STARTTLS:
            out.note("not_read", "aap", role + " endpoint",
                     "the host, port or STARTTLS protocol on record is not one the reader accepts")
            return
        where = "%s:%s:%s" % (role, host, port)
        key = (host, port)
        wildcard = host in ("0.0.0.0", "[::]")
        if wildcard:
            # 0.0.0.0 / :: is where a service listens, not where it is reached: label the row
            # with the record's own name so it can be told from the next one
            slug = re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:63]
            if slug:
                where = "%s:%s:%s" % (role, slug, port)
                key = (slug, port)
        if source == "api" and key not in state["discovered"]:
            if len(state["discovered"]) >= limit:
                state["over"] += 1
                # the rows and notes are bounded too: one of each per endpoint, for as many again
                if state["over"] <= limit:
                    out.note("not_read", "endpoint", "tls:" + where,
                             "refused: over the limit of %d endpoints taken from the API, pqc_aap_max_endpoints" % limit)
                    out.add("tls|%s|unreadable|unknown" % where)
                return
            state["discovered"].add(key)
        if wildcard:
            says = "the record gives the wildcard bind address %s, not an address the service is reached at" % host
            out.note("not_read", "endpoint", "tls:" + where, "%s. %s" % (plaintext, says) if plaintext else says)
            out.add("tls|%s|%s" % (where, "plaintext|none" if plaintext else "unreadable|unknown"))
            return
        if plaintext:
            out.note("not_read", "endpoint", "tls:" + where, plaintext)
            out.add("tls|%s|plaintext|none" % where)
            return
        ips, literal = addresses(host)
        refusal = _aap_refusal(host, ips, nat64)
        if refusal:
            out.note("not_read", "endpoint", "tls:" + where, refusal)
            out.add("tls|%s|unreadable|unknown" % where)
            return
        if not ips:
            out.note("not_read", "endpoint", "tls:" + where,
                     "refused: the name does not resolve from the execution environment, so there is no checked address to read")
            out.add("tls|%s|unreadable|unknown" % where)
            return
        if source == "api" and not allowed(host):
            out.note("not_read", "endpoint", "tls:" + where,
                     "refused: the API names it and it is not inside pqc_aap_allowed_endpoints")
            out.add("tls|%s|unreadable|unknown" % where)
            return
        pinned[host] = (host if literal else ("[%s]" % ips[0] if ips[0].version == 6 else str(ips[0])),
                        "" if literal else host)
        ports = hosts.setdefault(host, {})
        spec, roles = ports.setdefault(str(port), [starttls, []])
        if role not in roles:
            roles.append(role)

    out.add("info|platform|aap")

    # the platform URL itself: the gateway (the controller, on AWX)
    if url is None:
        out.note("not_read", "aap", "platform url", "not scheme://host with an optional port and nothing else")
    elif url[0] == "http":
        add("gateway", url[1], url[2], source="url", plaintext="the platform URL given is http")
    else:
        add("gateway", url[1], url[2], source="url")

    if not settings.get("have_token"):
        why = str(settings.get("token_note") or "")
        if why:
            out.note("not_read", "aap", "api", "the token was not sent: %s. Endpoints come from the URL and the variables only" % why)
        else:
            out.note("not_read", "aap", "api", "no API token, aap_token is not set: endpoints come from the URL and the variables only")

    # gateway: each service is a port on every node of its cluster
    services = _aap_rows(api, "gateway_services", out)
    nodes = _aap_rows(api, "gateway_service_nodes", out)
    clusters = _aap_rows(api, "gateway_service_clusters", out)
    if services is not None and nodes is not None:
        ctype = {}
        for c in clusters or []:
            role = _aap_role(c.get("service_type"), "service")
            for ref in (c.get("id"), c.get("name")):
                if ref is not None:
                    ctype[str(ref)] = role
        by_cluster = {}
        for n in nodes:
            if n.get("address") in (None, "") or n.get("service_cluster") is None:
                out.note("unparsed", "aap", "gateway service node", "no address or service_cluster")
                continue
            by_cluster.setdefault(str(n["service_cluster"]), []).append((n["address"], n.get("name")))
        for s in services:
            ref = str(s.get("service_cluster"))
            role = ctype.get(ref, "service")
            if s.get("service_port") is None or not by_cluster.get(ref):
                out.note("unparsed", "aap", "gateway service", "no service_port, or no node in its service_cluster")
                continue
            for address, node_name in by_cluster[ref]:
                add(role, address, s["service_port"], name=s.get("name") or node_name, plaintext=(
                    "recorded by the gateway as is_service_https: false. The connection itself was not observed"
                    if s.get("is_service_https") is False else ""))

    # automation mesh: one receptor listener per instance that has a listener_port
    instances = _aap_rows(api, "controller_instances", out)
    if instances is not None:
        kinds, listeners, mesh_skipped = {}, 0, 0
        for i in instances:
            kind = _aap_role(i.get("node_type"), "node")
            kinds[kind] = kinds.get(kind, 0) + 1
            if i.get("listener_port") in (None, "", 0):
                continue
            listeners += 1
            if not settings.get("read_mesh", True):
                mesh_skipped += 1
                continue
            add("mesh-" + kind, i.get("hostname") or i.get("ip_address"), i["listener_port"], plaintext=(
                "recorded by the controller with protocol ws. The connection itself was not observed"
                if str(i.get("protocol") or "") == "ws" else ""))
        if mesh_skipped:
            # a site choice, but evidence not read all the same: accepted only through pqc_accepted_gaps (aap|mesh)
            out.note("not_read", "aap", "mesh", "%d mesh listeners not read: pqc_aap_read_mesh is false" % mesh_skipped)
        out.add("info|aap_instances|%s, of which %d with a mesh listener%s" % (
            ", ".join("%d %s" % (kinds[k], k) for k in sorted(kinds)) or "none", listeners,
            "" if settings.get("read_mesh", True) else ", not read because pqc_aap_read_mesh is false"))
    groups = _aap_rows(api, "controller_instance_groups", out)
    if groups is not None:
        out.add("info|aap_instance_groups|%d, %d of them container groups" % (
            len(groups), len([g for g in groups if g.get("is_container_group") is True])))
    ping = api.get("controller_ping")
    if ping is not None:
        if ping.get("status") == 200 and isinstance(ping.get("json"), dict):
            out.add("info|aap_controller|version %s, ha %s" % (
                out.nm(ping["json"].get("version", "not printed"), "aap"), out.nm(ping["json"].get("ha", "not printed"), "aap")))
        else:
            out.note("not_read", "aap", "api controller_ping", "HTTP status %s" % out.nm(ping.get("status", "none"), "aap"))

    # machine credentials: what each one holds. The API returns the literal $encrypted$ for a private key and
    # for a signed certificate, so the key algorithm is not in this answer; the note says where it
    # is read. Only ids and the names of the input fields that are set are kept.
    creds = _aap_rows(api, "controller_credentials", out)
    if creds is not None:
        held = {}
        for c in creds:
            inputs = c.get("inputs") if isinstance(c.get("inputs"), dict) else {}
            has = [label for field, label in _AAP_SECRET_INPUTS if inputs.get(field) not in (None, "")]
            for label in has or ["no key, certificate or password"]:
                held[label] = held.get(label, 0) + 1
            if "private key" in has or "signed certificate" in has:
                # not a read that failed: the key is read where it is used (read_elsewhere, a note)
                out.note("read_elsewhere", "aap", "credential:%s" % out.nm(c.get("id", "unknown"), "aap"),
                         "holds a %s. The API returns it encrypted, so its algorithm is read on the managed "
                         "node from authorized_keys by the Linux collector, not here" % " and a ".join(
                             x for x in has if x != "password"))
        out.add("info|aap_machine_credentials|%d: %s" % (
            len(creds), ", ".join("%d with a %s" % (held[k], k) if not k.startswith("no ") else "%d with %s" % (held[k], k)
                                  for k in sorted(held)) or "none"))

    # what the API does not list: the database, and anything else the site names
    if settings.get("database_host"):
        add("database", settings.get("database_host"), settings.get("database_port") or 5432, "postgres", source="operator")
    for e in extra:
        if isinstance(e, dict):
            add(e.get("role") or "service", e.get("host"), e.get("port"), e.get("starttls") or "", source="operator")
        else:
            out.note("not_read", "aap", "extra endpoint", "an entry of pqc_aap_extra_endpoints is not a mapping")

    if state["over"] > limit:
        out.note("truncated", "aap", "endpoints", "%d more endpoints from the API are over the limit and are not listed" % (state["over"] - limit))
    out.add("info|aap_allowed_endpoints|%s" % (", ".join(sorted(set(domains) | set(str(n) for n in nets) | exact)) or "none"))

    names = ["%s=%s" % (h, pinned[h][0]) for h in hosts if pinned[h][1]]
    if names:
        out.add("info|aap_pinned_addresses|%s" % ", ".join(names))
    endpoints = []
    for host, ports in hosts.items():
        endpoints.append({
            "host": host,
            "connect": pinned[host][0],
            "servername": pinned[host][1],
            "ports": [p + ("/" + v[0] if v[0] else "") for p, v in ports.items()],
            "roles": dict((p, "+".join(v[1])) for p, v in ports.items()),
        })
    return _mark_unsafe({"endpoints": endpoints, "lines": out.lines})


def _parse_aap(raw):
    """raw: {"plan": pqc_aap_plan(...), "reads": [{"host", "lines"}], "ssh_client": [ssh -G lines] or None}.

    reads: what collect_pqc_endpoint_facts.yml returned for each planned host (already in the
    line protocol). Each line is refiled on the asset tls:<role>:<host>:<port>, so one inventory
    host (the deployment) carries every connection path. EVERY planned port ends as a row: the
    one the handshake gave, or a row whose algorithm is `unreadable` beside a not_read note, so an
    endpoint that could not be read is in the inventory for the policy to report and is never
    left out. The plan's own lines carry the rows for what was not connected to at all: a refused
    endpoint (`unreadable`) and a path on record as having no TLS (`plaintext`). ssh_client: the effective client settings `ssh -G` prints in the execution
    environment, filed like the sshd lists (renames only: diffie-hellman-* -> DH-*).
    """
    out = _Out()
    raw = raw if isinstance(raw, dict) else {}
    plan = raw.get("plan") if isinstance(raw.get("plan"), dict) else {}
    for l in plan.get("lines") or []:
        out.add(str(l))
    if not plan:
        out.note("unparsed", "aap", "the collector result carries no plan")
    reads = {}
    for r in raw.get("reads") if isinstance(raw.get("reads"), (list, tuple)) else []:
        if isinstance(r, dict):
            reads[str(r.get("host"))] = [str(x) for x in r.get("lines") or []]
    read_ok = no_reader_hosts = 0
    no_reader = set()
    # rows the plan stated without a connection: refused endpoints and paths with no TLS
    planned = len([l for l in plan.get("lines") or [] if str(l).startswith("tls|")])
    for ep in plan.get("endpoints") or []:
        host, roles = str(ep.get("host")), ep.get("roles") or {}

        def asset(port):
            return "tls:%s:%s:%s" % (roles.get(port, "service"), host, port)

        lines = reads.get(host, [])
        seen = set()
        for l in lines:
            p = l.split("|")
            tag = p[0]
            if tag == "tls" and len(p) >= 3 and p[1] in roles:
                seen.add(p[1])
                out.add("|".join(["tls", asset(p[1])[4:]] + p[2:]))
            elif tag in ("alg", "cert", "tls13", "not_printed") and len(p) >= 3 and p[1][:4] == "tls:" and p[1][4:] in roles:
                out.add("|".join([tag, asset(p[1][4:])] + p[2:]))
            elif tag == "not_read" and len(p) >= 4 and p[1] == "endpoint" and p[2][:4] == "tls:" and p[2][4:] in roles:
                out.add("|".join(["not_read", "endpoint", asset(p[2][4:])] + p[3:]))
            elif l.startswith("info|probed_from|") or tag in ("missing_cmd", "unsafe_name", "malformed", "unparsed"):
                out.add(l)
            elif tag == "info" or l.startswith("end:"):
                continue
            elif tag == "tls_unprobed" and len(p) >= 2 and p[1] in roles:
                # the port accepted a connection and gave no group: not seen, so it ends below
                # as an `unreadable` row beside a not_read note, like every port that was not read
                continue
            else:
                # nothing else is expected from a TLS-only read: on record, not a row
                out.note("unparsed", "aap", "a line of kind %s from the endpoint reader" % (tag if re.fullmatch(r"[a-z0-9_]{1,32}", tag) else "unknown"))
        if "end:ok" in lines:
            read_ok += 1
        # the reader could not run at all: say that, not that the port gave no handshake
        missing = [l.split("|")[1] for l in lines if l.startswith("missing_cmd|") and len(l.split("|")) > 1]
        missing = [c for c in missing if re.fullmatch(r"[A-Za-z0-9._+-]{1,40}", c)]
        if missing and "end:ok" not in lines:
            no_reader.update(missing)
            no_reader_hosts += 1
        for port in roles:
            planned += 1
            if port not in seen:
                if not any(x.startswith("not_read|endpoint|%s|" % asset(port)) for x in out.lines):
                    if missing and "end:ok" not in lines:
                        why = ("the endpoint reader did not run: the execution environment has no %s command. "
                               "Nothing was sent to this port" % " or ".join(sorted(set(missing))))
                    elif host not in reads:
                        why = "the endpoint reader returned nothing for this host"
                    else:
                        why = "the endpoint reader returned no handshake for this port"
                    out.note("not_read", "endpoint", asset(port), why)
                out.add("tls|%s|unreadable|unknown" % asset(port)[4:])

    client = raw.get("ssh_client")
    if isinstance(client, (list, tuple)):
        found = set()
        for l in client:
            key, _sep, value = str(l).strip().partition(" ")
            key = key.lower()
            if key not in _SSH_CLIENT or not value.strip():
                continue
            found.add(_SSH_CLIENT[key][0])
            for a in value.strip().split(","):
                a = a.strip()
                if not a or re.match(r"^(kex-strict-|ext-info-)", a):
                    continue
                if key == "kexalgorithms" and a.lower().startswith("diffie-hellman-"):
                    a = "DH-" + a[15:]
                out.alg(_SSH_CLIENT[key][0], _SSH_CLIENT[key][1], a, "sshcfg")
        for asset_name in sorted(set(v[0] for v in _SSH_CLIENT.values()) - found):
            out.note("not_printed", "ssh -G", asset_name)
    else:
        out.note("not_read", "aap", "ssh_client", "ssh -G did not run in the execution environment, package openssh-clients")

    out.add("info|aap_endpoints|%d connection paths on record, %d hosts to read, %d hosts answered on at least one port%s" % (
        planned, len(plan.get("endpoints") or []), read_ok,
        ", %d hosts not read because the execution environment has no %s command" % (
            no_reader_hosts, " or ".join(sorted(no_reader))) if no_reader_hosts else ""))
    if no_reader_hosts:
        out.add("info|aap_reader|the execution environment has no %s command: no TLS endpoint could be read from it. "
                "Add the package to the execution environment, this is not a network fault" % " or ".join(sorted(no_reader)))
    # evidence exists when an endpoint answered, or when the platform's own record states a path
    # has no TLS. Refusals and unanswered ports alone are no evidence: the result is refused.
    stated = [l for l in plan.get("lines") or [] if str(l).startswith("tls|") and str(l).split("|")[2:3] == ["plaintext"]]
    out.add("end:ok" if read_ok or stated else "end:unreachable")
    return out.lines


PARSERS = {
    # raw = {"plan", "reads", "ssh_client"}: see _parse_aap
    "aap": _parse_aap,
    "bigip": _parse_bigip,
    # an endpoint read over the network emits the same kinds of line as the Linux collector
    "endpoint": _parse_linux,
    "ios": _parse_ios,
    "linux": _parse_linux,
    "panos": _parse_panos,
    "windows": _parse_windows,
}


def pqc_collector_lines(raw, platform):
    if platform not in PARSERS:
        raise ValueError("pqc_collector_lines: no parser for platform %r (have: %s)"
                         % (platform, ", ".join(sorted(PARSERS))))
    return _mark_unsafe(PARSERS[platform](raw))


def _mark_unsafe(lines):
    """Return the lines marked unsafe for Ansible's templating.

    The input arrives from a module result, which Ansible marks unsafe so that it is never
    templated. Rebuilding strings in a filter drops that mark, so it is put back here: these
    lines are data from a device or host and must never be evaluated as a Jinja expression.
    Outside Ansible (the unit tests import this file directly) there is nothing to mark.
    """
    try:
        from ansible.utils.unsafe_proxy import wrap_var
    except ImportError:
        return lines
    return wrap_var(lines)


def pqc_api_replies(results, field):
    """{item.name: reply} from the registered results of a looped ansible.builtin.uri task.

    field is 'json' (iControl REST) or 'content' (PAN-OS XML API). A request that did not
    return HTTP 200, or whose reply is not of the expected type, maps to None, which the
    platform parser records as missing_cmd. Nothing else of the result is kept.
    """
    out = {}
    want = dict if field == "json" else str
    for r in results if isinstance(results, (list, tuple)) else []:
        if not isinstance(r, dict) or not isinstance(r.get("item"), dict) or "name" not in r["item"]:
            continue
        value = r.get(field)
        out[str(r["item"]["name"])] = value if (r.get("status") == 200 and isinstance(value, want)) else None
    return out


_CLOSED_STORE = "not_read|keystore|"


def pqc_keystore_send(lines, passwords):
    """[[path, password], ...]: what ONE host is sent for the second key store pass.

    lines: the first-pass lines of that host. passwords: pqc_keystore_passwords (store path or
    "*" -> password). A host is sent the password of each store that stayed closed ON IT, its
    own path entry before the "*" entry, and nothing else from the dict: a password for a path
    that host does not have, or for a store that opened without one, never leaves the controller.
    A path the collector had to hash (unsafe name) and a password that is not one non-empty
    line are skipped.
    """
    if not isinstance(passwords, dict) or not isinstance(lines, (list, tuple)):
        return []
    send, seen = [], set()
    for l in lines:
        l = str(l)
        if not l.startswith(_CLOSED_STORE):
            continue
        path = l.split("|")[2]
        if not path.startswith("/") or path in seen:
            continue
        seen.add(path)
        pw = passwords.get(path, passwords.get("*"))
        if isinstance(pw, str) and pw and "\n" not in pw and "\r" not in pw:
            send.append([_mark_unsafe([path])[0], pw])
    return send


def pqc_keystore_merge(first, second):
    """First-pass lines with the result of the second key store pass folded in.

    A store the second pass tried loses its first-pass not_read note and gains what the second
    pass said about it (its cert lines, or the note that the password did not open it). A second
    pass that did not run, or did not reach end:ok, changes nothing: the first-pass notes stand.
    """
    first = [str(x) for x in first] if isinstance(first, (list, tuple)) else []
    second = [str(x) for x in second] if isinstance(second, (list, tuple)) else []
    if "end:ok" not in second:
        return first
    tried = set()
    for l in second:
        p = l.split("|")
        if l.startswith(_CLOSED_STORE) and len(p) >= 3:
            tried.add(p[2])
        elif p[0] == "cert" and len(p) >= 2:
            tried.add(p[1].rsplit("#", 1)[0])
    kept = [l for l in first if not (l.startswith(_CLOSED_STORE) and l.split("|")[2] in tried)]
    return kept + [l for l in second if not l.startswith("end:")]


class FilterModule(object):
    def filters(self):
        return {"pqc_collector_lines": pqc_collector_lines,
                "pqc_aap_plan": pqc_aap_plan,
                "pqc_aap_token_target": pqc_aap_token_target,
                "pqc_api_replies": pqc_api_replies,
                "pqc_keystore_send": pqc_keystore_send,
                "pqc_keystore_merge": pqc_keystore_merge}
