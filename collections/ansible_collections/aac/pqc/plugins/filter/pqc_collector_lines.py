# -*- coding: utf-8 -*-
"""Controller-side parsers for the PQC Readiness cryptographic inventory.

    {{ raw | aac.pqc.pqc_collector_lines('ios') }}      raw = {command: output or None}
    {{ raw | aac.pqc.pqc_collector_lines('windows') }}  raw = list of collector lines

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
against a real Windows host or Cisco device.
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
    "mypubkey": "other",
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
        out.note("unparsed", tag, name)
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
                out.note("unparsed", "show crypto isakmp policy", value)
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
                out.note("unparsed", "show crypto isakmp policy", value)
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
                out.note("unparsed", "show crypto isakmp policy", value)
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
                out.note("unparsed", "show crypto ipsec transform-set", t)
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
        if not isinstance(text, str) or re.search(r"^\s*% ?(Invalid|Incomplete|Ambiguous|Unknown)", text, re.M):
            out.note("missing_cmd", command)
            continue
        answered += 1
        parser(text, out)
    # a device that answered nothing was not read: no end:ok, so no inventory
    out.add("end:ok" if answered else "end:skipped")
    return out.lines


# ── Windows (Schannel, certificate store, OpenSSH for Windows) ───────────────

# Microsoft Learn, "Protocols in TLS/SSL (Schannel SSP)": TLS 1.3 is supported
# from Windows 11 and Windows Server 2022 (build 20348); earlier releases do
# not support it whatever the registry says.
WINDOWS_TLS13_MIN_BUILD = 20348

_PASS_THROUGH = ("cert", "sshkey", "kex", "missing_cmd", "truncated", "unsafe_name",
                 "sshd_t_unavailable", "untrusted_path", "section_error", "info")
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
        out.note("unparsed", "tlssuite", name)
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


PARSERS = {
    # an endpoint read over the network emits the same kinds of line as the Linux collector
    "endpoint": _parse_linux,
    "ios": _parse_ios,
    "linux": _parse_linux,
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
                "pqc_keystore_send": pqc_keystore_send,
                "pqc_keystore_merge": pqc_keystore_merge}
