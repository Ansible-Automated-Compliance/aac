# -*- coding: utf-8 -*-
"""CycloneDX 1.6 CBOM export and import for the PQC Readiness cryptographic inventory.

    {{ opa_input | aac.pqc.pqc_cbom_export(report, timestamp, tool_version) }}   -> CBOM document
    {{ cbom | aac.pqc.pqc_cbom_import(inventory_hostname) }}                     -> rows + lines
    {{ pqc_crypto_report | aac.pqc.pqc_snapshot_import }}                        -> lines

EXPORT turns what AAC's own collectors read (the rows the mapper
ansible/tasks/pqc_build_opa_input.yml sends to OPA as input.pqc.crypto_inventory)
into a CycloneDX 1.6 Cryptography Bill of Materials:

    metadata.component            the assessed target (type device)
    one component per (asset, protocol)
        protocol x509             cryptoProperties.assetType certificate
        any other protocol        cryptoProperties.assetType protocol (tls, ssh, ike, other, unknown)
    one component per row         cryptoProperties.assetType algorithm
    a certificate's key           cryptoProperties.assetType related-crypto-material (public-key)
    dependencies                  target -> assets -> algorithms

IMPORT reads a CycloneDX 1.6 CBOM from any tool and returns the same rows, so the
PQC policy can evaluate an inventory another discovery tool produced. It is an
additional source: AAC's own collectors remain the primary discovery.

NO COMPLIANCE DECISION IS MADE HERE. Whether an algorithm is quantum-vulnerable,
approved or protected is decided by the OPA policy
(policies/frameworks/federal/pqc). The export carries the policy's verdict per
row when the report is passed in (properties aac:pqc:policy:*); it never
computes one, and it never sets classicalSecurityLevel or
nistQuantumSecurityLevel. algorithmProperties.primitive only names the kind of
mechanism the row's usage and name state (a hash, a MAC, a KEM); when the name
does not say, it is `unknown`.

FAIL CLOSED. The export refuses an input whose collector did not end in end:ok.
The import never drops a cryptographic asset it cannot read: a component with
no name, no usable primitive or no algorithm reference becomes a row with that
field missing, which the policy reports as malformed (never as compliant), and
a not_assessable note says why. A document that is not a CycloneDX 1.6 BOM
produces no end:ok, so the playbook refuses to store a result.

The site's declarations (migration plan, criticality, system, data lifetime,
attestations, profile) are never read from a document. The export records them
as properties for the reader; on import the importing site declares its own
through the mapper, as for any collected row.

The pqc.ansible snapshot format (the pqc_crypto_report fact of the
crypto_posture_snapshot role) was read from that collection's role task files,
github.com/ansible-tmm/pqc.ansible commit c3f4051c (2026-12-07). No file from
that collection is copied here.
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import hashlib
import re
import uuid

SPEC_VERSION = "1.6"
NS = "aac:pqc:"
USAGES = ("key_establishment", "signature", "symmetric", "hashing")
PROTOCOLS = ("tls", "ssh", "ike", "x509", "code_signing", "s_mime", "other")
# the row fields a CycloneDX property carries (CBOM has no native place for them)
_ROW_PROPS = ("asset", "usage", "protocol", "client_offered_pqc", "pqc_migration_planned",
              "criticality", "system", "data_lifetime_years")
_VERDICT_PROPS = ("class", "migration_state", "migration_priority", "not_nist_approved", "public_key_bits")

# Same rule as pqc_collector_lines: a field that could be read as a template or a call, or that
# holds a non-printable byte, is replaced by unsafe:<hash> and noted.
_UNSAFE_FIELD = re.compile(r"""[{}()'"`$<>;]|[^\x20-\x7e]""")

# ── what kind of mechanism a name states (description, not a verdict) ────────
_MAC = re.compile(r"(^|[^a-z])(hmac|umac|cmac|gmac|poly1305)", re.I)
_AE = re.compile(r"gcm|ccm|poly1305|ocb|eax", re.I)
_STREAM = re.compile(r"rc4|arcfour|chacha|salsa", re.I)
_BLOCK = re.compile(r"aes|des|camellia|aria|blowfish|cast|idea|seed|sm4", re.I)
_MODE = re.compile(r"(?:^|[^a-z])(cbc|ecb|ccm|gcm|cfb|ofb|ctr)(?:[^a-z]|$)", re.I)
_KEM = re.compile(r"ml-?kem|kyber|sntrup|hqc|frodo|bike|mceliece", re.I)
_KEY_AGREE = re.compile(r"x25519|x448|curve25519|curve448|ecdh|secp|nistp|prime256|p-?(256|384|521)", re.I)
_RSA_TRANSPORT = re.compile(r"^rsa(-[0-9]+)?$", re.I)


def _primitive(usage, name):
    """(primitive, cryptoFunctions, mode) for an exported row."""
    if usage == "signature":
        return "signature", ["sign", "verify"], None
    if usage == "hashing":
        return ("mac", ["tag"], None) if _MAC.search(name) else ("hash", ["digest"], None)
    if usage == "symmetric":
        m = _MODE.search(name)
        mode = m.group(1).lower() if m else None
        if _AE.search(name):
            return "ae", ["encrypt", "decrypt"], mode
        if _STREAM.search(name):
            return "stream-cipher", ["encrypt", "decrypt"], None
        if _BLOCK.search(name):
            return "block-cipher", ["encrypt", "decrypt"], mode
        return "unknown", ["encrypt", "decrypt"], mode
    if usage == "key_establishment":
        if _KEM.search(name):
            return ("combiner" if _KEY_AGREE.search(name) else "kem"), ["encapsulate", "decapsulate"], None
        if _RSA_TRANSPORT.match(name):
            return "pke", ["encrypt", "decrypt"], None
        return "key-agree", None, None
    return "unknown", None, None


_PRIMITIVE_USAGE = {
    "signature": "signature",
    "hash": "hashing", "mac": "hashing", "kdf": "hashing", "xof": "hashing",
    "block-cipher": "symmetric", "stream-cipher": "symmetric", "ae": "symmetric",
    "kem": "key_establishment", "key-agree": "key_establishment", "pke": "key_establishment",
}
_FUNCTION_USAGE = {
    "sign": "signature", "verify": "signature",
    "encapsulate": "key_establishment", "decapsulate": "key_establishment",
    "digest": "hashing", "tag": "hashing", "keyderive": "hashing",
    "encrypt": "symmetric", "decrypt": "symmetric",
}
# protocolProperties.type -> row protocol. IPsec rows are filed under ike, as the Cisco parser files them.
_PROTOCOL_TYPE_IN = {"tls": "tls", "ssh": "ssh", "ike": "ike", "ipsec": "ike",
                     "sstp": "other", "wpa": "other", "other": "other"}
_PROTOCOL_TYPE_OUT = {"tls": "tls", "ssh": "ssh", "ike": "ike",
                      "other": "other", "code_signing": "other", "s_mime": "other"}


def _mark_unsafe(value):
    """Mark strings unsafe for Ansible's templating: they are data from a file, never a template."""
    try:
        from ansible.utils.unsafe_proxy import wrap_var
    except ImportError:
        return value
    return wrap_var(value)


def _text(value):
    """str for a property value: booleans as true/false, lists comma-joined."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(_text(v) for v in value)
    return str(value)


def _prop(name, value):
    return {"name": NS + name, "value": _text(value)}


# ── export ───────────────────────────────────────────────────────────────────

def pqc_cbom_export(opa_input, report=None, timestamp=None, tool_version=None):
    """CycloneDX 1.6 CBOM of the inventory in opa_input (the mapper's output).

    report: the policy's compliance_report, when there is one; its per-row
    classification and its overall verdict are copied into properties.
    timestamp: ISO 8601 date-time of the collection (metadata.timestamp).
    """
    if not isinstance(opa_input, dict):
        raise ValueError("pqc_cbom_export: opa_input must be the mapper's output (a dict)")
    info = opa_input.get("system_info")
    pqc = opa_input.get("pqc")
    if not isinstance(info, dict) or not isinstance(pqc, dict):
        raise ValueError("pqc_cbom_export: opa_input has no system_info / pqc block")
    if info.get("collector_ok") is not True:
        raise ValueError("pqc_cbom_export: the collector did not end in end:ok; "
                         "no CBOM is written from partial evidence")
    rows = pqc.get("crypto_inventory")
    if not isinstance(rows, list):
        raise ValueError("pqc_cbom_export: pqc.crypto_inventory is not a list")
    host = str(info.get("hostname") or "")
    if not host:
        raise ValueError("pqc_cbom_export: system_info.hostname is empty")
    for i, r in enumerate(rows):
        if not isinstance(r, dict) or not isinstance(r.get("asset"), str) or not r.get("asset") \
                or not isinstance(r.get("algorithm"), str) or not r.get("algorithm"):
            raise ValueError("pqc_cbom_export: crypto_inventory[%d] has no asset or algorithm" % i)

    verdicts = _verdicts(rows, report)
    host_ref = "aac:host:" + host
    components, dependencies = [], []
    groups, group_order = {}, []

    for i, r in enumerate(rows):
        ref = "aac:alg:%d" % i
        usage = r.get("usage")
        primitive, functions, mode = _primitive(usage, r["algorithm"])
        alg = {"primitive": primitive}
        if mode:
            alg["mode"] = mode
        if functions:
            alg["cryptoFunctions"] = functions
        props = [_prop(k, r[k]) for k in _ROW_PROPS if k in r and r[k] is not None]
        for k in _VERDICT_PROPS:
            if verdicts[i] is not None and k in verdicts[i]:
                props.append(_prop("policy:" + k, verdicts[i][k]))
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": r["algorithm"],
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg},
            "properties": props,
        })
        key = (r["asset"], r.get("protocol") if r.get("protocol") in PROTOCOLS else None)
        if key not in groups:
            groups[key] = []
            group_order.append(key)
        groups[key].append((ref, usage))

    group_refs = []
    for n, key in enumerate(group_order):
        asset, protocol = key
        gref = "aac:asset:%d" % n
        group_refs.append(gref)
        name = asset[len(host) + 1:] if asset.startswith(host + ":") and len(asset) > len(host) + 1 else asset
        members = [ref for ref, _u in groups[key]]
        depends = list(members)
        if protocol == "x509":
            cert = {"certificateFormat": "X.509"}
            keys = [ref for ref, u in groups[key] if u == "signature"]
            hashes = [ref for ref, u in groups[key] if u == "hashing"]
            if keys:
                kref = "aac:key:%d" % n
                cert["subjectPublicKeyRef"] = kref
                components.append({
                    "type": "cryptographic-asset", "bom-ref": kref, "name": name,
                    "cryptoProperties": {"assetType": "related-crypto-material",
                                         "relatedCryptoMaterialProperties": {"type": "public-key",
                                                                             "algorithmRef": keys[0]}},
                })
                dependencies.append({"ref": kref, "dependsOn": [keys[0]]})
                depends.append(kref)
            if hashes:
                # AAC keeps the hash of the certificate's signature, not the composite name
                cert["signatureAlgorithmRef"] = hashes[0]
            crypto = {"assetType": "certificate", "certificateProperties": cert}
        else:
            crypto = {"assetType": "protocol",
                      "protocolProperties": {"type": _PROTOCOL_TYPE_OUT.get(protocol, "unknown"),
                                             "cryptoRefArray": members}}
        components.append({"type": "cryptographic-asset", "bom-ref": gref, "name": name,
                           "cryptoProperties": crypto, "properties": [_prop("asset", asset)]})
        dependencies.append({"ref": gref, "dependsOn": depends})
    dependencies.insert(0, {"ref": host_ref, "dependsOn": group_refs})
    dependencies.extend({"ref": "aac:alg:%d" % i} for i in range(len(rows)))

    meta_props = [_prop("collector_ok", True), _prop("inventory_rows", len(rows))]
    for k in ("profile", "assessment_date"):
        if pqc.get(k):
            meta_props.append(_prop(k, pqc[k]))
    for k in ("platform", "attested_by"):
        if info.get(k):
            meta_props.append(_prop(k, info[k]))
    hostblock = pqc.get("host") if isinstance(pqc.get("host"), dict) else {}
    for k in ("crypto_policy", "pqc_capable", "openssl_version"):
        if k in hostblock:
            meta_props.append(_prop("host:" + k, hostblock[k]))
    if isinstance(info.get("fips_enabled"), bool) and (info.get("platform") or "linux") == "linux":
        meta_props.append(_prop("host:fips_enabled", info["fips_enabled"]))
    measured = info.get("tls_1_3_measured") if isinstance(info.get("tls_1_3_measured"), dict) else {}
    for k in ("supported", "not_supported", "unknown"):
        for asset in measured.get(k) or []:
            meta_props.append(_prop("tls_1_3:" + k, asset))
    for note in info.get("collector_notes") or []:
        meta_props.append(_prop("collector_note", note))
    if isinstance(report, dict):
        for k in ("version", "profile", "compliant", "readiness_state", "controls_evaluated", "violation_count"):
            if k in report:
                meta_props.append(_prop("policy:" + k, report[k]))

    tool = {"type": "application", "name": "Ansible Automated Compliance PQC Readiness"}
    if tool_version:
        tool["version"] = str(tool_version).strip()
    metadata = {"tools": {"components": [tool]},
                "component": {"type": "device", "bom-ref": host_ref, "name": host},
                "properties": meta_props}
    if timestamp:
        metadata["timestamp"] = str(timestamp)
    seed = "aac:pqc:cbom:%s:%s:%s" % (host, timestamp or pqc.get("assessment_date") or "", len(rows))
    return _mark_unsafe({
        "bomFormat": "CycloneDX", "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:%s" % uuid.uuid5(uuid.NAMESPACE_URL, seed),
        "version": 1, "metadata": metadata, "components": components, "dependencies": dependencies,
    })


def _verdicts(rows, report):
    """The policy's inventory_classification entry for each row, or None. Copied, never computed."""
    out = [None] * len(rows)
    cls = report.get("inventory_classification") if isinstance(report, dict) else None
    if not isinstance(cls, list):
        return out
    queues = {}
    for c in cls:
        if isinstance(c, dict):
            queues.setdefault((c.get("asset"), c.get("algorithm")), []).append(c)
    for i, r in enumerate(rows):
        q = queues.get((r["asset"], r["algorithm"]))
        if q:
            out[i] = q.pop(0)
    return out


# ── import ───────────────────────────────────────────────────────────────────

class _Notes(object):
    def __init__(self):
        self.lines = []

    def field(self, value, tag):
        value = "" if value is None else str(value).strip()
        if "|" in value or _UNSAFE_FIELD.search(value):
            self.add("unsafe_name|%s" % tag)
            return "unsafe:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]
        return value

    def add(self, line):
        if line not in self.lines:
            self.lines.append(line)

    def note(self, kind, *parts):
        self.add("|".join([kind] + [self.field(p, kind) for p in parts]))


def _props(component):
    """{name-without-namespace: value} of a component's aac:pqc:* properties."""
    out = {}
    for p in component.get("properties") or []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"].startswith(NS) \
                and isinstance(p.get("value"), str):
            out.setdefault(p["name"][len(NS):], p["value"])
    return out


def _crypto(component, kind):
    c = component.get("cryptoProperties")
    if not isinstance(c, dict):
        return None
    p = c.get(kind)
    return p if isinstance(p, dict) else None


def _usage_of(alg_props):
    """Row usage from algorithmProperties, or None when the document does not say."""
    if not isinstance(alg_props, dict):
        return None
    primitive = alg_props.get("primitive")
    if primitive in _PRIMITIVE_USAGE:
        return _PRIMITIVE_USAGE[primitive]
    functions = alg_props.get("cryptoFunctions")
    found = {_FUNCTION_USAGE[f] for f in functions if f in _FUNCTION_USAGE} if isinstance(functions, list) else set()
    return found.pop() if len(found) == 1 else None


def _algorithm_name(component):
    """The component's name with its parameter set, curve and mode, when the name lacks them."""
    name = component.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    name = name.strip()
    alg = _crypto(component, "algorithmProperties") or {}
    for key in ("parameterSetIdentifier", "curve"):
        v = alg.get(key)
        if isinstance(v, str) and v.strip() and v.strip().lower() not in name.lower():
            name = "%s-%s" % (name, v.strip())
    mode = alg.get("mode")
    if isinstance(mode, str) and mode not in ("other", "unknown") and mode.lower() not in name.lower():
        name = "%s-%s" % (name, mode.upper())
    return name.replace(" ", "-")


def pqc_cbom_import(cbom, hostname):
    """Rows and collector lines from a CycloneDX 1.6 CBOM.

    Returns {"rows": [...], "lines": [...], "assessment_date": "YYYY-MM-DD" or ""}.
    rows go to the mapper as pqc_imported_rows; lines as pqc_raw.stdout_lines.
    lines ends in end:ok only when the document is a CycloneDX 1.6 BOM.
    """
    notes = _Notes()
    host = str(hostname or "")
    reason = None
    if not isinstance(cbom, dict):
        reason = "the document is not a JSON object"
    elif cbom.get("bomFormat") != "CycloneDX":
        reason = "bomFormat is not CycloneDX"
    elif cbom.get("specVersion") != SPEC_VERSION:
        reason = "specVersion is not %s" % SPEC_VERSION
    elif not isinstance(cbom.get("components", []), list):
        reason = "components is not a list"
    elif not host:
        reason = "no host name was given for the imported assets"
    if reason:
        notes.add("info|platform|cbom")
        notes.note("not_read", "cbom", "document", reason)
        return _mark_unsafe({"rows": [], "lines": notes.lines, "assessment_date": ""})

    components = []

    def walk(items):
        for c in items:
            if isinstance(c, dict):
                components.append(c)
                if isinstance(c.get("components"), list):
                    walk(c["components"])

    walk(cbom.get("components") or [])
    by_ref = {c["bom-ref"]: c for c in components if isinstance(c.get("bom-ref"), str)}

    def asset_type(c):
        cp = c.get("cryptoProperties")
        return cp.get("assetType") if c.get("type") == "cryptographic-asset" and isinstance(cp, dict) else None

    def resolve(ref, seen=()):
        """bom-refs of the algorithm components a reference leads to (through key material)."""
        c = by_ref.get(ref)
        if c is None or ref in seen:
            return []
        if asset_type(c) == "algorithm":
            return [ref]
        if asset_type(c) == "related-crypto-material":
            m = _crypto(c, "relatedCryptoMaterialProperties") or {}
            return resolve(m.get("algorithmRef"), seen + (ref,)) if isinstance(m.get("algorithmRef"), str) else []
        return []

    depends = {}
    for d in cbom.get("dependencies") or []:
        if isinstance(d, dict) and isinstance(d.get("ref"), str):
            for key in ("dependsOn", "provides"):
                for r in d.get(key) or []:
                    if isinstance(r, str):
                        depends.setdefault(d["ref"], []).append(r)

    # where each algorithm is used: [(asset name, protocol or None)], in document order
    used = {}
    grouped = set()      # key material reached through a certificate
    empty_groups = []    # certificates and protocols that name no algorithm

    def use(alg_ref, name, protocol):
        entry = (name, protocol)
        if entry not in used.setdefault(alg_ref, []):
            used[alg_ref].append(entry)

    for c in components:
        kind = asset_type(c)
        ref = c.get("bom-ref")
        name = c.get("name") if isinstance(c.get("name"), str) and c.get("name").strip() else ref
        refs = []
        if kind == "certificate":
            cert = _crypto(c, "certificateProperties") or {}
            for key in ("subjectPublicKeyRef", "signatureAlgorithmRef"):
                if isinstance(cert.get(key), str):
                    refs.append(cert[key])
                    if asset_type(by_ref.get(cert[key], {})) == "related-crypto-material":
                        grouped.add(cert[key])
            protocol = "x509"
        elif kind == "protocol":
            proto = _crypto(c, "protocolProperties") or {}
            refs.extend(r for r in proto.get("cryptoRefArray") or [] if isinstance(r, str))
            for suite in proto.get("cipherSuites") or []:
                if isinstance(suite, dict):
                    refs.extend(r for r in suite.get("algorithms") or [] if isinstance(r, str))
            ike = proto.get("ikev2TransformTypes")
            if isinstance(ike, dict):
                for v in ike.values():
                    refs.extend(r for r in v if isinstance(r, str)) if isinstance(v, list) else None
            protocol = _PROTOCOL_TYPE_IN.get(proto.get("type"))
        else:
            continue
        refs.extend(depends.get(ref, []) if isinstance(ref, str) else [])
        algs = []
        for r in refs:
            if asset_type(by_ref.get(r, {})) == "related-crypto-material":
                grouped.add(r)
            algs.extend(resolve(r))
        for a in algs:
            use(a, name, protocol)
        if not algs:
            empty_groups.append((name, protocol, kind))

    for c in components:
        kind = asset_type(c)
        ref = c.get("bom-ref")
        if kind == "related-crypto-material" and ref not in grouped:
            # a key on its own (an SSH host key, a key file): the asset is the key
            name = c.get("name") if isinstance(c.get("name"), str) and c.get("name").strip() else ref
            for a in resolve(ref):
                use(a, name, None)
        elif kind is None and isinstance(ref, str):
            # an application, library or device that depends on an algorithm directly
            name = c.get("name") if isinstance(c.get("name"), str) and c.get("name").strip() else ref
            for r in depends.get(ref, []):
                for a in resolve(r):
                    if a not in used:
                        use(a, name, None)

    rows = []
    crypto_total = 0

    def add_row(asset, algorithm, usage, protocol, extra=None, why=None, label=""):
        row = {"asset": notes.field(asset, "cbom")}
        if algorithm:
            row["algorithm"] = notes.field(algorithm, "cbom")
        if usage in USAGES:
            row["usage"] = usage
        if protocol in PROTOCOLS:
            row["protocol"] = protocol
        row.update(extra or {})
        rows.append(row)
        if why:
            notes.note("not_assessable", "cbom", label or asset, why)

    for c in components:
        kind = asset_type(c)
        if kind is None:
            continue
        crypto_total += 1
        ref = c.get("bom-ref")
        label = ref if isinstance(ref, str) else (c.get("name") if isinstance(c.get("name"), str) else "component")
        if kind == "related-crypto-material":
            m = _crypto(c, "relatedCryptoMaterialProperties") or {}
            if m.get("type") in ("private-key", "public-key", "secret-key", "key") and not resolve(ref):
                add_row("%s:%s" % (host, c.get("name") or label), None, None, None,
                        why="key material names no algorithm", label=label)
            continue
        if kind != "algorithm":
            continue
        props = _props(c)
        name = _algorithm_name(c)
        usage = _usage_of(_crypto(c, "algorithmProperties"))
        why = []
        if not name:
            why.append("the algorithm has no name")
        if props.get("asset"):
            # written by AAC's own export: the row's own asset, usage and protocol
            extra = {}
            if props.get("client_offered_pqc") in ("true", "false"):
                extra["client_offered_pqc"] = props["client_offered_pqc"] == "true"
            usage = props.get("usage") if props.get("usage") in USAGES else usage
            if usage is None:
                why.append("no usage: primitive and cryptoFunctions do not say what the algorithm is used for")
            add_row(props["asset"], name, usage, props.get("protocol"), extra, "; ".join(why), label)
            continue
        if usage is None:
            why.append("no usage: primitive and cryptoFunctions do not say what the algorithm is used for")
        places = list(used.get(ref, [])) if isinstance(ref, str) else []
        if not places:
            ev = c.get("evidence")
            for occ in (ev.get("occurrences") or []) if isinstance(ev, dict) else []:
                if isinstance(occ, dict) and isinstance(occ.get("location"), str) and occ["location"].strip():
                    if (occ["location"].strip(), None) not in places:
                        places.append((occ["location"].strip(), None))
        if not places:
            places = [(label, None)]
        for place, protocol in places:
            add_row("%s:%s" % (host, place), name, usage, protocol, None, "; ".join(why), label)

    for name, protocol, kind in empty_groups:
        crypto_ref = "%s:%s" % (host, name)
        add_row(crypto_ref, None, None, protocol, why="the %s names no algorithm" % kind, label=name)

    meta = cbom.get("metadata") if isinstance(cbom.get("metadata"), dict) else {}
    mprops = _props(meta)
    lines = ["info|platform|cbom",
             "info|cbom_components|%d cryptographic of %d" % (crypto_total, len(components)),
             "info|cbom_rows|%d" % len(rows)]
    if isinstance(cbom.get("serialNumber"), str):
        lines.append("info|cbom_serial|" + notes.field(cbom["serialNumber"], "cbom"))
    mc = meta.get("component")
    subject = mc["name"] if isinstance(mc, dict) and isinstance(mc.get("name"), str) else ""
    if subject:
        lines.append("info|cbom_subject|" + notes.field(mc["name"], "cbom"))
    tools = meta.get("tools")
    tool_list = tools.get("components") if isinstance(tools, dict) else tools
    for t in tool_list if isinstance(tool_list, list) else []:
        if isinstance(t, dict) and isinstance(t.get("name"), str):
            lines.append("info|cbom_tool|" + notes.field(("%s %s" % (t["name"], t.get("version") or "")).strip(), "cbom"))
            break
    date = ""
    stamp = meta.get("timestamp")
    if isinstance(stamp, str) and re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(T|$)", stamp):
        date = stamp[:10]
    if re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", mprops.get("assessment_date", "")):
        date = mprops["assessment_date"]
    if not date:
        lines.append("info|cbom_collected_at|not stated")
    # host evidence and the TLS 1.3 measurement, as AAC's own export recorded them
    if mprops.get("host:openssl_version"):
        lines.append("openssl|" + notes.field(mprops["host:openssl_version"], "cbom"))
    if mprops.get("host:pqc_capable") in ("true", "false"):
        lines.append("mlkem_available|" + ("yes" if mprops["host:pqc_capable"] == "true" else "no"))
    if mprops.get("host:crypto_policy"):
        lines.append("crypto_policy|" + notes.field(mprops["host:crypto_policy"], "cbom"))
    if mprops.get("host:fips_enabled") in ("true", "false"):
        lines.append("fips|" + ("1" if mprops["host:fips_enabled"] == "true" else "0"))
    for p in meta.get("properties") or []:
        if isinstance(p, dict) and isinstance(p.get("value"), str) and isinstance(p.get("name"), str):
            for key, word in (("supported", "yes"), ("not_supported", "no"), ("unknown", "unknown")):
                if p["name"] == NS + "tls_1_3:" + key:
                    asset = p["value"]
                    # the mapper puts the importing host's name in front again
                    asset = asset[len(subject) + 1:] if subject and asset.startswith(subject + ":") else asset
                    lines.append("tls13|%s|%s" % (notes.field(asset, "cbom"), word))
    lines.extend(notes.lines)
    lines.append("end:ok")
    return _mark_unsafe({"rows": rows, "lines": lines, "assessment_date": date})


# ── pqc.ansible crypto_posture_snapshot ──────────────────────────────────────

_SSHD_LISTS = {"kexalgorithms": "kex", "ciphers": "sshcfg|ciphers", "macs": "sshcfg|macs",
               "hostkeyalgorithms": "sshcfg|hostkeyalgorithms"}
_CERT_LISTS = ("system_certificates", "nss_certificates", "java_certificates", "nginx_certificates")
_SNAPSHOT_SECTIONS = _CERT_LISTS + ("ssh_host_keys", "tls_services", "sshd_crypto_lines")


def _temp_key_group(text):
    """The group in the role's key_exchange value (a negotiated group, or OpenSSL's Temp Key text).

    Read as the Linux collector reads the same OpenSSL line: "ECDH, <curve>, <bits> bits" is the
    curve, "DH, <bits> bits" is ffdhe<bits>, "<curve>, <bits> bits" is the curve.
    """
    parts = [p.strip() for p in str(text or "").split(",")]
    if not parts[0] or parts[0] == "unknown":
        return "unknown"
    if parts[0] == "ECDH" and len(parts) > 1:
        return parts[1]
    if parts[0] == "DH" and len(parts) > 1:
        m = re.match(r"^([0-9]+) bits", parts[1])
        return "ffdhe" + m.group(1) if m else "unknown"
    return parts[0]


def pqc_snapshot_import(report):
    """Collector lines from the pqc_crypto_report fact of pqc.ansible's crypto_posture_snapshot role.

    Returns {"rows": [], "lines": [...], "assessment_date": "YYYY-MM-DD" or ""}. The lines are the
    Linux collector's line protocol, so they go through pqc_collector_lines('linux') and the mapper
    like collected lines. The role's own risk and posture fields are not read: the policy decides.
    """
    n = _Notes()
    out = ["info|platform|pqc_ansible_snapshot"]
    if not isinstance(report, dict) or not isinstance(report.get("host"), str) or not report.get("host") \
            or not any(isinstance(report.get(k), list) for k in _SNAPSHOT_SECTIONS):
        n.note("not_read", "snapshot", "report",
               "not a pqc_crypto_report: no host, or none of its inventory sections is a list")
        return _mark_unsafe({"rows": [], "lines": out + n.lines, "assessment_date": ""})

    out.append("info|snapshot_subject|" + n.field(report["host"], "snapshot"))
    date = ""
    stamp = report.get("collected_at")
    if isinstance(stamp, str) and re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(T|$)", stamp):
        date = stamp[:10]
    else:
        out.append("info|snapshot_collected_at|not stated")

    version = str(report.get("openssl_version") or "").split()
    if len(version) >= 2 and version[0] == "OpenSSL":
        out.append("openssl|" + n.field(version[1], "openssl"))
    if str(report.get("openssl_kem_algorithms_rc")) == "0" and isinstance(report.get("openssl_kem_algorithms"), str):
        out.append("mlkem_available|" + ("yes" if re.search(r"ML-KEM", report["openssl_kem_algorithms"], re.I) else "no"))
    policy = report.get("crypto_policy") if isinstance(report.get("crypto_policy"), dict) else {}
    profile = str(policy.get("profile") or "").strip()
    if profile and profile != "unknown" and " " not in profile:
        out.append("crypto_policy|" + n.field(profile, "crypto_policy"))
    if isinstance(policy.get("fips_enabled"), bool):
        out.append("fips|" + ("1" if policy["fips_enabled"] else "0"))

    for section in _CERT_LISTS:
        for c in report.get(section) if isinstance(report.get(section), list) else []:
            if not isinstance(c, dict) or not c.get("path"):
                n.note("malformed", section)
                continue
            path = n.field(c["path"], "cert")
            alg = str(c.get("public_key_algorithm") or "").strip()
            size = str(c.get("public_key_size") or "").strip()
            size = size if size.isdigit() and size != "0" else ""
            sig = str(c.get("signature_algorithm") or "").strip()
            sig = "" if sig == "unknown" else n.field(sig, "cert")
            if not alg or alg == "unknown":
                out.append("cert|%s|unparsable|||" % path)
                continue
            if alg == "id-ecPublicKey":
                # the report carries the key size, not the curve: the row is ECDSA with no curve stated
                n.note("unsized", "cert", c["path"])
                out.append("cert|%s|ECDSA|||%s" % (path, sig))
            else:
                out.append("cert|%s|%s|%s||%s" % (path, n.field(alg, "cert"), size, sig))

    for k in report.get("ssh_host_keys") if isinstance(report.get("ssh_host_keys"), list) else []:
        if not isinstance(k, dict) or not k.get("path"):
            n.note("malformed", "ssh_host_keys")
            continue
        typ = str(k.get("algorithm") or "").strip()
        bits = str(k.get("bits") or "").strip()
        out.append("sshkey|%s|%s|%s" % (n.field(k["path"], "sshkey"), n.field(typ, "sshkey") if typ else "unparsable",
                                        bits if bits.isdigit() and bits != "0" else ""))

    seen = set()
    for line in report.get("sshd_crypto_lines") if isinstance(report.get("sshd_crypto_lines"), list) else []:
        parts = str(line).split(None, 1)
        key = parts[0].lower() if parts else ""
        if key not in _SSHD_LISTS or key in seen:
            continue   # HostKey paths, and the file's copy of a list sshd -T already gave
        seen.add(key)
        names = [x.strip() for x in parts[1].split(",")] if len(parts) > 1 else []
        if not names or any(not x or x[0] in "+-^" for x in names):
            # a list written as a change to the default (+, -, ^) does not say what sshd negotiates
            n.note("unparsed", "sshd", parts[0])
            continue
        for name in names:
            out.append("%s|%s" % (_SSHD_LISTS[key], n.field(name, "sshd")))

    for s in report.get("tls_services") if isinstance(report.get("tls_services"), list) else []:
        port = str(s.get("port") or "") if isinstance(s, dict) else ""
        if not port.isdigit():
            n.note("malformed", "tls_services")
            continue
        protocol = str(s.get("protocol") or "").strip()
        protocol = "" if protocol == "unknown" else n.field(protocol, "tls")
        out.append("tls|%s|%s|%s" % (port, n.field(_temp_key_group(s.get("key_exchange")), "tls"), protocol))
        cipher = str(s.get("cipher") or "").strip()
        if cipher and cipher not in ("unknown", "0000", "(NONE)"):
            out.append("tlssuite|%s|%s|%s" % (port, protocol, n.field(cipher, "tlssuite")))

    for p in report.get("tls13_probes") if isinstance(report.get("tls13_probes"), list) else []:
        port = str(p.get("port") or "") if isinstance(p, dict) else ""
        if port.isdigit():
            ok = p.get("handshake_ok")
            out.append("tls13|tls:%s|%s" % (port, "yes" if ok is True else ("no" if ok is False else "unknown")))

    return _mark_unsafe({"rows": [], "lines": out + n.lines + ["end:ok"], "assessment_date": date})


class FilterModule(object):
    def filters(self):
        return {"pqc_cbom_export": pqc_cbom_export,
                "pqc_cbom_import": pqc_cbom_import,
                "pqc_snapshot_import": pqc_snapshot_import}
