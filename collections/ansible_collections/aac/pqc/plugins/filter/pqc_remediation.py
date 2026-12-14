# -*- coding: utf-8 -*-
# Apache-2.0 (see the collection LICENSE)
"""Planning and parsing for the aac.pqc remediation roles.

Everything here runs on the controller and reads text the roles collected
from the managed host with read-only commands. Nothing here decides whether
an algorithm is acceptable: the roles apply what they are asked to apply, and
these functions work out whether the platform can do it and what would have to
change.

Filters:

  pqc_crypto_policy_plan   what `update-crypto-policies --set` argument, if
                           any, enables post-quantum algorithms on this RHEL
                           release, or why the release cannot
  pqc_hybrid_names         the ML-KEM names in a crypto-policies state or
                           back-end file
  pqc_tls_groups_plan      the requested TLS groups this host's OpenSSL lists
  pqc_nginx_versions       nginx version and the OpenSSL it runs with
  pqc_nginx_tls_plan       what a drop-in and in-place edits must change in an
                           nginx configuration (from `nginx -T`)
  pqc_nginx_unsafe_targets why a file the plan names must not be touched
                           (missing, not a regular file, a symlink, resolves
                           outside the configuration root)
  pqc_tls_negotiated_group the group an `openssl s_client` handshake agreed
"""
from __future__ import annotations

import fnmatch
import posixpath
import re

DOCUMENTATION = r"""
name: pqc_remediation
short_description: Plans and parsers for the aac.pqc remediation roles
description:
  - Controller-side helpers for C(aac.pqc.remediate_crypto_policy) and
    C(aac.pqc.remediate_nginx_tls). They never classify an algorithm.
"""

PREDEFINED_POLICIES = ("LEGACY", "DEFAULT", "FUTURE", "FIPS")
# \Z, not $: `$` also matches before a trailing newline. A leading letter or
# digit, so a value can never be read as an option by the command it reaches.
POLICY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*(:[A-Za-z0-9][A-Za-z0-9_-]*)*\Z")
GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*\Z")
PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]+\Z")
NGINX_ROOT = "/etc/nginx"
MANAGED_HEADER = "# Managed by aac.pqc.remediate_nginx_tls."
# A name that carries a post-quantum key-encapsulation part. This is naming,
# not a judgement: it tells a hybrid or pure post-quantum group from a
# classical one so "keep one classical group" can be honoured.
POST_QUANTUM_NAME = re.compile(r"mlkem|kyber|frodo|bikel|hqc|sntrup", re.I)

DOC_RHEL9_PQ = ("RHEL 9 Security hardening, 4.1.2 Post-quantum cryptography and "
                "4.6 Enabling post-quantum algorithms system-wide")
DOC_RHEL10_0 = ("RHEL 10.0 release notes, Technology Preview features, Security: "
                "crypto-policies-pq-preview")
DOC_RHEL10_1 = ("RHEL 10.1 release notes, New features, Security: crypto-policies "
                "enable PQC algorithms by default; RHEL 10 Manage system-wide "
                "cryptographic policies, Post-quantum cryptography")


def _version_tuple(version):
    parts = re.findall(r"\d+", str(version or ""))
    if not parts:
        raise ValueError("no version number in %r" % (version,))
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    return major, minor


def _plan(action, current, target, reason, doc):
    return {
        "action": action,          # none | set | blocked
        "current": current,
        "target": target,
        "reason": reason,
        "documentation": doc,
    }


def pqc_crypto_policy_plan(current, distribution_version, pq_module_present=False):
    """Work out how this RHEL release enables post-quantum algorithms.

    current               output of `update-crypto-policies --show`
    distribution_version  ansible_distribution_version, e.g. "9.7"
    pq_module_present     whether the PQ subpolicy file is on the host (RHEL 9)

    Returns a plan; `action` is `none` (already enabled), `set` (run
    `update-crypto-policies --set <target>`) or `blocked` (this release, or
    this policy, cannot be changed by the role; nothing is changed).
    """
    current = str(current or "").strip()
    if not POLICY_RE.match(current):
        return _plan("blocked", current, None,
                     "the current policy %r is not a plain policy name; it needs review" % current,
                     None)
    try:
        major, minor = _version_tuple(distribution_version)
    except ValueError as exc:
        return _plan("blocked", current, None, str(exc), None)

    base, subpolicies = current.split(":")[0], current.split(":")[1:]

    if major == 9:
        if minor < 7:
            return _plan("blocked", current, None,
                         "RHEL %d.%d has no PQ subpolicy; it was introduced in RHEL 9.7. "
                         "The host needs an update to RHEL 9.7 or later." % (major, minor),
                         DOC_RHEL9_PQ)
        if "PQ" in subpolicies:
            return _plan("none", current, current,
                         "the PQ subpolicy is already applied", DOC_RHEL9_PQ)
        if base not in PREDEFINED_POLICIES:
            return _plan("blocked", current, None,
                         "the base policy %r is not one of %s; the PQ subpolicy is documented "
                         "for the predefined policies only, so a custom policy needs review"
                         % (base, ", ".join(PREDEFINED_POLICIES)), DOC_RHEL9_PQ)
        if not pq_module_present:
            return _plan("blocked", current, None,
                         "the PQ subpolicy file is not on the host; update the crypto-policies "
                         "package to the RHEL 9.7 version or later", DOC_RHEL9_PQ)
        return _plan("set", current, ":".join([base] + subpolicies + ["PQ"]),
                     "apply the PQ subpolicy on top of the current policy", DOC_RHEL9_PQ)

    if major == 10:
        if minor < 1:
            return _plan("blocked", current, None,
                         "on RHEL 10.0 system-wide post-quantum cryptography is a Technology "
                         "Preview (package crypto-policies-pq-preview, subpolicy TEST-PQ) and "
                         "this role does not apply a Technology Preview. The host needs an "
                         "update to RHEL 10.1 or later, where it is enabled by default.",
                         DOC_RHEL10_0)
        if "NO-PQ" in subpolicies:
            kept = [s for s in subpolicies if s != "NO-PQ"]
            return _plan("set", current, ":".join([base] + kept),
                         "remove the NO-PQ subpolicy, which turns the default post-quantum "
                         "algorithms off", DOC_RHEL10_1)
        if base not in PREDEFINED_POLICIES:
            return _plan("blocked", current, None,
                         "the base policy %r is not one of %s; post-quantum algorithms are "
                         "documented as enabled by default in the predefined policies only, so "
                         "a custom policy needs review" % (base, ", ".join(PREDEFINED_POLICIES)),
                         DOC_RHEL10_1)
        return _plan("none", current, current,
                     "post-quantum algorithms are enabled by default in every predefined "
                     "policy from RHEL 10.1, and NO-PQ is not applied", DOC_RHEL10_1)

    return _plan("blocked", current, None,
                 "RHEL %d is not supported by this role (RHEL 9 and 10 only)" % major, None)


def pqc_hybrid_names(text):
    """The ML-KEM names in a crypto-policies state or back-end file, in order."""
    seen = []
    for name in re.findall(r"[A-Za-z0-9_@.-]*mlkem[A-Za-z0-9_@.-]*", str(text or ""), re.I):
        name = name.strip(".-")
        if name and name not in seen:
            seen.append(name)
    return seen


def _is_post_quantum(name):
    return bool(POST_QUANTUM_NAME.search(name))


def pqc_tls_groups_plan(requested, host_groups, keep_classical=True):
    """Keep only the requested TLS groups this host's OpenSSL lists.

    requested       ordered list of group names the operator asked for
    host_groups     output of `openssl list -tls1_3 -tls-groups` (colon separated)
    keep_classical  require at least one classical group in the result
    """
    if isinstance(requested, str):
        requested = [g for g in re.split(r"[:\s,]+", requested) if g]
    requested = [str(g) for g in (requested or [])]
    bad = [g for g in requested if not GROUP_RE.match(g)]
    available = {g.lower(): g for g in re.split(r"[:\s]+", str(host_groups or "")) if GROUP_RE.match(g)}

    offered, dropped = [], []
    for group in requested:
        if group in bad:
            continue
        if group.lower() in available:
            if available[group.lower()] not in offered:
                offered.append(available[group.lower()])
        else:
            dropped.append(group)

    post_quantum = [g for g in offered if _is_post_quantum(g)]
    classical = [g for g in offered if not _is_post_quantum(g)]

    blocked = None
    if bad:
        blocked = "group names that are not plain names: %s" % ", ".join(bad)
    elif not available:
        blocked = ("this host's OpenSSL lists no TLS groups (`openssl list -tls-groups` "
                   "needs OpenSSL 3.5 or later)")
    elif not post_quantum:
        blocked = ("this host's OpenSSL lists none of the requested post-quantum groups (%s)"
                   % ", ".join([g for g in requested if _is_post_quantum(g)] or ["none requested"]))
    elif keep_classical and not classical:
        blocked = ("no classical group would be left for clients without ML-KEM; request one "
                   "the host lists, or set the keep-classical variable to false")

    return {
        "requested": requested,
        "offered": offered,
        "dropped": dropped,
        "post_quantum": post_quantum,
        "classical": classical,
        "value": ":".join(offered),
        "blocked": blocked,
    }


def pqc_nginx_versions(nginx_v_output):
    """nginx version and OpenSSL versions from `nginx -V` (it prints to stderr)."""
    text = str(nginx_v_output or "")
    version = re.search(r"nginx version: [A-Za-z-]+/([0-9][0-9A-Za-z.]*)", text)
    built = re.search(r"built with OpenSSL ([0-9][0-9A-Za-z.]*)", text)
    running = re.search(r"running with OpenSSL ([0-9][0-9A-Za-z.]*)", text)
    return {
        "nginx": version.group(1) if version else None,
        "openssl_built_with": built.group(1) if built else None,
        # nginx prints "running with" only when it differs from "built with"
        "openssl_running_with": (running or built).group(1) if (running or built) else None,
    }


# --------------------------------------------------------------- nginx -T

_FILE_HEADER = re.compile(r"^# configuration file (\S.*):\s*$")


def _split_dump(dump):
    """`nginx -T` output -> ordered [(path, text)]."""
    files, path, lines = [], None, []
    for line in str(dump or "").splitlines():
        header = _FILE_HEADER.match(line)
        if header:
            if path is not None:
                files.append((path, "\n".join(lines)))
            path, lines = header.group(1), []
        elif path is not None:
            lines.append(line)
    if path is not None:
        files.append((path, "\n".join(lines)))
    return files


def _tokens(text):
    """Yield (token, line). Tokens are words, quoted strings, `;`, `{`, `}`."""
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch.isspace():
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch in ";{}":
            yield ch, line
            i += 1
        elif ch in "\"'":
            start, quote, begin = i + 1, ch, line
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\":
                    i += 1
                if i < n and text[i] == "\n":
                    line += 1
                i += 1
            yield text[start:i], begin
            i += 1
        else:
            start = i
            while i < n and not text[i].isspace() and text[i] not in ";{}":
                # ${var} inside a word is not a block
                if text[i] == "$" and i + 1 < n and text[i + 1] == "{":
                    while i < n and text[i] != "}":
                        i += 1
                i += 1
            yield text[start:i], line


def _glob_match(path, pattern):
    """Match like the glob() nginx uses for `include`: `*` never crosses a `/`."""
    parts, wanted = path.split("/"), pattern.split("/")
    return len(parts) == len(wanted) and all(fnmatch.fnmatchcase(p, w) for p, w in zip(parts, wanted))


def _safe_under(path, root):
    """A plain absolute path, already normalised, with no `..`, below root."""
    path = str(path or "")
    if not PATH_RE.match(path) or ".." in path.split("/"):
        return False
    return posixpath.normpath(path) == path and path.startswith(root.rstrip("/") + "/")


def _walk(path, files, prefix, stack, out, includes, visited, depth=0):
    if depth > 20:
        raise ValueError("nginx include depth over 20 at %s" % path)
    visited.add(path)
    statement, first_line = [], None
    for token, line in _tokens(files[path]):
        if token == ";":
            if statement:
                name, args = statement[0], statement[1:]
                if name == "include" and args:
                    pattern = args[0] if args[0].startswith("/") else posixpath.join(prefix, args[0])
                    includes.append({"pattern": pattern, "context": list(stack)})
                    for other in sorted(files):
                        if other != path and _glob_match(other, pattern):
                            _walk(other, files, prefix, stack, out, includes, visited, depth + 1)
                else:
                    out.append({"directive": name, "args": args, "file": path,
                                "line": first_line, "context": list(stack)})
            statement, first_line = [], None
        elif token == "{":
            stack.append(statement[0] if statement else "")
            statement, first_line = [], None
        elif token == "}":
            if stack:
                stack.pop()
            statement, first_line = [], None
        else:
            if not statement:
                first_line = line
            statement.append(token)


def _level(context):
    if context == ["http"]:
        return "http"
    if context[:2] == ["http", "server"]:
        return "server"
    return "other"


def pqc_nginx_tls_plan(dump, dropin, protocols, groups_value, dropin_state=None, config_root=NGINX_ROOT):
    """What must change so every http-context TLS server uses the requested
    protocols and key-exchange groups.

    dump          stdout of `nginx -T`
    dropin        path of the drop-in this role manages
    protocols     list of ssl_protocols parameters
    groups_value  colon-separated group list for ssl_ecdh_curve
    dropin_state  what a stat of the drop-in path on the host says:
                  {"exists": bool, "regular": bool, "text": str}. The dump is
                  never asked whether the drop-in exists.

    The drop-in carries a directive only where the operator's files do not set
    it at http level (nginx rejects a duplicate). Lines in the operator's files
    that set a different value, at http or server level, are listed as
    in-place edits: one directive line each, never the file.

    The dump is the operator's files printed one after another behind
    `# configuration file <path>:` lines, so a file body can imitate such a
    line. A section is believed only when its path is a plain path, appears
    once, and is reached from the main file through `include`; the role then
    checks on the host that each path exists (pqc_nginx_unsafe_targets). A
    forged line names a path that fails one of those.
    """
    state = dict(dropin_state or {})
    exists = bool(state.get("exists"))
    text = str(state.get("text") or "")
    managed = exists and bool(state.get("regular")) and text.startswith(MANAGED_HEADER)
    result = {
        "blocked": None, "main": None, "files": [], "dropin": dropin, "dropin_wanted": False,
        "dropin_directives": [], "dropin_content": "", "dropin_exists": exists,
        "dropin_managed": managed, "dropin_changed": False, "conflicts": [], "edits": [],
        "outside_http": [], "changes": False,
    }

    def block(reason):
        # nothing a blocked plan carries may be acted on
        result.update({"blocked": reason, "edits": [], "dropin_wanted": False, "dropin_content": "",
                       "dropin_changed": False, "changes": False})
        return result

    sections = _split_dump(dump)
    order = [p for p, _ in sections]
    result["files"] = order
    if not order:
        return block("`nginx -T` printed no configuration file")
    if not _safe_under(dropin, config_root) or not str(dropin).endswith(".conf"):
        return block("the drop-in path %s is not a normalised path to a .conf file below %s"
                     % (dropin, config_root))
    odd = [p for p in order if not PATH_RE.match(p) or ".." in p.split("/") or posixpath.normpath(p) != p]
    if odd:
        return block("`nginx -T` names configuration files that are not plain, normalised paths: %s"
                     % ", ".join(sorted(set(odd))))
    repeated = sorted({p for p in order if order.count(p) > 1})
    if repeated:
        return block("`nginx -T` names a configuration file more than once (%s); a file body may be "
                     "imitating a file header, so the output is not trusted" % ", ".join(repeated))

    files = dict(sections)
    main = order[0]
    result["main"] = main
    prefix = posixpath.dirname(main)
    occurrences, includes, visited = [], [], set()
    _walk(main, files, prefix, [], occurrences, includes, visited)
    unreached = [p for p in order if p not in visited]
    if unreached:
        return block("`nginx -T` prints file sections that no include reaches (%s); a file body may be "
                     "imitating a file header, so the output is not trusted" % ", ".join(unreached))

    # always, whatever the drop-in would carry: the path is acted on either way
    if not any(i["context"] == ["http"] and _glob_match(dropin, i["pattern"]) for i in includes):
        return block("no include in the http block matches %s, so the drop-in would not be read; "
                     "set the drop-in path to one the http block includes" % dropin)
    if exists and not state.get("regular"):
        return block("%s exists and is not a regular file (a symlink or a directory); it is not "
                     "written or removed" % dropin)
    if exists and not managed:
        return block("%s exists and was not written by this role (its first line is not the role's "
                     "header); it is not overwritten or removed" % dropin)

    protocols = [str(p) for p in protocols]
    wanted = {
        "ssl_protocols": " ".join(protocols),
        "ssl_ecdh_curve": str(groups_value),
    }

    def differs(directive, args):
        if directive == "ssl_protocols":
            return sorted(args) != sorted(protocols)
        if directive == "ssl_ecdh_curve":
            return args != [wanted["ssl_ecdh_curve"]]
        return args[1:] != [wanted["ssl_ecdh_curve"]]          # ssl_conf_command Groups <list>

    http_set, conflicts, outside = set(), [], []
    for occ in occurrences:
        name, args = occ["directive"], occ["args"]
        is_conf = name == "ssl_conf_command" and args and args[0].lower() in ("groups", "curves")
        if name not in wanted and not is_conf:
            continue
        key = "ssl_conf_command_groups" if is_conf else name
        level = _level(occ["context"])
        if occ["file"] == dropin:
            continue
        if level == "other":
            outside.append({"directive": name, "file": occ["file"], "line": occ["line"],
                            "context": occ["context"]})
            continue
        if level == "http" and not is_conf:
            http_set.add(name)
        if differs(name, args):
            conflicts.append({
                "directive": key, "file": occ["file"], "line": occ["line"], "level": level,
                "current": " ".join(args),
                "wanted": ("Groups " + wanted["ssl_ecdh_curve"]) if is_conf else wanted[name],
            })

    dropin_directives = [d for d in ("ssl_protocols", "ssl_ecdh_curve") if d not in http_set]
    content = ""
    if dropin_directives:
        content = "".join(
            [MANAGED_HEADER + " Do not edit: the role rewrites this file.\n"]
            + ["%s %s;\n" % (d, wanted[d]) for d in dropin_directives])
    dropin_changed = (text.strip() != content.strip()) if dropin_directives else exists

    edits, seen = [], set()
    for conflict in conflicts:
        marker = (conflict["file"], conflict["directive"])
        if marker in seen:
            continue
        seen.add(marker)
        if conflict["directive"] == "ssl_conf_command_groups":
            regexp = r"^(\s*)ssl_conf_command\s+(?i:groups|curves)\s+[^;]*;"
            replace = r"\1ssl_conf_command Groups %s;" % wanted["ssl_ecdh_curve"]
        else:
            regexp = r"^(\s*)%s\s+[^;]*;" % conflict["directive"]
            replace = r"\1%s %s;" % (conflict["directive"], wanted[conflict["directive"]])
        edits.append({"file": conflict["file"], "directive": conflict["directive"],
                      "regexp": regexp, "replace": replace})

    result.update({"conflicts": conflicts, "outside_http": outside})
    stray = sorted({e["file"] for e in edits if not _safe_under(e["file"], config_root)})
    if stray:
        return block("lines to change are in files that are not normalised paths below %s: %s"
                     % (config_root, ", ".join(stray)))

    result.update({
        "dropin_wanted": bool(dropin_directives),
        "dropin_directives": dropin_directives,
        "dropin_content": content,
        "dropin_changed": dropin_changed,
        "edits": edits,
        "changes": bool(dropin_changed or edits),
    })
    return result


def pqc_nginx_unsafe_targets(plan, stats, realpaths, config_root=NGINX_ROOT):
    """Why a file the plan names must not be touched; [] when every one is safe.

    plan       result of pqc_nginx_tls_plan
    stats      results of a stat (follow: false) of every path in plan.files
    realpaths  results of `realpath -e -- <file>` for every file to be edited

    Every file `nginx -T` named must exist on the host. Every file to be
    edited must be a regular file, not a symlink, whose real path is the path
    itself (no symlink in any directory above it) below the configuration root.
    A file with no result is unsafe: nothing is assumed.
    """
    by_stat = {r.get("item"): (r.get("stat") or {}) for r in (stats or []) if isinstance(r, dict)}
    by_real = {r.get("item"): r for r in (realpaths or []) if isinstance(r, dict)}
    root = config_root.rstrip("/") + "/"
    reasons = []
    for path in plan.get("files") or []:
        if not by_stat.get(path, {}).get("exists"):
            reasons.append("%s is named in the `nginx -T` output but is not a file on the host" % path)
    for path in sorted({e["file"] for e in plan.get("edits") or []}):
        stat = by_stat.get(path, {})
        if not stat.get("exists"):
            continue                                   # reported above
        if stat.get("islnk") or not stat.get("isreg"):
            reasons.append("%s is not a regular file (a symlink or a special file); it is not edited" % path)
            continue
        real = by_real.get(path) or {}
        resolved = str(real.get("stdout") or "").strip()
        if real.get("rc") != 0 or not resolved:
            reasons.append("the real path of %s could not be read; it is not edited" % path)
        elif resolved != path or not resolved.startswith(root):
            reasons.append("%s resolves to %s through a symlink; it is not edited" % (path, resolved))
    return reasons


def pqc_tls_negotiated_group(s_client_output):
    """The key-exchange group an `openssl s_client` handshake agreed, or ''.

    OpenSSL 3.5 prints "Negotiated TLS1.3 group: <name>"; earlier releases
    print "Server Temp Key: X25519, 253 bits" or "ECDH, prime256v1, 256 bits".
    A handshake that did not complete gives ''.
    """
    text = str(s_client_output or "")
    found = re.search(r"Negotiated TLS1\.3 group: ([A-Za-z0-9_-]+)", text)
    if found and found.group(1) != "<NULL>":
        return found.group(1)
    temp = re.search(r"^(?:Server|Peer) Temp Key: (.+)$", text, re.M)
    if temp:
        parts = [p.strip() for p in temp.group(1).split(",")]
        if parts[0] in ("ECDH", "DH") and len(parts) > 1 and not parts[1].endswith("bits"):
            return parts[1]
        return parts[0]
    return ""


class FilterModule(object):
    def filters(self):
        return {
            "pqc_crypto_policy_plan": pqc_crypto_policy_plan,
            "pqc_hybrid_names": pqc_hybrid_names,
            "pqc_tls_groups_plan": pqc_tls_groups_plan,
            "pqc_nginx_versions": pqc_nginx_versions,
            "pqc_nginx_tls_plan": pqc_nginx_tls_plan,
            "pqc_nginx_unsafe_targets": pqc_nginx_unsafe_targets,
            "pqc_tls_negotiated_group": pqc_tls_negotiated_group,
        }
