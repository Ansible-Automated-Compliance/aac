#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Send the customer's inventory catalog to the AAC Customer Portal.

Every connection between AAC and the Portal starts on the customer side. This
module reads the `inventory_catalog` view of the customer's own compliance
database and POSTs it to the Portal in batches. The Portal never calls in.

Contract (Portal inventory push, already live):

    POST {portal_url}/api/portal/v1/tenants/{tenant_id}/inventory
    Authorization: Bearer <token>      X-Token-Id: <token id>   (scope inventory_push)
    {"snapshot_id": "...", "sequence": 0, "final": false, "items": [...]}

The pure logic (validation, batching, the response state machine) is plain
Python with an injectable transport and clock so the unit tests run without a
database or a network. The Ansible wrapper is `main()` at the bottom.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import time

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
---
module: aac_portal_inventory_push
short_description: Push the inventory catalog from the AAC database to the Customer Portal
description:
  - Reads C(inventory_catalog) from the compliance database, validates every row against the
    Portal's inventory push contract, and sends it in contiguous batches under one snapshot id.
  - The connection is always opened by this module (customer to Portal). The token is read from
    the module arguments and is never written to output.
  - With check mode it reads and validates, sends nothing, and reports how many rows and batches
    it would send.
options:
  portal_url:
    description: Portal base URL, C(https) only.
    type: str
    required: true
  tenant_id:
    description: Tenant id the token belongs to.
    type: str
    required: true
  token:
    description: Portal token secret with scope C(inventory_push).
    type: str
    required: true
  token_id:
    description: Portal token id (sent as C(X-Token-Id)).
    type: str
    required: true
  validate_certs:
    description: Verify the Portal's TLS certificate.
    type: bool
    default: true
  db_host:
    description: Compliance database host.
    type: str
    required: true
  db_port:
    type: int
    default: 5432
  db_name:
    type: str
    default: compliance
  db_user:
    type: str
    required: true
  db_password:
    description: Database password. Empty for trust or certificate authentication.
    type: str
    default: ""
  max_items:
    description: Items per batch (Portal limit 5000).
    type: int
    default: 5000
  max_body_bytes:
    description: Encoded body size limit per batch (Portal limit 2 MiB).
    type: int
    default: 1500000
  max_retries:
    description: Retries of one batch after a network error or 5xx.
    type: int
    default: 5
  max_rate_limit_waits:
    description: Waits of one batch after a 429.
    type: int
    default: 10
  retry_base_seconds:
    type: float
    default: 2.0
  retry_max_seconds:
    type: float
    default: 60.0
  timeout:
    description: Seconds per HTTP request.
    type: int
    default: 60
author:
  - AAC
"""

EXAMPLES = r"""
- name: Send inventory to the Portal
  aac_portal_inventory_push:
    portal_url: "https://<portal-host>"
    tenant_id: "00000000-0000-0000-0000-000000000000"
    token: "{{ portal_inventory_push_token }}"
    token_id: "{{ portal_inventory_push_token_id }}"
    db_host: "{{ pg_host }}"
    db_user: "{{ pg_user }}"
    db_password: "{{ pg_password }}"
"""

RETURN = r"""
snapshot_id:
  description: Snapshot id used for this run.
  returned: always
  type: str
rows:
  description: Catalog rows read and validated.
  returned: always
  type: int
batches:
  description: Batches sent (or planned under check mode).
  returned: always
  type: int
rows_retired:
  description: Rows the Portal retired when the final batch was accepted.
  returned: when sent
  type: int
rows_in_snapshot:
  description: Rows in the snapshot according to the Portal.
  returned: when sent
  type: int
responses:
  description: Per batch HTTP status and Portal status.
  returned: when sent
  type: list
"""

# ── Portal contract ──────────────────────────────────────────────────────────

PORTAL_MAX_ITEMS = 5000
PORTAL_MAX_BYTES = 2 * 1024 * 1024
INT32_MAX = 2147483647
SNAPSHOT_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
OK_STATUSES = ("accepted", "replayed", "already_final")

# Same rows and field names the retired inbound endpoint served.
CATALOG_SQL = """
SELECT vendor, product, version, cpe, host_count, source,
       first_seen_at, last_seen_at
  FROM inventory_catalog
 ORDER BY product, vendor, version, source
"""

# (field, required, min length, max length)
_TEXT_FIELDS = (
    ("vendor", False, 0, 255),
    ("product", True, 1, 255),
    ("version", True, 1, 100),
    ("cpe", False, 1, 1024),
    ("source", False, 1, 20),
)
_TIME_FIELDS = ("first_seen_at", "last_seen_at")


class PushError(Exception):
    """A failure with a stable `kind` and an operator-facing message."""

    def __init__(self, kind, message, **extra):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.extra = extra


class TransportError(Exception):
    """The request did not complete (connection, timeout). Safe to resend."""


class RowError(Exception):
    def __init__(self, index, field, message, row):
        super().__init__("row %d field %s: %s" % (index, field, message))
        self.index = index
        self.field = field
        self.message = message
        self.row = row


# ── Validation ───────────────────────────────────────────────────────────────


def describe_row(row):
    """Short identity of a row for messages; never the token, never huge."""
    def clip(value):
        text = "" if value is None else str(value)
        return text if len(text) <= 60 else text[:57] + "..."

    return "vendor=%r product=%r version=%r source=%r" % (
        clip(row.get("vendor")), clip(row.get("product")),
        clip(row.get("version")), clip(row.get("source")))


def _timestamp(value, index, field, row):
    if isinstance(value, datetime.datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise RowError(index, field, "not an ISO-8601 timestamp", row)
    else:
        raise RowError(index, field, "must be a timestamp, got %s" % type(value).__name__, row)
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise RowError(index, field, "timestamp has no timezone", row)
    return parsed.isoformat()


def normalize_row(raw, index):
    """Return the contract item for one catalog row, or raise RowError.

    Nothing is truncated or repaired: a value outside the contract fails the
    run naming the row and field. A None optional field is left out (the
    Portal treats a missing key as absent; `source` then defaults to 'auto').
    """
    item = {}
    for field, required, low, high in _TEXT_FIELDS:
        value = raw.get(field)
        if value is None:
            if required:
                raise RowError(index, field, "is required", raw)
            continue
        if not isinstance(value, str):
            raise RowError(index, field, "must be text, got %s" % type(value).__name__, raw)
        if not low <= len(value) <= high:
            raise RowError(index, field, "length %d is outside %d..%d" % (len(value), low, high), raw)
        item[field] = value
    count = raw.get("host_count")
    if count is not None:
        if isinstance(count, bool) or not isinstance(count, int):
            raise RowError(index, "host_count", "must be an integer, got %s" % type(count).__name__, raw)
        if not 0 <= count <= INT32_MAX:
            raise RowError(index, "host_count", "%d is outside 0..%d" % (count, INT32_MAX), raw)
        item["host_count"] = count
    for field in _TIME_FIELDS:
        if raw.get(field) is not None:
            item[field] = _timestamp(raw[field], index, field, raw)
    return item


def validate_rows(rows, max_reported=10):
    """Normalize every row. Raises PushError('validation') listing the first bad rows."""
    items, errors, bad = [], [], 0
    for index, raw in enumerate(rows):
        try:
            items.append(normalize_row(raw, index))
        except RowError as exc:
            bad += 1
            if len(errors) < max_reported:
                errors.append("row %d (%s) field %s: %s" % (
                    exc.index, describe_row(exc.row), exc.field, exc.message))
    if bad:
        more = "" if bad <= len(errors) else " (and %d more)" % (bad - len(errors))
        raise PushError(
            "validation",
            "%d of %d catalog rows do not meet the Portal contract; nothing was sent. %s%s. "
            "Fix the source data (inventory or manual product declarations) and run again."
            % (bad, len(rows), "; ".join(errors), more),
            bad_rows=bad)
    return items


# ── Snapshot ids, encoding, batching ─────────────────────────────────────────


def new_snapshot_id(now=None, token_hex=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    suffix = token_hex if token_hex is not None else os.urandom(4).hex()
    snapshot = "inv-%s-%s" % (now.strftime("%Y%m%dT%H%M%SZ"), suffix)
    if not SNAPSHOT_RE.match(snapshot):
        raise PushError("config", "generated snapshot id %r does not match the contract" % snapshot)
    return snapshot


def encode_batch(snapshot_id, sequence, final, items):
    """The exact request body: compact JSON, UTF-8."""
    body = {"snapshot_id": snapshot_id, "sequence": sequence, "final": final, "items": items}
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def plan_batches(items, snapshot_id, max_items=PORTAL_MAX_ITEMS, max_bytes=PORTAL_MAX_BYTES):
    """Split items into batches whose encoded body fits both limits.

    The body size is measured on the encoded bytes (the envelope for that
    batch's sequence and snapshot id, plus every item and the commas), with
    `final` taken as true, the longest spelling. An empty catalog yields one
    empty batch, which is sent as the final one so the Portal retires rows.
    """
    if not 1 <= max_items <= PORTAL_MAX_ITEMS:
        raise PushError("config", "max_items must be 1..%d" % PORTAL_MAX_ITEMS)
    if not 1024 <= max_bytes <= PORTAL_MAX_BYTES:
        raise PushError("config", "max_body_bytes must be 1024..%d" % PORTAL_MAX_BYTES)
    sizes = [len(json.dumps(i, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) for i in items]
    batches, start = [], 0
    while True:
        sequence = len(batches)
        base = len(encode_batch(snapshot_id, sequence, True, []))  # includes "[]"
        used, end = base, start
        while end < len(items) and end - start < max_items:
            extra = sizes[end] + (1 if end > start else 0)
            if used + extra > max_bytes:
                break
            used += extra
            end += 1
        if end == start and start < len(items):
            raise PushError(
                "validation",
                "row %d (%s) alone needs %d bytes, over the %d byte limit"
                % (start, describe_row(items[start]), base + sizes[start], max_bytes))
        batches.append(items[start:end])
        start = end
        if start >= len(items):
            return batches


# ── Sending ──────────────────────────────────────────────────────────────────


def scrub(text, secrets):
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text


def _backoff(attempt, base, cap):
    return min(base * (2 ** (attempt - 1)), cap)


def _retry_after(headers, fallback, cap):
    try:
        return min(max(float(headers.get("retry-after", "")), 0.0), cap)
    except (TypeError, ValueError):
        return fallback


def _describe_422(body, first_row):
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "the Portal did not say which field"
    if isinstance(payload, dict):
        payload = payload.get("detail", payload.get("errors", []))
    lines = []
    for entry in payload if isinstance(payload, list) else []:
        if not isinstance(entry, dict):
            continue
        field, message = str(entry.get("field", "?")), str(entry.get("message", entry.get("msg", "")))
        match = re.match(r"items\[(\d+)\]\.?(.*)", field)
        if match:
            field = "row %d field %s" % (first_row + int(match.group(1)), match.group(2) or "(item)")
        lines.append("%s: %s" % (field, message))
    return "; ".join(lines[:10]) or "the Portal did not say which field"


def send_batch(transport, url, headers, body, sequence, first_row, sleep=time.sleep,
               max_retries=5, max_rate_limit_waits=10, retry_base=2.0, retry_cap=60.0,
               validate_certs=True, timeout=60, secrets=(), log=None):
    """Send one batch and return (http_status, portal_response).

    Network errors and 5xx are retried with bounded backoff, the same body each
    time (the Portal answers `replayed`). 429 waits. Everything else is final.
    """
    log = log or (lambda message: None)
    failures = waits = 0
    while True:
        try:
            status, resp_headers, data = transport(url, headers, body, validate_certs, timeout)
        except TransportError as exc:
            failures += 1
            if failures > max_retries:
                raise PushError(
                    "network", scrub("batch %d: no response from the Portal after %d attempts (%s). "
                                     "Run again; a new run uses a new snapshot id." % (sequence, failures, exc), secrets))
            delay = _backoff(failures, retry_base, retry_cap)
            log("batch %d: network error (%s); resending the same batch in %.1fs" % (sequence, scrub(str(exc), secrets), delay))
            sleep(delay)
            continue
        if status == 200:
            try:
                response = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                response = None
            if not isinstance(response, dict) or response.get("status") not in OK_STATUSES:
                raise PushError("bad_response", "batch %d: HTTP 200 but the body is not a Portal inventory response "
                                                "(a proxy or the wrong URL?)" % sequence)
            if response.get("sequence") not in (None, sequence):
                raise PushError("bad_response", "batch %d: the Portal answered for sequence %r" % (sequence, response.get("sequence")))
            return status, response
        if 300 <= status < 400:
            raise PushError("redirect", "HTTP %d: the Portal URL answered with a redirect. Redirects are never followed "
                                        "(the token would be sent to another address). Set portal_url to the final "
                                        "https:// address of the Portal." % status, http_status=status)
        if status == 429:
            waits += 1
            if waits > max_rate_limit_waits:
                raise PushError("rate_limited", "batch %d: still rate limited (HTTP 429) after %d waits. "
                                                "Run again later." % (sequence, max_rate_limit_waits))
            delay = _retry_after(resp_headers, _backoff(waits, retry_base, retry_cap), retry_cap)
            log("batch %d: rate limited (429); waiting %.1fs" % (sequence, delay))
            sleep(delay)
            continue
        if status >= 500:
            failures += 1
            if failures > max_retries:
                raise PushError("server", "batch %d: the Portal kept answering HTTP %d after %d attempts. "
                                          "Run again; a new run uses a new snapshot id." % (sequence, status, failures))
            delay = _backoff(failures, retry_base, retry_cap)
            log("batch %d: HTTP %d; resending the same batch in %.1fs" % (sequence, status, delay))
            sleep(delay)
            continue
        if status == 401:
            raise PushError("auth", "HTTP 401: the Portal did not accept the token. Likely causes: the token secret or "
                                    "token id is wrong or expired, or the token does not carry scope inventory_push.", http_status=status)
        if status == 403:
            raise PushError("forbidden", "HTTP 403: the token is not valid for this tenant, or the tenant is inactive. "
                                         "Likely cause: the tenant id does not match the tenant the token was issued for.", http_status=status)
        if status == 409:
            raise PushError("conflict", "HTTP 409: the Portal found a gap in the batch sequence (batch %d). Nothing is lost: "
                                        "run the job again, a new run starts a new snapshot." % sequence, http_status=status)
        if status == 413:
            raise PushError("too_large", "HTTP 413: batch %d (%d bytes) is larger than the Portal accepts. Lower "
                                         "max_items or max_body_bytes." % (sequence, len(body)), http_status=status)
        if status == 422:
            raise PushError("rejected", "HTTP 422: the Portal rejected batch %d and applied none of it: %s"
                            % (sequence, _describe_422(data, first_row)), http_status=status)
        raise PushError("unexpected", "batch %d: unexpected HTTP %d from the Portal" % (sequence, status), http_status=status)


def push_inventory(items, portal_url, tenant_id, token, token_id, transport, snapshot_id=None,
                   sleep=time.sleep, max_items=PORTAL_MAX_ITEMS, max_bytes=1500000,
                   log=None, **send_options):
    """Send validated items. Returns the run summary dict."""
    if not portal_url.startswith("https://"):
        raise PushError("config", "portal_url must start with https:// (the token is sent to it)")
    if not TENANT_RE.match(tenant_id or ""):
        raise PushError("config", "tenant_id is missing or has characters outside A-Z a-z 0-9 . _ -")
    if not token or not token_id:
        raise PushError("config", "token and token_id are both required")
    snapshot_id = snapshot_id or new_snapshot_id()
    if not SNAPSHOT_RE.match(snapshot_id):
        raise PushError("config", "snapshot id %r does not match [A-Za-z0-9._-]{1,40}" % snapshot_id)
    batches = plan_batches(items, snapshot_id, max_items, max_bytes)
    url = "%s/api/portal/v1/tenants/%s/inventory" % (portal_url.rstrip("/"), tenant_id)
    headers = {"Authorization": "Bearer %s" % token, "X-Token-Id": token_id,
               "Content-Type": "application/json", "Accept": "application/json"}
    secrets = (token,)
    responses, first_row = [], 0
    final_response = None
    for sequence, batch in enumerate(batches):
        final = sequence == len(batches) - 1
        body = encode_batch(snapshot_id, sequence, final, batch)
        status, response = send_batch(transport, url, headers, body, sequence, first_row,
                                      sleep=sleep, secrets=secrets, log=log, **send_options)
        received = response.get("items_received")
        if response.get("status") == "accepted" and received is not None and received != len(batch) and log:
            log("batch %d: sent %d items, the Portal counted %r" % (sequence, len(batch), received))
        responses.append({"sequence": sequence, "http_status": status, "status": response.get("status"),
                          "items_received": received, "bytes": len(body)})
        if log:
            log("batch %d/%d: %d items, %d bytes, HTTP %d, portal status %s"
                % (sequence + 1, len(batches), len(batch), len(body), status, response.get("status")))
        first_row += len(batch)
        final_response = response
    return {"snapshot_id": snapshot_id, "rows": len(items), "batches": len(batches), "responses": responses,
            "rows_retired": final_response.get("rows_retired"),
            "rows_in_snapshot": final_response.get("rows_in_snapshot")}


# ── Real transport and database ──────────────────────────────────────────────


def http_transport(url, headers, body, validate_certs, timeout):
    """POST with ansible's URL helper. Returns (status, lowercase headers, body)."""
    from urllib.error import HTTPError, URLError

    from ansible.module_utils.urls import SSLValidationError, open_url
    try:
        response = open_url(url, data=body, headers=headers, method="POST",
                            validate_certs=validate_certs, timeout=timeout,
                            # never follow a redirect: the bearer token must go only to the configured URL
                            follow_redirects="none")
        return response.getcode(), {k.lower(): v for k, v in response.headers.items()}, response.read()
    except HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read() or b""
    except SSLValidationError as exc:
        raise PushError("tls", "TLS verification of the Portal failed (%s). Install the Portal's CA in the "
                               "execution environment. Verification stays on by default." % exc)
    except URLError as exc:
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            raise PushError("tls", "TLS verification of the Portal failed (%s). Install the Portal's CA in the "
                                   "execution environment. Verification stays on by default." % exc)
        raise TransportError(str(exc))
    except (OSError, ValueError) as exc:
        raise TransportError(str(exc))


def read_catalog(host, port, name, user, password):
    try:
        import psycopg2
    except ImportError:
        raise PushError("config", "psycopg2 is not available in the execution environment")
    options = {"host": host, "port": port, "dbname": name, "user": user, "connect_timeout": 30}
    if password:
        options["password"] = password
    try:
        connection = psycopg2.connect(**options)
    except psycopg2.Error as exc:
        raise PushError("database", "cannot connect to the compliance database: %s" % str(exc).strip().splitlines()[0])
    try:
        connection.set_session(readonly=True)
        with connection.cursor() as cursor:
            cursor.execute(CATALOG_SQL)
            columns = [column[0] for column in cursor.description]
            return [dict(zip(columns, record)) for record in cursor.fetchall()]
    except psycopg2.Error as exc:
        raise PushError("database", "reading inventory_catalog failed: %s. Has refresh_inventory_catalog.yml run?"
                        % str(exc).strip().splitlines()[0])
    finally:
        connection.close()


def main():
    module = AnsibleModule(
        argument_spec=dict(
            portal_url=dict(type="str", required=True),
            tenant_id=dict(type="str", required=True),
            token=dict(type="str", required=True, no_log=True),
            token_id=dict(type="str", required=True),
            validate_certs=dict(type="bool", default=True),
            db_host=dict(type="str", required=True),
            db_port=dict(type="int", default=5432),
            db_name=dict(type="str", default="compliance"),
            db_user=dict(type="str", required=True),
            db_password=dict(type="str", default="", no_log=True),
            max_items=dict(type="int", default=PORTAL_MAX_ITEMS),
            max_body_bytes=dict(type="int", default=1500000),
            max_retries=dict(type="int", default=5),
            max_rate_limit_waits=dict(type="int", default=10),
            retry_base_seconds=dict(type="float", default=2.0),
            retry_max_seconds=dict(type="float", default=60.0),
            timeout=dict(type="int", default=60),
        ),
        supports_check_mode=True,
    )
    p = module.params
    notes = []
    try:
        if not p["portal_url"].startswith("https://"):
            raise PushError("config", "portal_url must start with https:// (the token is never sent in clear text)")
        rows = read_catalog(p["db_host"], p["db_port"], p["db_name"], p["db_user"], p["db_password"])
        items = validate_rows(rows)
        if module.check_mode:
            if not p["portal_url"].startswith("https://"):
                raise PushError("config", "portal_url must start with https:// (the token is sent to it)")
            batches = plan_batches(items, new_snapshot_id(), p["max_items"], p["max_body_bytes"])
            module.exit_json(changed=False, rows=len(items), batches=len(batches), snapshot_id="",
                             msg="check mode: would send %d rows in %d batches; nothing was sent"
                                 % (len(items), len(batches)))
        summary = push_inventory(
            items, p["portal_url"], p["tenant_id"], p["token"], p["token_id"], http_transport,
            max_items=p["max_items"], max_bytes=p["max_body_bytes"], log=notes.append,
            max_retries=p["max_retries"], max_rate_limit_waits=p["max_rate_limit_waits"],
            retry_base=p["retry_base_seconds"], retry_cap=p["retry_max_seconds"],
            validate_certs=p["validate_certs"], timeout=p["timeout"])
    except PushError as exc:
        module.fail_json(msg=scrub(exc.message, (p["token"],)), failure_kind=exc.kind, log=notes, **exc.extra)
    module.exit_json(changed=True, log=notes,
                     msg="sent %d rows in %d batches (snapshot %s); the Portal retired %s rows"
                         % (summary["rows"], summary["batches"], summary["snapshot_id"], summary["rows_retired"]),
                     **summary)


if __name__ == "__main__":
    main()
