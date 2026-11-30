"""Tests for the Portal inventory push module (no database, no network).

The module's logic is plain Python with an injectable transport and sleep, so
the Portal's response codes are exercised against a scripted fake HTTP layer.
"""
from __future__ import annotations

import contextlib
import datetime
import importlib.util
import io
import json
import pathlib
import re
import sys

import pytest
import yaml

ROLE = pathlib.Path(__file__).resolve().parent.parent
MODULE_PATH = ROLE / "library" / "aac_portal_inventory_push.py"

_spec = importlib.util.spec_from_file_location("aac_portal_inventory_push", MODULE_PATH)
push = importlib.util.module_from_spec(_spec)
sys.modules["aac_portal_inventory_push"] = push
_spec.loader.exec_module(push)

TOKEN = "tok-SECRET-0123456789"
TOKEN_ID = "tid-1"
URL = "https://portal.example.invalid"
TENANT = "00000000-0000-0000-0000-000000000000"
UTC = datetime.timezone.utc


def row(**over):
    base = {
        "vendor": "redhat", "product": "openssl", "version": "3.0.7", "cpe": None, "host_count": 4,
        "source": "auto",
        "first_seen_at": datetime.datetime(2026, 11, 1, 3, 0, tzinfo=UTC),
        "last_seen_at": datetime.datetime(2026, 11, 29, 3, 0, tzinfo=UTC),
    }
    base.update(over)
    return base


def rows(n):
    return [row(product="pkg%05d" % i) for i in range(n)]


class FakePortal:
    """Scripted transport: each call pops the next (status, headers, body) or raises."""

    def __init__(self, script=None):
        self.script = list(script or [])
        self.calls = []

    def __call__(self, url, headers, body, validate_certs, timeout):
        self.calls.append({"url": url, "headers": dict(headers), "body": body,
                           "validate_certs": validate_certs})
        step = self.script.pop(0) if self.script else self.default(body)
        if isinstance(step, Exception):
            raise step
        status, hdrs, payload = step
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        return status, hdrs, payload

    @staticmethod
    def default(body):
        sent = json.loads(body)
        return 200, {}, {"snapshot_id": sent["snapshot_id"], "sequence": sent["sequence"],
                         "status": "accepted", "items_received": len(sent["items"]),
                         "final": sent["final"], "rows_retired": 3, "rows_in_snapshot": 9}


def ok(status="accepted", sequence=0, received=0):
    return 200, {}, {"snapshot_id": "s", "sequence": sequence, "status": status,
                     "items_received": received, "final": True, "rows_retired": 0, "rows_in_snapshot": 0}


def run_push(items, transport, **kw):
    sleeps, logs = [], []
    kw.setdefault("snapshot_id", "inv-test-0001")
    result = push.push_inventory(items, URL, TENANT, TOKEN, TOKEN_ID, transport,
                                 sleep=sleeps.append, log=logs.append, **kw)
    return result, sleeps, logs


# ── Validation ───────────────────────────────────────────────────────────────

def test_valid_row_maps_to_contract_fields():
    item = push.normalize_row(row(cpe="cpe:2.3:a:x:y:1"), 0)
    assert item == {
        "vendor": "redhat", "product": "openssl", "version": "3.0.7", "cpe": "cpe:2.3:a:x:y:1",
        "host_count": 4, "source": "auto",
        "first_seen_at": "2026-11-01T03:00:00+00:00", "last_seen_at": "2026-11-29T03:00:00+00:00",
    }


def test_none_optional_fields_are_left_out_not_sent_as_null():
    item = push.normalize_row(row(vendor=None, cpe=None, host_count=None, first_seen_at=None,
                                  last_seen_at=None, source=None), 0)
    assert item == {"product": "openssl", "version": "3.0.7"}


@pytest.mark.parametrize("over,field", [
    ({"product": None}, "product"),
    ({"product": ""}, "product"),
    ({"product": "p" * 256}, "product"),
    ({"version": ""}, "version"),
    ({"version": "v" * 101}, "version"),
    ({"vendor": "v" * 256}, "vendor"),
    ({"cpe": ""}, "cpe"),
    ({"cpe": "c" * 1025}, "cpe"),
    ({"source": "s" * 21}, "source"),
    ({"source": ""}, "source"),
    ({"host_count": -1}, "host_count"),
    ({"host_count": 2147483648}, "host_count"),
    ({"host_count": True}, "host_count"),
    ({"host_count": "4"}, "host_count"),
    ({"first_seen_at": datetime.datetime(2026, 1, 1)}, "first_seen_at"),
    ({"last_seen_at": "2026-01-01T00:00:00"}, "last_seen_at"),
    ({"last_seen_at": "yesterday"}, "last_seen_at"),
    ({"product": b"bytes"}, "product"),
])
def test_invalid_row_fails_naming_row_and_field(over, field):
    good = rows(2)
    bad = good + [row(**over)]
    with pytest.raises(push.PushError) as caught:
        push.validate_rows(bad)
    message = caught.value.message
    assert caught.value.kind == "validation"
    assert "row 2" in message and "field %s" % field in message
    assert "nothing was sent" in message


def test_boundary_values_are_accepted_and_never_truncated():
    edge = row(product="p" * 255, version="v" * 100, vendor="v" * 255, cpe="c" * 1024,
               source="s" * 20, host_count=2147483647)
    item = push.validate_rows([edge])[0]
    assert item["product"] == "p" * 255 and item["cpe"] == "c" * 1024 and item["host_count"] == 2147483647
    assert push.validate_rows([row(host_count=0)])[0]["host_count"] == 0


def test_string_timestamp_with_zone_is_accepted_and_z_is_understood():
    item = push.normalize_row(row(first_seen_at="2026-11-01T03:00:00Z"), 0)
    assert item["first_seen_at"] == "2026-11-01T03:00:00+00:00"


def test_many_bad_rows_are_counted_and_listed_up_to_ten():
    with pytest.raises(push.PushError) as caught:
        push.validate_rows([row(version="") for _ in range(25)])
    assert "25 of 25" in caught.value.message and "and 15 more" in caught.value.message


# ── Snapshot id ──────────────────────────────────────────────────────────────

def test_snapshot_id_matches_the_contract_and_is_fresh():
    ids = {push.new_snapshot_id() for _ in range(50)}
    assert len(ids) == 50
    for snapshot in ids:
        assert re.fullmatch(r"[A-Za-z0-9._-]{1,40}", snapshot)
    fixed = push.new_snapshot_id(datetime.datetime(2026, 11, 30, 1, 2, 3, tzinfo=UTC), "abcd1234")
    assert fixed == "inv-20261130T010203Z-abcd1234" and len(fixed) <= 40


def test_bad_snapshot_id_is_refused():
    with pytest.raises(push.PushError):
        run_push(rows(1), FakePortal(), snapshot_id="has space")
    with pytest.raises(push.PushError):
        run_push(rows(1), FakePortal(), snapshot_id="x" * 41)


# ── Batching ─────────────────────────────────────────────────────────────────

def test_item_count_limit():
    items = push.validate_rows(rows(5001))
    batches = push.plan_batches(items, "s")
    assert [len(b) for b in batches] == [5000, 1]
    assert len(push.plan_batches(items[:5000], "s")) == 1
    assert [len(b) for b in push.plan_batches(items, "s", max_items=2000)] == [2000, 2000, 1001]


def test_empty_catalog_is_one_empty_final_batch():
    batches = push.plan_batches([], "s")
    assert batches == [[]]
    fake = FakePortal()
    result, _, _ = run_push([], fake)
    sent = json.loads(fake.calls[0]["body"])
    assert result["batches"] == 1 and sent["items"] == [] and sent["final"] is True and sent["sequence"] == 0


def test_byte_limit_every_encoded_body_fits_and_nothing_is_lost():
    items = push.validate_rows([row(product="p%05d" % i, cpe="c" * 900) for i in range(400)])
    limit = 20000
    fake = FakePortal()
    result, _, _ = run_push(items, fake, max_bytes=limit)
    assert result["batches"] > 1
    assert all(len(call["body"]) <= limit for call in fake.calls)
    sent = [i for call in fake.calls for i in json.loads(call["body"])["items"]]
    assert sent == items


def test_exact_byte_boundary():
    items = push.validate_rows(rows(10))
    exact = len(push.encode_batch("snap", 0, True, items))
    assert len(push.plan_batches(items, "snap", max_bytes=exact)) == 1
    two = push.plan_batches(items, "snap", max_bytes=exact - 1)
    assert [len(b) for b in two] == [9, 1]
    assert all(len(push.encode_batch("snap", n, n == 1, b)) <= exact - 1 for n, b in enumerate(two))


def test_a_single_row_over_the_byte_limit_is_named():
    items = push.validate_rows([row(cpe="c" * 1024)])
    with pytest.raises(push.PushError) as caught:
        push.plan_batches(items, "s", max_bytes=1024)
    assert "row 0" in caught.value.message and "byte limit" in caught.value.message


def test_limits_are_bounded_by_the_portal_contract():
    with pytest.raises(push.PushError):
        push.plan_batches([], "s", max_items=5001)
    with pytest.raises(push.PushError):
        push.plan_batches([], "s", max_bytes=2 * 1024 * 1024 + 1)


def test_sequences_are_contiguous_and_only_the_last_is_final():
    fake = FakePortal()
    result, _, _ = run_push(push.validate_rows(rows(25)), fake, max_items=10)
    bodies = [json.loads(c["body"]) for c in fake.calls]
    assert [b["sequence"] for b in bodies] == [0, 1, 2]
    assert [b["final"] for b in bodies] == [False, False, True]
    assert {b["snapshot_id"] for b in bodies} == {"inv-test-0001"}
    assert result["rows"] == 25 and result["rows_retired"] == 3 and result["rows_in_snapshot"] == 9


def test_request_target_and_headers():
    fake = FakePortal()
    run_push(push.validate_rows(rows(1)), fake)
    call = fake.calls[0]
    assert call["url"] == URL + "/api/portal/v1/tenants/" + TENANT + "/inventory"
    assert call["headers"]["Authorization"] == "Bearer " + TOKEN
    assert call["headers"]["X-Token-Id"] == TOKEN_ID
    assert call["validate_certs"] is True


def test_http_and_bad_tenant_and_missing_token_are_refused():
    with pytest.raises(push.PushError):
        push.push_inventory([], "http://portal.example.invalid", TENANT, TOKEN, TOKEN_ID, FakePortal())
    with pytest.raises(push.PushError):
        push.push_inventory([], URL, "../x", TOKEN, TOKEN_ID, FakePortal())
    with pytest.raises(push.PushError):
        push.push_inventory([], URL, TENANT, "", TOKEN_ID, FakePortal())


# ── Response state machine ───────────────────────────────────────────────────

@pytest.mark.parametrize("status", ["accepted", "replayed", "already_final"])
def test_success_statuses(status):
    fake = FakePortal([ok(status)])
    result, sleeps, _ = run_push(push.validate_rows(rows(1)), fake)
    assert result["responses"][0]["status"] == status and sleeps == []


def test_unknown_status_and_non_json_are_bad_responses():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([ok("weird")]))
    assert caught.value.kind == "bad_response"
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(200, {}, b"<html>proxy</html>")]))
    assert caught.value.kind == "bad_response"


def test_409_tells_the_operator_to_run_again():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(409, {}, {"detail": "gap"})]))
    assert caught.value.kind == "conflict" and "run the job again" in caught.value.message
    assert "new snapshot" in caught.value.message


def test_401_names_token_scope():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(401, {}, b"")]))
    assert caught.value.kind == "auth" and "inventory_push" in caught.value.message


def test_403_names_tenant_mismatch():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(403, {}, b"")]))
    assert caught.value.kind == "forbidden" and "tenant id" in caught.value.message


def test_413_names_the_limits():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(413, {}, b"")]))
    assert caught.value.kind == "too_large" and "max_body_bytes" in caught.value.message


def test_422_maps_portal_fields_to_catalog_rows_across_batches():
    detail = [{"field": "items[2].product", "message": "too long"}, {"field": "items[0].version", "message": "empty"}]
    fake = FakePortal([ok(), (422, {}, detail)])
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(30)), fake, max_items=10)
    message = caught.value.message
    assert caught.value.kind == "rejected" and "batch 1" in message and "applied none" in message
    assert "row 12 field product: too long" in message and "row 10 field version: empty" in message


def test_429_waits_for_retry_after_then_succeeds():
    fake = FakePortal([(429, {"retry-after": "7"}, b""), (429, {}, b"")])
    result, sleeps, _ = run_push(push.validate_rows(rows(1)), fake)
    assert sleeps == [7.0, 4.0] and len(fake.calls) == 3
    assert fake.calls[0]["body"] == fake.calls[2]["body"]
    assert result["responses"][0]["status"] == "accepted"


def test_429_forever_gives_up():
    fake = FakePortal([(429, {}, b"")] * 20)
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), fake, max_rate_limit_waits=3)
    assert caught.value.kind == "rate_limited" and len(fake.calls) == 4


def test_5xx_resends_the_same_batch_with_bounded_backoff():
    fake = FakePortal([(502, {}, b""), (503, {}, b""), (500, {}, b"")])
    result, sleeps, _ = run_push(push.validate_rows(rows(1)), fake, retry_base=2.0, retry_cap=3.0)
    assert sleeps == [2.0, 3.0, 3.0]
    assert len({c["body"] for c in fake.calls}) == 1
    assert result["batches"] == 1


def test_5xx_exhausted_fails_with_run_again_message():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(500, {}, b"")] * 9), max_retries=2)
    assert caught.value.kind == "server" and "Run again" in caught.value.message


def test_connection_error_is_retried_then_succeeds():
    fake = FakePortal([push.TransportError("connection reset"), push.TransportError("timed out")])
    result, sleeps, logs = run_push(push.validate_rows(rows(1)), fake)
    assert len(fake.calls) == 3 and sleeps == [2.0, 4.0] and result["rows"] == 1
    assert any("resending the same batch" in line for line in logs)


def test_connection_error_forever_fails():
    fake = FakePortal([push.TransportError("refused")] * 9)
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), fake, max_retries=2)
    assert caught.value.kind == "network" and len(fake.calls) == 3


def test_unexpected_status_fails():
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), FakePortal([(418, {}, b"")]))
    assert caught.value.kind == "unexpected"


def test_tls_failure_is_not_retried():
    class Tls(FakePortal):
        def __call__(self, *a):
            self.calls.append(a)
            raise push.PushError("tls", "TLS verification of the Portal failed")

    fake = Tls()
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), fake)
    assert caught.value.kind == "tls" and len(fake.calls) == 1


def test_validate_certs_flag_reaches_the_transport_and_defaults_on():
    fake = FakePortal()
    run_push(push.validate_rows(rows(1)), fake, validate_certs=False)
    assert fake.calls[0]["validate_certs"] is False
    source = MODULE_PATH.read_text()
    assert "CERT_NONE" not in source and "_create_unverified_context" not in source
    assert 'validate_certs=dict(type="bool", default=True)' in source


# ── The token never leaks ────────────────────────────────────────────────────

SCENARIOS = [
    [(401, {}, b"")], [(403, {}, b"")], [(409, {}, b"")], [(413, {}, b"")],
    [(422, {}, [{"field": "items[0].product", "message": "bad"}])],
    [(500, {}, b"")] * 9, [(429, {}, b"")] * 20,
    [push.TransportError("failed talking to %s with Bearer %s" % (URL, TOKEN))] * 9,
    [(200, {}, b"%s" % TOKEN.encode())],
]


@pytest.mark.parametrize("script", SCENARIOS)
def test_token_is_not_in_logs_or_exceptions(script):
    fake = FakePortal(script)
    logs = []
    with pytest.raises(push.PushError) as caught:
        push.push_inventory(push.validate_rows(rows(1)), URL, TENANT, TOKEN, TOKEN_ID, fake,
                            snapshot_id="inv-test-0001", sleep=lambda s: None, log=logs.append,
                            max_retries=2, max_rate_limit_waits=2)
    assert TOKEN not in caught.value.message and TOKEN not in str(caught.value)
    assert all(TOKEN not in line for line in logs)


def test_token_is_not_in_a_successful_summary_or_logs():
    result, _, logs = run_push(push.validate_rows(rows(3)), FakePortal())
    assert TOKEN not in json.dumps(result, default=str) and all(TOKEN not in line for line in logs)


# ── The Ansible wrapper: check mode and output ───────────────────────────────

def _call_main(monkeypatch, extra=None, check=False, catalog=None, transport=None):
    args = {"portal_url": URL, "tenant_id": TENANT, "token": TOKEN, "token_id": TOKEN_ID,
            "db_host": "db.example.invalid", "db_user": "reader", "db_password": "db-secret-xyz"}
    args.update(extra or {})
    if check:
        args["_ansible_check_mode"] = True
    monkeypatch.setattr(push, "read_catalog", lambda *a: catalog if catalog is not None else rows(7))
    monkeypatch.setattr(push, "http_transport", transport or (lambda *a: pytest.fail("a request was made")))
    out = io.StringIO()
    try:
        from ansible.module_utils.testing import patch_module_args as patcher
    except ImportError:  # older ansible-core
        from ansible.module_utils import basic

        @contextlib.contextmanager
        def patcher(a):
            saved = getattr(basic, "_ANSIBLE_ARGS", None)
            basic._ANSIBLE_ARGS = json.dumps({"ANSIBLE_MODULE_ARGS": a}).encode()
            try:
                yield
            finally:
                basic._ANSIBLE_ARGS = saved
    with patcher(args), contextlib.redirect_stdout(out), pytest.raises(SystemExit):
        push.main()
    result = json.loads(out.getvalue())
    # `_ansible_new_secrets` is the private module-to-controller channel the
    # controller strips before display; it is not output an operator sees.
    return {k: v for k, v in result.items() if not k.startswith("_ansible")}


def test_check_mode_reads_validates_and_sends_nothing(monkeypatch):
    result = _call_main(monkeypatch, check=True, catalog=rows(12001))
    assert result["changed"] is False and result["rows"] == 12001 and result["batches"] == 3
    assert "nothing was sent" in result["msg"] and TOKEN not in json.dumps(result)


def test_check_mode_still_reports_invalid_rows(monkeypatch):
    result = _call_main(monkeypatch, check=True, catalog=[row(), row(product="")])
    assert result["failed"] is True and "row 1" in result["msg"] and "field product" in result["msg"]


def test_main_sends_and_never_prints_secrets(monkeypatch):
    fake = FakePortal()
    result = _call_main(monkeypatch, transport=fake)
    text = json.dumps(result)
    assert result["changed"] is True and result["rows"] == 7 and result["rows_retired"] == 3
    assert TOKEN not in text and "db-secret-xyz" not in text and len(fake.calls) == 1


def test_main_failure_message_is_visible_and_scrubbed(monkeypatch):
    fake = FakePortal([(401, {}, b"")])
    result = _call_main(monkeypatch, transport=fake)
    assert result["failed"] is True and result["failure_kind"] == "auth"
    assert "inventory_push" in result["msg"] and TOKEN not in json.dumps(result)


# ── Role wiring ──────────────────────────────────────────────────────────────

def test_module_task_holds_the_token_with_no_log_and_defaults_carry_no_values():
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())
    module_task = next(t for t in tasks if "aac_portal_inventory_push" in t)
    assert module_task["no_log"] is True
    defaults = (ROLE / "defaults" / "main.yml").read_text()
    assert not re.search(r"https?://[A-Za-z0-9]", defaults.replace("https://<portal-host>", ""))
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", defaults)
    assert re.search(r"portal_inventory_push_token\b", defaults)


# ── Redirects and clear text ─────────────────────────────────────────────────

@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirect_is_a_final_error_without_a_second_request(status):
    fake = FakePortal([(status, {"location": "https://evil.example.invalid/steal?t=" + TOKEN}, b""),
                       ok()])
    with pytest.raises(push.PushError) as caught:
        run_push(push.validate_rows(rows(1)), fake)
    assert caught.value.kind == "redirect" and "HTTP %d" % status in caught.value.message
    assert len(fake.calls) == 1
    assert TOKEN not in caught.value.message and "evil.example" not in caught.value.message


def test_transport_never_follows_redirects(monkeypatch):
    import ansible.module_utils.urls as urls
    seen = {}

    class Resp:
        headers = {}
        def getcode(self): return 200
        def read(self): return b"{}"

    def fake_open_url(url, **kw):
        seen.update(kw)
        return Resp()

    monkeypatch.setattr(urls, "open_url", fake_open_url)
    push.http_transport(URL, {}, b"{}", True, 5)
    assert seen["follow_redirects"] == "none" and seen["validate_certs"] is True


def test_http_portal_url_is_rejected_before_anything_is_read_or_sent(monkeypatch):
    result = _call_main(monkeypatch, extra={"portal_url": "http://portal.example.invalid"})
    assert result["failed"] is True and "https://" in result["msg"] and TOKEN not in json.dumps(result)
    result = _call_main(monkeypatch, extra={"portal_url": "http://portal.example.invalid"}, check=True)
    assert result["failed"] is True and "https://" in result["msg"]
