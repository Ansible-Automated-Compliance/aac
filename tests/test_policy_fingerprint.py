"""The policy fingerprint on stored evidence: the loader records it, the resolver reads it.

Runs the real task file with ansible-playbook against a stand-in OPA on loopback.
"""
import json
import os
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "ansible" / "tasks" / "resolve_evidence_provenance.yml"
LOADER = ROOT / "ansible" / "playbooks" / "load_opa_policies.yml"
DIGEST = "sort(attribute='id') | to_json | hash('sha256')"
RECORD_SHA = "ab" * 32
POLICIES = [{"id": "b", "raw": "package b"}, {"id": "a", "raw": "package a"}]

ansible_playbook = shutil.which("ansible-playbook")


class _Opa(BaseHTTPRequestHandler):
    record = None
    seen = []
    list_fails = False

    def do_GET(self):
        type(self).seen.append(self.path)
        if self.path == "/v1/data/aac_policy_set":
            body = {"result": type(self).record} if type(self).record is not None else {}
        elif self.path == "/v1/policies" and not type(self).list_fails:
            body = {"result": POLICIES}
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def opa():
    server = HTTPServer(("127.0.0.1", 0), _Opa)
    _Opa.record, _Opa.seen, _Opa.list_fails = None, [], False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d" % server.server_port
    server.shutdown()


def _resolve(tmp_path, url, extra=None):
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": dict({"opa_server_url": url, "evidence_subject": "host.example.com"}, **(extra or {})),
        "tasks": [
            {"ansible.builtin.include_tasks": str(RESOLVER)},
            {"ansible.builtin.debug": {"msg": "RESULT {{ aac_policy_sha }} {{ aac_policy_source }}"}},
        ],
    }]))
    env = dict(os.environ, ANSIBLE_LOCALHOST_WARNING="False", ANSIBLE_INVENTORY_UNPARSED_WARNING="False",
               ANSIBLE_NOCOLOR="1")
    out = subprocess.run([ansible_playbook, str(play)], capture_output=True, text=True, env=env, timeout=180)
    assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-1000:]
    return re.search(r"RESULT (\S*) (\S+?)\"", out.stdout).groups()


needs_ansible = pytest.mark.skipif(ansible_playbook is None, reason="ansible filter plugins unavailable")


RECORD = {"sha256": RECORD_SHA, "policies": "2", "recorded_at": "2026-12-07T00:00:00Z"}


@needs_ansible
def test_the_live_set_is_fingerprinted_even_when_a_record_exists(tmp_path, opa):
    """The record must not stand in for the live digest when the live digest is available."""
    _Opa.record = dict(RECORD)
    sha, source = _resolve(tmp_path, opa)
    assert sha != RECORD_SHA and source == "opa_loaded_set:2_policies"


@needs_ansible
def test_a_record_never_replaces_a_live_read_that_did_not_arrive(tmp_path, opa):
    """Not opted in: no list means no fingerprint, even with a valid record in OPA."""
    _Opa.record, _Opa.list_fails = dict(RECORD), True
    sha, source = _resolve(tmp_path, opa)
    assert sha == "" and source == "none"
    assert "/v1/data/aac_policy_set" not in _Opa.seen


@needs_ansible
def test_a_site_can_accept_the_record_without_reading_the_list(tmp_path, opa):
    _Opa.record = dict(RECORD)
    sha, source = _resolve(tmp_path, opa, {"aac_policy_fingerprint_live": False})
    assert sha == RECORD_SHA and source.startswith("loader_record:")
    assert "/v1/policies" not in _Opa.seen


@needs_ansible
def test_without_a_record_the_loaded_set_is_fingerprinted(tmp_path, opa):
    sha, source = _resolve(tmp_path, opa)
    assert re.fullmatch(r"[0-9a-f]{64}", sha) and sha != RECORD_SHA
    assert source == "opa_loaded_set:2_policies"
    assert "/v1/policies" in _Opa.seen


@needs_ansible
@pytest.mark.parametrize("record", [{"sha256": "not-a-digest"}, {"policies": "2"}, "text", [],
                                    {"sha256": RECORD_SHA + "\n"}, {"sha256": 12}, {"state": "loading"}])
def test_a_malformed_record_is_not_trusted(tmp_path, opa, record):
    """Opted in to the record, but the record is unusable: the live set is read instead."""
    _Opa.record = record
    sha, source = _resolve(tmp_path, opa, {"aac_policy_fingerprint_live": False})
    assert source == "opa_loaded_set:2_policies" and re.fullmatch(r"[0-9a-f]{64}", sha) and sha != RECORD_SHA


def test_loader_and_resolver_use_the_same_digest():
    """A record that is computed differently from the live read would look like a policy change."""
    assert DIGEST in RESOLVER.read_text()
    tasks = yaml.safe_load(LOADER.read_text())[0]["tasks"]
    names = [t.get("name") for t in tasks]
    record = next(t for t in tasks if t.get("name") == "Record the policy set fingerprint in each container")
    assert DIGEST in record["uri"]["body"]["sha256"]
    assert record["uri"]["url"].endswith("/v1/data/aac_policy_set")
    assert names.index("Count policies in each container") < names.index(record["name"])
    assert names.index("Fail if any policy file failed to load") < names.index(record["name"])
    withdraw = next(t for t in tasks if t.get("name") == "Withdraw the policy set fingerprint before the store changes")
    assert "sha256" not in withdraw["uri"]["body"]
    assert names.index(withdraw["name"]) < names.index("Load each policy file into the appropriate OPA container")


@needs_ansible
def test_no_record_no_list_and_no_files_gives_no_fingerprint(tmp_path):
    """The digest of no files (e3b0c442...) must never be stored as a fingerprint."""
    sha, source = _resolve(tmp_path, "http://127.0.0.1:9")
    assert sha == "" and source == "none"
