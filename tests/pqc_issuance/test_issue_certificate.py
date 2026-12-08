"""aac.pqc.issue_certificate: filters, the task files read statically, and the role run end to end.

    unit      the filters in plugins/filter/pqc_certificate.py (Python only)
    static    every task file of the role: private-key and secret tasks are
              no_log, no secret is on a command line, tasks in the execution
              environment do not escalate, every provider exists, an unknown
              provider is refused first
    run       the role itself, through ansible-playbook, on this machine only:
              connection local, files in a temporary directory, an
              `openssl s_server` on a loopback port as the service, and a CA made
              in the same directory. No managed host, no CA service, no Vault and
              no ACME endpoint is contacted. The `local_ca` provider is the only
              one run; `acme` and `vault` are covered statically.

The run tests need ansible-core and an `openssl` (3.0 or later) on PATH or in
OPENSSL. The ML-DSA runs also need OpenSSL 3.5 or later; without it they are
skipped with the reason printed and the classical runs still execute.

    python -m pytest tests/pqc_issuance -q -rs
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
COLLECTION = REPO / "collections" / "ansible_collections" / "aac" / "pqc"
ROLE = COLLECTION / "roles" / "issue_certificate"
TASKS = ROLE / "tasks"
PLAYBOOK = REPO / "ansible" / "playbooks" / "pqc_issue_certificate.yml"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


plugin = _load("pqc_certificate", COLLECTION / "plugins" / "filter" / "pqc_certificate.py")

OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl")


def _openssl(*args, **kw):
    return subprocess.run([OPENSSL, *args], capture_output=True, text=True, **kw)


def _key_managers():
    return _openssl("list", "-key-managers").stdout if OPENSSL else ""


HAS_OPENSSL3 = bool(OPENSSL) and plugin.pqc_openssl_can(_key_managers(), "RSA-2048")
HAS_ML_DSA = bool(OPENSSL) and plugin.pqc_openssl_can(_key_managers(), "ML-DSA-65")

# ------------------------------------------------------------------ unit

KEY_MANAGERS_35 = """
  Name: OpenSSL RSA implementation
    Type: Provider Algorithm
    IDs: { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  Name: OpenSSL EC implementation
    IDs: { 1.2.840.10045.2.1, EC, id-ecPublicKey } @ default
  Name: OpenSSL ML-DSA-65 implementation
    IDs: { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ default
"""
KEY_MANAGERS_30 = """
  Name: OpenSSL RSA implementation
    IDs: { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  IDs: { 1.2.840.10045.2.1, EC, id-ecPublicKey } @ default
"""

X509_TEXT = """serial=17857072e5eefb9bf7e7e7b40f62e69b
subject=CN=app.example.com,O=Example Corp
issuer=CN=Example Issuing CA
notAfter=Dec  9 00:50:14 2026 GMT
sha256 Fingerprint=fd:B5:D1:41
Certificate:
    Data:
        Signature Algorithm: ML-DSA-65
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
    Signature Algorithm: ML-DSA-65
"""


def test_every_offered_algorithm_has_genpkey_arguments():
    for name in plugin.KEY_ALGORITHMS:
        spec = plugin.pqc_key_spec(name)
        assert spec["name"] == name and spec["genpkey_args"][0] == "-algorithm"
    assert {"ML-DSA-65", "ML-DSA-87", "RSA-3072", "ECDSA-P384"} <= set(plugin.KEY_ALGORITHMS)


@pytest.mark.parametrize("name", ["", "ml-dsa-65", "ML-DSA-99", "RSA", "RSA-1024", "Ed25519", None])
def test_unknown_algorithm_is_refused_not_replaced(name):
    with pytest.raises(plugin.PqcCertificateError, match="Nothing is substituted"):
        plugin.pqc_key_spec(name)


def test_key_spec_is_a_copy():
    plugin.pqc_key_spec("ML-DSA-65")["genpkey_args"].append("-x")
    assert plugin.pqc_key_spec("ML-DSA-65")["genpkey_args"] == ["-algorithm", "ML-DSA-65"]


def test_openssl_capability_is_read_from_the_key_managers():
    assert plugin.pqc_openssl_can(KEY_MANAGERS_35, "ML-DSA-65")
    assert plugin.pqc_openssl_can(KEY_MANAGERS_35, "RSA-3072")
    assert plugin.pqc_openssl_can(KEY_MANAGERS_35, "ECDSA-P256")
    # a host with ML-DSA-65 only is not taken to have ML-DSA-87
    assert not plugin.pqc_openssl_can(KEY_MANAGERS_35, "ML-DSA-87")
    assert not plugin.pqc_openssl_can(KEY_MANAGERS_30, "ML-DSA-65")
    assert plugin.pqc_openssl_can(KEY_MANAGERS_30, "RSA-2048")


@pytest.mark.parametrize("out", ["", None, "list: Unknown command -key-managers", "ML-DSA-65 mentioned outside braces"])
def test_no_key_manager_list_means_cannot(out):
    assert not plugin.pqc_openssl_can(out, "ML-DSA-65")
    assert not plugin.pqc_openssl_can(out, "RSA-2048")


def test_subject_string_keeps_order_and_escapes():
    assert plugin.pqc_subject({"CN": "app.example.com", "O": "Example Corp"}) == "/CN=app.example.com/O=Example Corp"
    assert plugin.pqc_subject({"CN": "a/b+c\\d"}) == "/CN=a\\/b\\+c\\\\d"


@pytest.mark.parametrize("bad", [{}, None, "CN=x", {"CN": ""}, {"C N": "x"}, {"CN": "a\nb"}, {"/CN": "x"}])
def test_bad_subject_is_refused(bad):
    with pytest.raises(plugin.PqcCertificateError):
        plugin.pqc_subject(bad)


def test_san_string():
    assert plugin.pqc_san(["app.example.com", "*.example.com"], ["192.0.2.10", "2001:db8::1"]) == \
        "DNS:app.example.com,DNS:*.example.com,IP:192.0.2.10,IP:2001:db8::1"


@pytest.mark.parametrize("dns,ips", [([], []), (["a b"], []), (["a,DNS:evil.example.com"], []),
                                     (["app.example.com\nbasicConstraints=CA:TRUE"], []),
                                     ([], ["192.0.2.999"]), (["-x"], [])])
def test_bad_san_is_refused(dns, ips):
    with pytest.raises(plugin.PqcCertificateError):
        plugin.pqc_san(dns, ips)


def test_leaf_extensions_come_from_the_role_not_the_request():
    ext = plugin.pqc_leaf_extensions(plugin.pqc_key_spec("ML-DSA-65"), "DNS:app.example.com")
    assert "basicConstraints=critical,CA:FALSE" in ext
    assert "keyUsage=critical,digitalSignature\n" in ext
    assert "extendedKeyUsage=serverAuth" in ext and "subjectAltName=DNS:app.example.com" in ext
    assert "keyEncipherment" in plugin.pqc_leaf_extensions(plugin.pqc_key_spec("RSA-3072"), "DNS:a.example.com")
    with pytest.raises(plugin.PqcCertificateError):
        plugin.pqc_leaf_extensions(plugin.pqc_key_spec("ML-DSA-65"), "DNS:a\nbasicConstraints=CA:TRUE")


def test_cert_summary_reads_what_openssl_printed():
    s = plugin.pqc_cert_summary(X509_TEXT)
    assert s == {"serial": "17857072E5EEFB9BF7E7E7B40F62E69B", "subject": "CN=app.example.com,O=Example Corp",
                 "issuer": "CN=Example Issuing CA", "not_after": "Dec  9 00:50:14 2026 GMT",
                 "fingerprint_sha256": "FD:B5:D1:41", "key_algorithm": "rsaEncryption", "key_bits": 2048,
                 "signature_algorithm": "ML-DSA-65"}


def test_cert_summary_fills_nothing_in():
    assert plugin.pqc_cert_summary("") == {}
    assert plugin.pqc_cert_summary("subject=CN=x\n") == {"subject": "CN=x"}


CERT_A = "-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----"
CERT_B = "-----BEGIN CERTIFICATE-----\r\nQkJC\r\n-----END CERTIFICATE-----\r\n"


def test_pem_certificates_are_split_and_normalised():
    certs = plugin.pqc_pem_certificates("junk\n" + CERT_A + "\n" + CERT_B)
    assert certs == ["-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n",
                     "-----BEGIN CERTIFICATE-----\nQkJC\n-----END CERTIFICATE-----\n"]
    assert plugin.pqc_pem_certificates([CERT_A, CERT_B]) == certs


@pytest.mark.parametrize("label", ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
                                   "CERTIFICATE REQUEST"])
def test_a_provider_answer_with_anything_but_certificates_is_refused(label):
    bundle = CERT_A + "\n-----BEGIN %s-----\nQUFB\n-----END %s-----\n" % (label, label)
    with pytest.raises(plugin.PqcCertificateError, match="not certificates"):
        plugin.pqc_pem_certificates(bundle)


@pytest.mark.parametrize("bad", ["", None, "no pem here", "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----"])
def test_no_certificate_is_refused(bad):
    with pytest.raises(plugin.PqcCertificateError):
        plugin.pqc_pem_certificates(bad)


def test_pem_fingerprint_matches_sha256_of_the_der():
    import hashlib
    want = hashlib.sha256(b"AAA").hexdigest().upper()
    want = ":".join(want[i:i + 2] for i in range(0, 64, 2))
    assert plugin.pqc_pem_fingerprint("s_client noise\n" + CERT_A + "\n" + CERT_B) == want
    assert plugin.pqc_pem_fingerprint("connect: Connection refused") == ""
    assert plugin.pqc_pem_fingerprint(None) == ""


def test_issuance_record_shape():
    before = plugin.pqc_cert_summary(X509_TEXT)
    after = dict(before, serial="0A", key_algorithm="ML-DSA-65", key_bits=None)
    rec = plugin.pqc_issuance_record(before, after, outcome="replaced", host="app01", provider="vault",
                                     requested_key_algorithm="ML-DSA-65", cert_path="/etc/pki/tls/certs/app.pem",
                                     listener="127.0.0.1:443", openssl_version="OpenSSL 3.5.1",
                                     timestamp="20261207T000000Z", backup_dir="/b", detail={"vault_role": "web"})
    assert rec["schema"] == "aac.pqc.certificate_issuance/1" and rec["changed"] is True
    assert rec["subject"] == "CN=app.example.com,O=Example Corp"
    assert rec["old"]["serial"] == "17857072E5EEFB9BF7E7E7B40F62E69B" and rec["new"]["serial"] == "0A"
    assert rec["old"]["key_algorithm"] == "rsaEncryption" and rec["new"]["key_algorithm"] == "ML-DSA-65"
    assert rec["old"]["signature_algorithm"] == rec["new"]["signature_algorithm"] == "ML-DSA-65"
    assert rec["new"]["issuer"] == "CN=Example Issuing CA" and rec["new"]["not_after"]
    assert rec["provider"] == "vault" and rec["detail"] == {"vault_role": "web"}
    # the record states facts only: no verdict on either algorithm
    assert not [k for k in rec if k in ("compliant", "acceptable", "quantum_safe", "status", "post_quantum")]
    json.dumps(rec)


def test_issuance_record_without_a_new_certificate():
    rec = plugin.pqc_issuance_record({}, {}, outcome="check_mode", host="app01", provider="acme")
    assert rec["changed"] is False and rec["new"]["serial"] is None and rec["old"]["serial"] is None
    with pytest.raises(plugin.PqcCertificateError):
        plugin.pqc_issuance_record({}, {}, outcome="replaced")
    with pytest.raises(plugin.PqcCertificateError):
        plugin.pqc_issuance_record({}, {}, outcome="success")


# ---------------------------------------------------------------- static

TASK_FILES = sorted(TASKS.rglob("*.yml"))
KEYWORDS = {"name", "when", "register", "loop", "loop_control", "vars", "no_log", "become", "delegate_to",
            "changed_when", "failed_when", "check_mode", "ignore_errors", "until", "retries", "delay", "block",
            "rescue", "always", "args", "timeout", "tags", "notify", "environment", "run_once"}
# the private key of the host, the CA key, and every secret the role is handed
KEY_MARKERS = ("_pqc_key_new", "pqc_local_ca_key_path", "item.staged", "item.item.path", "item.backup")
SECRET_VARS = ("pqc_vault_token", "pqc_acme_account_key_content", "pqc_acme_eab_key", "pqc_local_ca_key_passphrase")
READ_ONLY_MODULES = {"ansible.builtin.assert", "ansible.builtin.fail", "ansible.builtin.debug", "ansible.builtin.stat",
                     "ansible.builtin.set_fact", "ansible.builtin.include_tasks"}


def _walk(items):
    for task in items or []:
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key))
        if "block" not in task:
            yield task


def _all_tasks():
    for path in TASK_FILES:
        for task in _walk(yaml.safe_load(path.read_text())):
            yield path.relative_to(TASKS).as_posix(), task


def _module(task):
    mods = [k for k in task if k not in KEYWORDS and not k.startswith("with_")]
    assert len(mods) == 1, task
    return mods[0]


def _text(task):
    return json.dumps({k: v for k, v in task.items() if k != "name"}, default=str)


ALL = list(_all_tasks())


def test_the_role_has_tasks_and_every_one_is_named_and_fully_qualified():
    assert len(ALL) > 60
    for path, task in ALL:
        assert task.get("name"), (path, task)
        assert _module(task).count(".") >= 2, (path, task["name"])


def test_no_shell_anywhere():
    """argv only: no value is ever interpolated into a shell line."""
    for path, task in ALL:
        mod = _module(task)
        assert mod not in ("ansible.builtin.shell", "ansible.builtin.raw", "ansible.builtin.script"), (path, task["name"])
        if mod == "ansible.builtin.command":
            assert set(task[mod]) <= {"argv", "stdin"}, (path, task["name"])


def test_tasks_that_touch_a_private_key_or_a_secret_are_no_log():
    seen = 0
    for path, task in ALL:
        if _module(task) in READ_ONLY_MODULES:
            continue
        text = _text(task)
        if any(m in text for m in KEY_MARKERS + SECRET_VARS):
            seen += 1
            assert task.get("no_log") is True, "%s: '%s' handles a key or a secret without no_log: true" % (path, task["name"])
    assert seen >= 14


def test_no_secret_on_a_command_line():
    for path, task in ALL:
        if _module(task) != "ansible.builtin.command":
            continue
        argv = json.dumps(task["ansible.builtin.command"].get("argv"))
        for secret in SECRET_VARS:
            assert secret + " |" not in argv.replace("| length", "#") and "~ " + secret not in argv, (path, task["name"])
    sign = [t for p, t in ALL if t["name"] == "Sign the request with the CA key"][0]
    cmd = sign["ansible.builtin.command"]
    # the passphrase reaches openssl on standard input, announced by -passin stdin
    assert "pqc_local_ca_key_passphrase" in cmd["stdin"] and "'-passin', 'stdin'" in cmd["argv"]
    assert "pass:" not in cmd["argv"] and "env:" not in cmd["argv"]


def test_no_secret_in_the_environment_or_in_a_url():
    for path, task in ALL:
        assert "environment" not in task, (path, task["name"])
    vault = [t for p, t in ALL if t["name"] == "Ask Vault to sign the CSR"][0]["ansible.builtin.uri"]
    assert "pqc_vault_token" not in vault["url"] and "pqc_vault_token" in vault["headers"]
    assert "pqc_vault_token" not in vault["body"]


def test_the_private_key_is_never_read_back_or_sent_anywhere():
    for path, task in ALL:
        mod = _module(task)
        text = _text(task)
        if mod in ("ansible.builtin.slurp", "ansible.builtin.fetch", "ansible.builtin.uri") or mod.startswith("community.crypto."):
            assert not any(m in text for m in ("_pqc_key_new", "pqc_cert_key_path", "pqc_local_ca_key_path", "_pqc_managed_files")), \
                (path, task["name"])
    # what the providers are given is the CSR, and only the CSR
    for provider in ("acme", "vault", "local_ca"):
        body = (TASKS / "providers" / (provider + ".yml")).read_text()
        assert "_pqc_csr_pem" in body and "_pqc_key_new" not in body and "pqc_cert_key_path" not in body


def test_the_key_file_has_its_mode_before_the_key_is_written():
    names = [t["name"] for p, t in ALL if p == "key_and_csr.yml"]
    assert names.index("Create the new key file with its final owner and mode before the key is written") \
        < names.index("Generate the private key on the host")
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults["pqc_cert_key_mode"] == "0600" and defaults["pqc_cert_key_owner"] == "root"


def test_tasks_in_the_execution_environment_do_not_escalate():
    local = [(p, t) for p, t in ALL if t.get("delegate_to") == "localhost"]
    assert len(local) >= 9
    for path, task in local:
        assert task.get("become") is False, "%s: '%s' runs in the execution environment without become: false" % (path, task["name"])
    for path, task in ALL:
        if path in ("providers/vault.yml",) or _module(task).startswith("community.crypto."):
            assert task.get("delegate_to") == "localhost" or _module(task) in READ_ONLY_MODULES, (path, task["name"])


def test_every_provider_exists_and_an_unknown_one_is_refused_first():
    providers = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())["_pqc_providers"]
    assert sorted(providers) == sorted(p.stem for p in (TASKS / "providers").glob("*.yml")) == ["acme", "local_ca", "vault"]
    first = yaml.safe_load((TASKS / "validate.yml").read_text())[0]
    assert first["ansible.builtin.assert"]["that"] == "pqc_ca_provider in _pqc_providers"
    main = yaml.safe_load((TASKS / "main.yml").read_text())
    assert main[0]["ansible.builtin.include_tasks"] == "validate.yml"
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    # nothing is chosen for the operator
    assert defaults["pqc_ca_provider"] == "" and defaults["pqc_cert_key_algorithm"] == ""


def test_every_included_task_file_exists():
    for path, task in ALL:
        target = task.get("ansible.builtin.include_tasks")
        if target and "{{" not in target:
            assert (TASKS / target).is_file(), (path, target)


def test_read_only_commands_run_under_check_and_nothing_else_opts_out():
    """Same contract as tests/test_check_mode_support.py, for the tasks that run before the check-mode stop."""
    for path, task in ALL:
        if path in ("capability.yml", "read_current.yml") and _module(task) == "ansible.builtin.command":
            assert task.get("check_mode") is False and task.get("changed_when") is False, (path, task["name"])
        elif task.get("check_mode") is False:
            pytest.fail("%s: '%s' opts out of check mode" % (path, task["name"]))
    main = yaml.safe_load((TASKS / "main.yml").read_text())
    block = [t for t in main if t.get("name") == "Issue and install"][0]
    assert block["when"] == "not ansible_check_mode"


def test_install_restores_on_failure_and_the_fallback_is_never_another_algorithm():
    install = yaml.safe_load((TASKS / "install.yml").read_text())[0]
    rescue = [t["name"] for t in install["rescue"]]
    assert rescue.index("Restore the previous files (rename over the failed ones)") \
        < rescue.index("Reload the service on the restored files") < rescue.index("Fail after the rollback")
    assert "ansible.builtin.fail" in install["rescue"][-1]
    # the algorithm is set once, from the operator's variable, and nowhere reassigned
    for path in TASK_FILES:
        assert "pqc_cert_key_algorithm:" not in path.read_text(), path


def test_no_environment_values_in_the_role_or_playbook():
    import re
    files = [p for p in ROLE.rglob("*") if p.is_file()] + [PLAYBOOK, COLLECTION / "plugins" / "filter" / "pqc_certificate.py"]
    for path in files:
        text = path.read_text()
        for ip in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text):   # not an OID
            assert ip == "127.0.0.1" or ip.startswith("192.0.2."), (path, ip)
        for host in re.findall(r"https?://([A-Za-z0-9.-]+)", text):
            assert host.endswith("example.com"), (path, host)


# ------------------------------------------------------------------- run

def _need_run():
    if not HAS_OPENSSL3:
        pytest.skip("OpenSSL 3 is not shipped in this repository and is not on PATH; set OPENSSL")
    if importlib.util.find_spec("ansible") is None:
        pytest.skip("ansible-core is not shipped in this repository and is not installed here")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Site:
    """A 'host' in a temporary directory: a service with a certificate and key, and a CA beside it."""

    def __init__(self, tmp, ca_alg, old_alg="RSA-2048"):
        self.tmp = tmp
        self.port = _free_port()
        self.ca_key, self.ca_crt = tmp / "ca" / "ca.key", tmp / "ca" / "ca.crt"
        self.key, self.crt = tmp / "svc" / "private" / "server.key", tmp / "svc" / "certs" / "server.crt"
        for d in (self.ca_key.parent, self.key.parent, self.crt.parent):
            d.mkdir(parents=True)
        self._selfsigned(ca_alg, self.ca_key, self.ca_crt, "/CN=Test Issuing CA", ["-addext", "basicConstraints=critical,CA:TRUE"])
        # what the demo does today: a certificate the service made for itself
        self._selfsigned(old_alg, self.key, self.crt, "/CN=app.example.com", [])
        self.restart = tmp / "svc" / "restart.sh"
        self.restart.write_text(
            "#!/bin/sh\n"
            "[ -f '{pid}' ] && kill \"$(cat '{pid}')\" 2>/dev/null\n"
            "sleep 1\n"
            "nohup '{o}' s_server -accept 127.0.0.1:{port} -cert '{crt}' -key '{key}' -www >/dev/null 2>&1 &\n"
            "echo $! > '{pid}'\n".format(pid=tmp / "svc" / "pid", o=OPENSSL, port=self.port, crt=self.crt, key=self.key))
        self.restart.chmod(0o755)
        subprocess.run([str(self.restart)], check=True)
        deadline = time.time() + 20
        while self.served() != self.fingerprint(self.crt):
            assert time.time() < deadline, "the test listener did not start"
            time.sleep(0.5)

    def _selfsigned(self, alg, key, crt, subj, extra):
        r = _openssl("genpkey", *plugin.pqc_key_spec(alg)["genpkey_args"], "-out", str(key))
        assert r.returncode == 0, r.stderr
        r = _openssl("req", "-x509", "-new", "-key", str(key), "-subj", subj, "-days", "2", *extra, "-out", str(crt))
        assert r.returncode == 0, r.stderr

    @staticmethod
    def fingerprint(path):
        return plugin.pqc_pem_fingerprint(Path(path).read_text())

    def served(self):
        r = _openssl("s_client", "-connect", "127.0.0.1:%d" % self.port, "-servername", "app.example.com",
                     input="", timeout=20)
        return plugin.pqc_pem_fingerprint(r.stdout)

    def stop(self):
        pid = self.tmp / "svc" / "pid"
        if pid.exists():
            subprocess.run(["kill", pid.read_text().strip()], capture_output=True)

    def run(self, *args, **extra):
        user = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
        group = subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip()
        record = self.tmp / "record.json"
        variables = {
            "pqc_ca_provider": "local_ca",
            "pqc_cert_key_algorithm": "ML-DSA-65",
            "pqc_cert_openssl_bin": OPENSSL, "pqc_local_ca_openssl_bin": OPENSSL,
            "pqc_cert_path": str(self.crt), "pqc_cert_key_path": str(self.key),
            "pqc_cert_common_name": "app.example.com", "pqc_cert_san_ip": ["192.0.2.10"],
            "pqc_cert_owner": user, "pqc_cert_group": group, "pqc_cert_key_owner": user, "pqc_cert_key_group": group,
            "pqc_cert_trust_anchor_path": str(self.ca_crt),
            "pqc_cert_reload_command": [str(self.restart)],
            "pqc_cert_listener_port": self.port, "pqc_cert_listener_retries": 8, "pqc_cert_listener_delay": 1,
            "pqc_local_ca_host": "localhost", "pqc_local_ca_become": False,
            "pqc_local_ca_cert_path": str(self.ca_crt), "pqc_local_ca_key_path": str(self.ca_key),
            "pqc_local_ca_days": 1,
        }
        variables.update(extra)
        play = self.tmp / "play.yml"
        play.write_text(yaml.safe_dump([{
            "hosts": "localhost", "gather_facts": False, "become": False,
            "tasks": [
                {"block": [{"ansible.builtin.include_role": {"name": "aac.pqc.issue_certificate"}}],
                 "always": [{"ansible.builtin.copy": {"content": "{{ pqc_certificate_issuance | default({}) | to_json }}",
                                                      "dest": str(record)},
                             "check_mode": False}]}]}]))
        (self.tmp / "vars.json").write_text(json.dumps(variables))
        (self.tmp / "inventory").write_text("localhost ansible_connection=local ansible_python_interpreter=%s\n" % sys.executable)
        env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(REPO / "collections"), ANSIBLE_NOCOLOR="1",
                   ANSIBLE_CONFIG=str(self.tmp / "none.cfg"), ANSIBLE_LOCAL_TEMP=str(self.tmp / "atmp"),
                   ANSIBLE_REMOTE_TEMP=str(self.tmp / "rtmp"), ANSIBLE_HOME=str(self.tmp / "ahome"))
        record.unlink(missing_ok=True)
        r = subprocess.run([sys.executable, "-m", "ansible", "playbook", "-i", str(self.tmp / "inventory"),
                            "-e", "@" + str(self.tmp / "vars.json"), "-vvv", *args, str(play)],
                           capture_output=True, text=True, env=env, cwd=str(self.tmp), timeout=600)
        rec = json.loads(record.read_text()) if record.exists() and record.read_text().strip() else {}
        return r, rec

    def leftovers(self):
        return sorted(p.name for p in self.tmp.rglob("*.aac-new"))


@pytest.fixture
def site_factory(tmp_path):
    made = []

    def make(ca_alg, old_alg="RSA-2048"):
        made.append(Site(tmp_path, ca_alg, old_alg))
        return made[-1]
    yield make
    for s in made:
        s.stop()


def _key_body(path):
    return "".join(line for line in Path(path).read_text().splitlines() if "-----" not in line)


def _x509(path):
    return plugin.pqc_cert_summary(_openssl("x509", "-in", str(path), "-noout", "-serial", "-subject", "-issuer", "-enddate",
                                            "-fingerprint", "-sha256", "-nameopt", "RFC2253", "-text").stdout)


def _replaced(site, r, rec, alg_printed, ca_printed):
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    new = _x509(site.crt)
    assert new["key_algorithm"] == alg_printed and new["signature_algorithm"] == ca_printed
    assert new["issuer"] == "CN=Test Issuing CA" and new["subject"] == "CN=app.example.com"
    # the chain verifies, the key on disk is the certificate's key, the listener serves it
    assert _openssl("verify", "-CAfile", str(site.ca_crt), str(site.crt)).returncode == 0
    assert _openssl("pkey", "-in", str(site.key), "-pubout").stdout == _openssl("x509", "-in", str(site.crt), "-noout", "-pubkey").stdout
    assert site.served() == new["fingerprint_sha256"]
    text = _openssl("x509", "-in", str(site.crt), "-noout", "-text").stdout
    assert "CA:FALSE" in text and "TLS Web Server Authentication" in text
    assert "DNS:app.example.com" in text and "IP Address:192.0.2.10" in text
    assert stat.S_IMODE(site.key.stat().st_mode) == 0o600
    # the private key is in no line of the job output, even at -vvv
    assert _key_body(site.key)[:64] not in r.stdout + r.stderr
    assert site.leftovers() == []
    assert rec["outcome"] == "replaced" and rec["provider"] == "local_ca" and rec["host"] == "localhost"
    assert rec["new"]["serial"] == new["serial"] and rec["new"]["key_algorithm"] == alg_printed
    assert rec["new"]["signature_algorithm"] == ca_printed and rec["new"]["not_after"] == new["not_after"]
    assert rec["old"]["key_algorithm"] == "rsaEncryption" and rec["old"]["serial"] and rec["old"]["serial"] != rec["new"]["serial"]
    backup = Path(rec["backup_dir"])
    assert stat.S_IMODE(backup.stat().st_mode) == 0o700
    assert _x509(backup / "certificate.pem")["serial"] == rec["old"]["serial"] and (backup / "key.pem").exists()


def test_run_ml_dsa_ca_signs_an_ml_dsa_csr_and_the_listener_serves_it(site_factory):
    """The exact local_ca commands: an ML-DSA-65 CA signs an ML-DSA-65 CSR made on the 'host'."""
    _need_run()
    if not HAS_ML_DSA:
        pytest.skip("OpenSSL 3.5 or later (ML-DSA) is not shipped in this repository and is not on PATH; set OPENSSL")
    site = site_factory("ML-DSA-65")
    r, rec = site.run()
    _replaced(site, r, rec, "ML-DSA-65", "ML-DSA-65")


def test_run_ml_dsa_87_key_under_a_classical_ca_with_a_passphrase_on_stdin(site_factory):
    _need_run()
    if not HAS_ML_DSA:
        pytest.skip("OpenSSL 3.5 or later (ML-DSA) is not shipped in this repository and is not on PATH; set OPENSSL")
    site = site_factory("ECDSA-P384")
    plain = site.ca_key.read_text()
    r = _openssl("pkey", "-in", str(site.ca_key), "-aes256", "-passout", "stdin", "-out", str(site.ca_key) + ".enc",
                 input="test-only-passphrase\n")
    assert r.returncode == 0, r.stderr
    os.replace(str(site.ca_key) + ".enc", site.ca_key)
    assert "ENCRYPTED" in site.ca_key.read_text() and site.ca_key.read_text() != plain
    r, rec = site.run(pqc_cert_key_algorithm="ML-DSA-87", pqc_local_ca_key_passphrase="test-only-passphrase",
                      pqc_local_ca_digest="sha384")
    _replaced(site, r, rec, "ML-DSA-87", "ecdsa-with-SHA384")
    assert "test-only-passphrase" not in r.stdout + r.stderr


def test_run_classical_key_when_asked_for_one(site_factory):
    """A CA that signs only classical keys: the operator asks for ECDSA and gets ECDSA, by request."""
    _need_run()
    site = site_factory("RSA-2048")
    r, rec = site.run(pqc_cert_key_algorithm="ECDSA-P256")
    _replaced(site, r, rec, "id-ecPublicKey", "sha256WithRSAEncryption")
    assert rec["requested_key_algorithm"] == "ECDSA-P256"


def test_run_check_mode_changes_nothing(site_factory):
    _need_run()
    site = site_factory("RSA-2048")
    before = (site.crt.read_bytes(), site.key.read_bytes(), site.served())
    r, rec = site.run("--check", pqc_cert_key_algorithm="ECDSA-P256")
    assert r.returncode == 0, r.stdout[-3000:]
    assert (site.crt.read_bytes(), site.key.read_bytes(), site.served()) == before
    assert "CHECK MODE" in r.stdout and "no CA was contacted" in r.stdout
    assert site.leftovers() == [] and not (site.key.parent / ".aac-pqc-backup").exists()
    assert rec["outcome"] == "check_mode" and rec["changed"] is False and rec["new"]["serial"] is None
    assert rec["old"]["key_algorithm"] == "rsaEncryption"


def test_run_failed_config_test_restores_the_previous_pair(site_factory):
    _need_run()
    site = site_factory("RSA-2048")
    before = (site.crt.read_bytes(), site.key.read_bytes(), site.served())
    r, rec = site.run(pqc_cert_key_algorithm="ECDSA-P256", pqc_cert_service_config_test=["false"])
    assert r.returncode != 0
    assert "failed and was rolled back" in r.stdout
    assert (site.crt.read_bytes(), site.key.read_bytes()) == before[:2]
    assert site.served() == before[2]
    assert stat.S_IMODE(site.key.stat().st_mode) == 0o600 and site.leftovers() == []
    assert rec["outcome"] == "rolled_back" and rec["changed"] is False and rec["new"]["serial"] is None


def test_run_listener_that_does_not_serve_the_new_certificate_is_rolled_back(site_factory):
    """The reload 'succeeds' but the service keeps the old certificate in memory: read-back catches it."""
    _need_run()
    site = site_factory("RSA-2048")
    before = (site.crt.read_bytes(), site.key.read_bytes(), site.served())
    r, rec = site.run(pqc_cert_key_algorithm="ECDSA-P256", pqc_cert_reload_command=["true"],
                      pqc_cert_listener_retries=2)
    assert r.returncode != 0 and "rolled back" in r.stdout
    assert (site.crt.read_bytes(), site.key.read_bytes(), site.served()) == before
    assert rec["outcome"] == "rolled_back"


def test_run_a_chain_that_does_not_verify_is_never_installed(site_factory):
    _need_run()
    site = site_factory("RSA-2048")
    other = site.tmp / "other-anchor.crt"
    site._selfsigned("RSA-2048", site.tmp / "other.key", other, "/CN=Some Other CA", [])
    before = (site.crt.read_bytes(), site.key.read_bytes(), site.served())
    r, rec = site.run(pqc_cert_key_algorithm="ECDSA-P256", pqc_cert_trust_anchor_path=str(other))
    assert r.returncode != 0 and "No certificate was issued" in r.stdout
    assert (site.crt.read_bytes(), site.key.read_bytes(), site.served()) == before
    assert site.leftovers() == [] and not (site.key.parent / ".aac-pqc-backup").exists()
    assert rec["outcome"] == "not_issued"


def test_run_unknown_provider_fails_the_play(site_factory):
    _need_run()
    site = site_factory("RSA-2048")
    before = (site.crt.read_bytes(), site.key.read_bytes())
    r, rec = site.run(pqc_ca_provider="digicert")
    assert r.returncode != 0
    assert "pqc_ca_provider must be one of acme, vault, local_ca, got 'digicert'" in r.stdout
    assert (site.crt.read_bytes(), site.key.read_bytes()) == before and site.leftovers() == []


def test_run_no_silent_fallback_when_openssl_cannot_make_the_key(site_factory):
    """An OpenSSL without ML-DSA: the play stops; it does not issue a classical certificate instead."""
    _need_run()
    site = site_factory("RSA-2048")
    old = site.tmp / "openssl-3.0"
    old.write_text("#!/bin/sh\n"
                   "case \"$1\" in\n"
                   "  version) echo 'OpenSSL 3.0.7 1 Nov 2022 (Library: OpenSSL 3.0.7 1 Nov 2022)';;\n"
                   "  list) echo '  IDs: { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default';;\n"
                   "  *) exec '%s' \"$@\";;\n"
                   "esac\n" % OPENSSL)
    old.chmod(0o755)
    before = (site.crt.read_bytes(), site.key.read_bytes(), site.served())
    r, rec = site.run(pqc_cert_openssl_bin=str(old))
    assert r.returncode != 0
    assert "OpenSSL 3.0.7" in r.stdout and "cannot generate a ML-DSA-65 key" in r.stdout
    assert "No other algorithm is substituted" in r.stdout
    assert (site.crt.read_bytes(), site.key.read_bytes(), site.served()) == before and site.leftovers() == []
