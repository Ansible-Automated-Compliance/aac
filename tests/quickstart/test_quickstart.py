"""The laptop quickstart ships captured data to a public repository. These tests hold the
two promises that matter: nothing from the source environment is in the sample, and the
files the scripts mount are the product's own."""
import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
QS = REPO / "quickstart"
SEED = (QS / "seed" / "sample_results.sql").read_text()
HOSTS = {"rhel9-app-01", "rhel9-app-02", "rhel10-app-01", "ubuntu22-web-01", "win2022-app-01",
         "al2023-app-01", "pfsense-fw-01", "vyos-router-01", "ubi9-build-01", "ubi9-build-02",
         "ubi9-build-03"}


def _copy_rows(table):
    block = SEED.split("COPY public.%s (" % table, 1)[1]
    header, body = block.split(") FROM stdin;\n", 1)
    cols = [c.strip() for c in header.split(",")]
    rows = [dict(zip(cols, line.split("\t"))) for line in body.split("\n\\.", 1)[0].splitlines()]
    return rows


def test_sample_names_only_the_published_hosts_and_documentation_addresses():
    results = _copy_rows("compliance_results")
    debt = _copy_rows("technical_debt_items")
    assert len(results) == 252 and len(debt) == 255
    assert {r["hostname"] for r in results} | {r["hostname"] for r in debt} == HOSTS
    assert all(re.fullmatch(r"192\.0\.2\.\d{1,3}", r["ip_address"]) for r in results)


def test_sample_carries_no_address_account_or_identity_from_its_source():
    # every dotted quad outside COPY-row control numbers must be an RFC 5737 address
    quads = set(re.findall(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])", SEED))
    private = [q for q in quads if re.match(r"(10|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.168)\.", q)]
    assert private == []
    for pattern in (r"[\w.+-]+@[\w-]+\.[a-z]{2,}", r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                    r"AKIA[A-Z0-9]{12,}", r"arn:aws", r"\bi-[0-9a-f]{8,}\b", r"/home/\w+", r"\.internal\b",
                    r"\.local\b", r"-lab\b", r"\blab-"):
        assert re.findall(pattern, SEED, flags=re.I) == [], pattern


def test_sample_leaves_out_the_columns_that_point_back_at_the_source():
    for r in _copy_rows("compliance_results"):
        for col in ("facts_id", "project_sha", "supersedes", "chain_seq", "prev_hash", "row_hash"):
            assert r[col] == "\\N", col
        meta = json.loads(r["metadata"].replace("\\\\", "\\"))
        assert not {"hostname", "fqdn", "ip_address", "domain", "opa_server", "evaluation_endpoint"} & set(meta)


def test_scripts_parse_and_bind_to_loopback_only():
    for name in ("up.sh", "down.sh", "evaluate.sh"):
        assert subprocess.run(["bash", "-n", str(QS / name)]).returncode == 0, name
    up = (QS / "up.sh").read_text()
    assert re.findall(r"-p \"?([^\s\"]+)", up) == ["127.0.0.1:${gport}:3000", "127.0.0.1:${oport}:8181"]
    assert "docker.io/library/" not in up
    # a password is never given a value on a container command line
    assert re.findall(r"-e \w*PASSWORD\w*=", up) == []
    assert up.count("-e POSTGRESQL_PASSWORD ") == 1 and up.count("-e AAC_QS_DB_PASSWORD ") == 1
    # OPA answers queries only, and Grafana refuses a request for another host name
    assert "--authorization=basic" in up and "GF_SERVER_ENFORCE_DOMAIN=true" in up
    authz = (QS / "opa" / "authz.rego").read_text()
    assert "default allow := false" in authz and "PUT" not in authz and "DELETE" not in authz


def test_dashboards_and_datasource_are_the_products():
    up = (QS / "up.sh").read_text()
    ds = (QS / "grafana" / "datasources" / "aac.yml").read_text()
    for name in re.findall(r"grafana/dashboards/(\w+\.json):", up):
        dash = (REPO / "grafana" / "dashboards" / name).read_text()
        uids = set(re.findall(r'"uid":\s*"(aac-compliance-db)"', dash))
        assert uids == {"aac-compliance-db"}, name
        assert json.loads(dash)["uid"] in (QS / "README.md").read_text()
    assert "uid: aac-compliance-db" in ds and "${AAC_QS_DB_PASSWORD}" in ds
