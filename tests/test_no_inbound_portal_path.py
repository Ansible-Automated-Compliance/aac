"""Every connection to the Customer Portal starts on the customer side.

The Portal bridge (a service the Portal called to read the inventory catalog)
was retired when the inventory became a customer-initiated push
(ansible/playbooks/push_inventory_to_portal.yml). This fails if an inbound path
for the Portal comes back in code or configuration: the retired route, its
service directory, its inventory host, its token variables, or a listener that
serves the Portal.

Scope is code and configuration. docs/ and CHANGELOG.md legitimately describe
the retired path when explaining the upgrade.
"""
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCOPE = ("ansible", "services", "install", "extensions", "scripts", "integrations",
         "collections", "examples", "grafana")
THIS = pathlib.Path(__file__).resolve()

RETIRED = re.compile(
    r"/api/aac/v1"                 # the route family the Portal used to call
    r"|aac[_-]portal[_-]bridge"    # the service, image, Deployment, Secret, role name
    r"|api-portal-bridge"          # its inventory host
    r"|aac_bridge_url"             # the URL an operator gave the Portal
    r"|AAC_BRIDGE_TOKEN"           # its token variables
    r"|inventory_pull"             # the scope the Portal used to pull with
)
LISTENER = re.compile(r"FastAPI|uvicorn|flask|aiohttp\.web|http\.server|ansible\.eda\.webhook", re.I)
TEXT = {".py", ".yml", ".yaml", ".sh", ".j2", ".sql", ".json", ".cfg", ".toml", ".txt", ".adoc",
        ".md", ".rego", ".service", ".container", ".conf", ".ini", ".env", ".example", ""}


def _tracked():
    out = subprocess.run(["git", "ls-files", *SCOPE], cwd=ROOT, capture_output=True, text=True)
    if out.returncode == 0 and out.stdout.strip():
        return [ROOT / p for p in out.stdout.splitlines()]
    return [p for d in SCOPE if (ROOT / d).is_dir() for p in (ROOT / d).rglob("*") if p.is_file()]


def _text(path):
    if path.suffix not in TEXT or path.resolve() == THIS:
        return ""
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return ""


def test_the_bridge_service_directory_is_gone():
    assert not (ROOT / "services" / "aac_portal_bridge").exists()
    assert not (ROOT / "ansible" / "roles" / "aac_portal_bridge").exists()


def test_no_retired_inbound_route_service_host_or_token_variable():
    files = _tracked()
    assert len(files) > 200, "the scan saw almost nothing; it would pass vacuously"
    hits = [f"{p.relative_to(ROOT)}: {m.group(0)}" for p in files
            if (m := RETIRED.search(_text(p)))]
    assert not hits, "inbound Portal path is back:\n" + "\n".join(hits)


def test_no_listener_in_services_or_roles_is_built_for_the_portal():
    hits = []
    for base in (ROOT / "services", ROOT / "ansible" / "roles"):
        for path in base.rglob("*"):
            text = _text(path) if path.is_file() else ""
            if LISTENER.search(text) and re.search(r"portal", text, re.I) and "tests" not in path.parts:
                hits.append(str(path.relative_to(ROOT)))
    assert not hits, "a listener that mentions the Portal: " + ", ".join(hits)


def test_the_customer_side_push_exists():
    assert (ROOT / "ansible" / "playbooks" / "push_inventory_to_portal.yml").is_file()
    assert (ROOT / "ansible" / "roles" / "aac_portal_inventory_push" / "library"
            / "aac_portal_inventory_push.py").is_file()


def test_seeder_checks_every_credential_by_type_and_organization():
    import yaml
    plays = yaml.safe_load((ROOT / "ansible" / "playbooks" / "seed_portal_inventory_push.yml").read_text())
    text = (ROOT / "ansible" / "playbooks" / "seed_portal_inventory_push.yml").read_text()
    uris = [t["ansible.builtin.uri"]["url"] for t in plays[0]["tasks"]
            if "ansible.builtin.uri" in t and "/credentials/?name=" in str(t["ansible.builtin.uri"].get("url", ""))]
    assert len(uris) == 2
    for url in uris:
        assert "credential_type=" in url and "organization=" in url
    assert "obj.vault_cred" not in text and "obj.db_cred" not in text
    assert text.count("Refusing to attach") >= 2
