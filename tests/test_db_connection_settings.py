"""The database connection settings have one name each and one definition."""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible" / "roles" / "aac_db_connection"
SETTINGS = {"pg_host", "pg_port", "pg_db", "pg_user", "pg_password"}


def _checker():
    spec = importlib.util.spec_from_file_location(
        "check_db_connection", ROOT / "scripts" / "check_db_connection.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_repository_is_clean(capsys):
    assert _checker().main() == 0, capsys.readouterr().out


def test_role_defines_exactly_the_five_settings():
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert set(defaults) == SETTINGS


def test_role_runs_no_tasks():
    # Defaults only: listing the role in a play must never change a host.
    assert not (ROLE / "tasks").exists()


def test_one_default_port():
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert "5432" in str(defaults["pg_port"])
    hits = []
    for path in (ROOT / "ansible").rglob("*.yml"):
        for n, line in enumerate(path.read_text(errors="replace").split("\n"), 1):
            if re.search(r"pg_port.*\b5433\b", line):
                hits.append(f"{path.relative_to(ROOT)}:{n}")
    assert not hits, hits


def test_host_and_password_have_no_guessable_default():
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    for name in ("pg_host", "pg_password"):
        assert "undef(hint=" in defaults[name], name
        assert "localhost" not in defaults[name]


def test_roles_that_use_the_settings_depend_on_the_role():
    for meta in (ROOT / "ansible" / "roles").glob("*/meta/main.yml"):
        role_dir = meta.parent.parent
        if role_dir.name == "aac_db_connection":
            continue
        uses = any(
            re.search(r"pg_(host|port|db|user|password)\b", f.read_text(errors="replace"))
            for f in role_dir.rglob("*.yml")
        )
        if not uses:
            continue
        deps = yaml.safe_load(meta.read_text()).get("dependencies") or []
        names = [d.get("role") if isinstance(d, dict) else d for d in deps]
        assert "aac_db_connection" in names, role_dir.name


def test_checker_catches_each_kind_of_drift(tmp_path, monkeypatch):
    checker = _checker()
    playbooks = tmp_path / "ansible" / "playbooks"
    playbooks.mkdir(parents=True)
    (tmp_path / "ansible" / "roles" / "r" / "tasks").mkdir(parents=True)
    (playbooks / "bad.yml").write_text(
        "- name: drift\n"
        "  hosts: localhost\n"
        "  vars:\n"
        "    pg_port: 5433\n"
        "  tasks:\n"
        "    - ansible.builtin.debug:\n"
        "        msg: \"{{ db_host }} {{ pg_user | default('postgres') }}\"\n"
    )
    (tmp_path / "ansible" / "roles" / "r" / "tasks" / "a.yml").write_text(
        "- q: CREATE TABLE IF NOT EXISTS t_one (id INT)\n"
    )
    (tmp_path / "ansible" / "roles" / "r" / "tasks" / "b.yml").write_text(
        "- q: CREATE TABLE t_one (id INT)\n"
    )
    files = [str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*.yml")]
    monkeypatch.setattr(checker, "ROOT", tmp_path)
    monkeypatch.setattr(
        checker, "tracked", lambda *dirs: [f for f in files if f.startswith(tuple(dirs))]
    )
    assert checker.main() == 1


def test_checker_output_names_each_rule(tmp_path, monkeypatch, capsys):
    test_checker_catches_each_kind_of_drift(tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert "older name 'db_host'" in out
    assert "defines pg_port" in out
    assert "pg_user carries its own fallback" in out
    assert "without the aac_db_connection role" in out
    assert "table t_one is created in 2 files" in out
