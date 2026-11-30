"""The installer scripts hand passwords to child processes in the environment.

An argument is visible in the process list (`ps`) and in shell history; an
environment variable set for one child is not. These checks keep the three
installer hand-offs, the fresh-install playbook and the demo check from
drifting back.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _code(path):
    """File text without comment-only lines."""
    lines = (ROOT / path).read_text().splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def test_install_sh_forwards_no_password_as_an_argument():
    code = _code("scripts/install.sh")
    for var in ("AAP_PASS", "PG_PASSWORD", "READER_PASSWORD"):
        # an *_ARGS string must never be built from a password variable
        assert not re.search(r'_ARGS="[^"\n]*\$\{?' + var, code), var
    assert 'AAC_AAP_PASSWORD="$AAP_PASS" "$SCRIPT_DIR/configure_aap.sh"' in code
    assert 'AAC_PG_PASSWORD="$PG_PASSWORD" AAC_READER_PASSWORD="$READER_PASSWORD"' in code


def test_child_scripts_read_the_environment_variables():
    assert 'AAP_PASS="${AAC_AAP_PASSWORD:-}"' in _code("scripts/configure_aap.sh")
    pg = _code("scripts/install_postgres.sh")
    assert 'PG_PASSWORD="${AAC_PG_PASSWORD:-}"' in pg
    assert "AAC_READER_PASSWORD" in pg


def test_fresh_install_playbook_passes_the_db_password_in_the_environment():
    text = (ROOT / "ansible/playbooks/fresh_install_05_install_aac.yml").read_text()
    assert "--pg-password" not in text
    assert 'AAC_PG_PASSWORD="$(ansible-vault view' in text


def test_demo_check_has_no_default_database_password():
    code = _code("scripts/check_rhpds_demo.sh")
    assert "'comp'+'liance'" not in code
    assert not re.search(r'_pg_pw=.*echo\s+"?compliance', code)
    assert '_pg_pw="${PG_CRED:-}"' in code
    assert '_pg_pw="${AAC_PG_PASSWORD:-}"' in code
