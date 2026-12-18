#!/usr/bin/env bash
# One-command contributor setup. No sudo, no AAP controller, nothing installed outside this clone.
#
#   ./scripts/dev_setup.sh          # or: make dev
#
# Creates .venv/ with the same Python packages the "Python unit tests" CI job installs, puts the
# OPA binary in .venv/bin/ (the policy-evaluation tests use it; without it they are skipped), and
# initialises the policies/ submodule. Safe to run again.
set -euo pipefail

cd "$(dirname "$0")/.."
OPA_VERSION="${OPA_VERSION:-1.10.0}"     # keep equal to OPA_VERSION in the Makefile and the workflows
PYTHON="${PYTHON:-python3}"

"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || { echo "Python 3.10 or newer is required (found: $("$PYTHON" --version 2>&1))." >&2; exit 1; }

echo "1/3  policies/ submodule"
git submodule update --init --recursive

echo "2/3  Python environment in .venv/"
[ -d .venv ] || "$PYTHON" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
# The same list as .github/workflows/python-tests.yml.
.venv/bin/python -m pip install --quiet "ansible-core>=2.16" pyyaml pytest cryptography requests openpyxl dnspython

echo "3/3  OPA ${OPA_VERSION} in .venv/bin/"
if ! .venv/bin/opa version 2>/dev/null | grep -q "^Version: ${OPA_VERSION}$"; then
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$(uname -m)" in
    x86_64|amd64)  arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) echo "No OPA build for $(uname -m); install OPA ${OPA_VERSION} yourself and put it on PATH." >&2; exit 1 ;;
  esac
  suffix=""
  [ "$os" = "linux" ] && suffix="_static"
  url="https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_${os}_${arch}${suffix}"
  curl --fail --silent --show-error --location --output .venv/bin/opa.download "$url"
  # The release publishes a checksum next to every binary; a download that does not match is not installed.
  expected="$(curl --fail --silent --show-error --location "${url}.sha256" | awk '{print $1}')"
  if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum .venv/bin/opa.download | awk '{print $1}')"
  else actual="$(shasum -a 256 .venv/bin/opa.download | awk '{print $1}')"; fi
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    rm -f .venv/bin/opa.download
    echo "OPA download did not match its published checksum; nothing was installed." >&2; exit 1
  fi
  chmod +x .venv/bin/opa.download && mv .venv/bin/opa.download .venv/bin/opa
fi

cat <<'DONE'

Ready. Next:
  source .venv/bin/activate
  python -m pytest tests scripts integrations ansible/roles collections -q     # the suite CI runs
  ./scripts/validate_playbooks.sh                                              # every playbook parses
DONE
