#!/usr/bin/env bash
# AAC laptop quickstart: see what an AAC assessment produces, with nothing installed but podman.
#
# Starts one pod with three containers, all bound to 127.0.0.1 only:
#   PostgreSQL  the evidence store, loaded with captured sample results (seed/sample_results.sql)
#   Grafana     two of the product dashboards, read-only, no login
#   OPA         the Rego policy library at the commit this repository pins
#
# It does not scan anything. Scanning, remediation and scheduling are done by Ansible
# Automation Platform; see install/README.md. Remove everything with quickstart/down.sh.
#
# Settings (environment): AAC_QS_GRAFANA_PORT (3000), AAC_QS_OPA_PORT (8181),
# AAC_QS_ENGINE (podman), AAC_QS_NO_OPA=1 (skip OPA and the policy library),
# AAC_QS_POSTGRES_IMAGE, AAC_QS_GRAFANA_IMAGE, AAC_QS_OPA_IMAGE.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
engine=${AAC_QS_ENGINE:-podman}
gport=${AAC_QS_GRAFANA_PORT:-3000}
oport=${AAC_QS_OPA_PORT:-8181}
pg_image=${AAC_QS_POSTGRES_IMAGE:-quay.io/sclorg/postgresql-15-c9s:latest}
gf_image=${AAC_QS_GRAFANA_IMAGE:-docker.io/grafana/grafana:10.4.2}
opa_image=${AAC_QS_OPA_IMAGE:-docker.io/openpolicyagent/opa:1.10.0}
pod=aac-quickstart

say() { printf '%s\n' "$*"; }
die() { printf 'quickstart: %s\n' "$*" >&2; exit 1; }

command -v "$engine" >/dev/null 2>&1 || die "$engine is not installed (https://podman.io/docs/installation)"
"$engine" info >/dev/null 2>&1 || die "$engine is installed but not running (on macOS or Windows: podman machine start)"
case "$gport$oport" in *[!0-9]*) die "ports must be numbers" ;; esac

with_opa=1
[ "${AAC_QS_NO_OPA:-0}" = 1 ] && with_opa=0
if [ "$with_opa" = 1 ] && [ ! -d "$repo/policies/benchmarks" ]; then
  say "Fetching the policy library (git submodule, one time) ..."
  git -C "$repo" submodule update --init --depth 1 policies >/dev/null 2>&1 ||
    die "could not fetch the policies submodule; run 'git submodule update --init policies', or set AAC_QS_NO_OPA=1"
fi

# One-time passwords for this pod. Nothing is written to disk, and nothing listens beyond 127.0.0.1.
# They reach the containers through the environment (-e NAME with no value), so they are never
# on a command line, where any local user could read them.
rnd() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
POSTGRESQL_PASSWORD=$(rnd); GF_SECURITY_ADMIN_PASSWORD=$(rnd)
AAC_QS_DB_PASSWORD=$POSTGRESQL_PASSWORD
export POSTGRESQL_PASSWORD GF_SECURITY_ADMIN_PASSWORD AAC_QS_DB_PASSWORD

"$engine" pod rm -f "$pod" >/dev/null 2>&1 || true
ports=(-p "127.0.0.1:${gport}:3000")
[ "$with_opa" = 1 ] && ports+=(-p "127.0.0.1:${oport}:8181")
"$engine" pod create --name "$pod" "${ports[@]}" >/dev/null

say "Starting PostgreSQL ..."
"$engine" run -d --pod "$pod" --name "$pod-db" \
  -e POSTGRESQL_USER=aac_reader -e POSTGRESQL_PASSWORD -e POSTGRESQL_DATABASE=compliance \
  "$pg_image" >/dev/null
ready=0
for _ in $(seq 1 60); do
  if "$engine" exec "$pod-db" psql -U postgres -d compliance -Atc 'select 1' >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || die "PostgreSQL did not start; see: $engine logs $pod-db"

say "Loading the sample results ..."
"$engine" exec -i "$pod-db" psql -q -U postgres -d compliance -v ON_ERROR_STOP=1 < "$here/seed/sample_results.sql" >/dev/null
# Move every timestamp forward by one amount, so the newest result is dated now and the
# dashboards (which default to the last 30 days) have something to show.
"$engine" exec -i "$pod-db" psql -q -U postgres -d compliance -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
create temporary table shift as select now() - max(evaluation_timestamp) as d from compliance_results;
update compliance_results set evaluation_timestamp = evaluation_timestamp + (select d from shift);
update technical_debt_items set first_seen = first_seen + (select d from shift),
                                last_seen = last_seen + (select d from shift),
                                resolved_at = resolved_at + (select d from shift);
grant select on all tables in schema public to aac_reader;
SQL

say "Starting Grafana ..."
"$engine" run -d --pod "$pod" --name "$pod-grafana" \
  -e GF_SECURITY_ADMIN_PASSWORD -e GF_AUTH_ANONYMOUS_ENABLED=true \
  -e GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer -e GF_AUTH_DISABLE_LOGIN_FORM=true \
  -e GF_USERS_ALLOW_SIGN_UP=false -e GF_ANALYTICS_REPORTING_ENABLED=false \
  -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_SERVER_HTTP_ADDR=0.0.0.0 \
  -e AAC_QS_DB_PASSWORD \
  -e GF_SERVER_DOMAIN=127.0.0.1 -e GF_SERVER_ENFORCE_DOMAIN=true \
  -e GF_SERVER_ROOT_URL="http://127.0.0.1:${gport}/" \
  -v "$here/grafana/datasources:/etc/grafana/provisioning/datasources:ro,z" \
  -v "$here/grafana/dashboards:/etc/grafana/provisioning/dashboards:ro,z" \
  -v "$repo/grafana/dashboards/aac_compliance_dashboard.json:/var/lib/grafana/dashboards/aac_compliance_dashboard.json:ro,z" \
  -v "$repo/grafana/dashboards/technical_debt_heatmap.json:/var/lib/grafana/dashboards/technical_debt_heatmap.json:ro,z" \
  "$gf_image" >/dev/null

if [ "$with_opa" = 1 ]; then
  say "Starting OPA with the policy library ..."
  "$engine" run -d --pod "$pod" --name "$pod-opa" \
    -v "$repo/policies:/policies:ro,z" -v "$here/opa:/quickstart-authz:ro,z" "$opa_image" \
    run --server --addr :8181 --authorization=basic \
    --ignore '*_test.rego' --ignore 'test_*.rego' --ignore .github --ignore converters \
    /policies /quickstart-authz >/dev/null
fi

if command -v curl >/dev/null 2>&1; then
  for _ in $(seq 1 60); do curl -fs "http://127.0.0.1:${gport}/api/health" >/dev/null 2>&1 && break; sleep 1; done
  if [ "$with_opa" = 1 ]; then
    for _ in $(seq 1 90); do curl -fs "http://127.0.0.1:${oport}/health" >/dev/null 2>&1 && break; sleep 1; done
  fi
fi

say ""
say "Ready. The sample is 8 hosts and devices assessed against 7 CIS benchmarks (see quickstart/README.md)."
say ""
say "  Compliance dashboard   http://127.0.0.1:${gport}/d/aac-compliance-001?from=now-200d&to=now"
say "  Technical debt         http://127.0.0.1:${gport}/d/aac-tech-debt-001"
if [ "$with_opa" = 1 ]; then
  say ""
  say "  Evaluate a host against a benchmark yourself:"
  say "    quickstart/evaluate.sh cis_rhel9 policies/examples/rhel9/facts.json"
  say "    quickstart/evaluate.sh pqc quickstart/samples/pqc_rhel9_host.json"
fi
say ""
say "  Remove everything:     quickstart/down.sh"
