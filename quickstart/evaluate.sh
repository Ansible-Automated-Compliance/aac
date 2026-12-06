#!/usr/bin/env bash
# Evaluate one facts file against one framework on the quickstart OPA, and print the summary.
#
#   quickstart/evaluate.sh <framework key> <facts.json>
#   quickstart/evaluate.sh cis_rhel9 policies/examples/rhel9/facts.json
#
# The decision is made by OPA from the Rego library: data.<key>.main.compliance_report.
# This is the call an AAC playbook makes after it has gathered a host's facts.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <framework key> <facts.json>" >&2; exit 2; }
key=$1; facts=$2
port=${AAC_QS_OPA_PORT:-8181}
case "$key" in *[!a-z0-9_]*|'') echo "framework key: lower-case letters, digits and _ only" >&2; exit 2 ;; esac
[ -r "$facts" ] || { echo "cannot read $facts" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "curl is needed" >&2; exit 2; }
base="http://127.0.0.1:${port}/v1/data/${key}/main/compliance_report"
ask() { { printf '{"input":'; cat "$facts"; printf '}'; } | curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- "$base/$1"; }
val() { ask "$1" | sed -e 's/^{"result":\(.*\)}$/\1/' -e 's/^{}$/(not reported)/'; }
total=$(val total_controls) || { echo "OPA did not answer on port $port; is quickstart/up.sh running?" >&2; exit 1; }
[ "$total" != "(not reported)" ] || { echo "no report for '$key': check the key (policies/docs/FRAMEWORKS.md)" >&2; exit 1; }
echo "framework          $key"
echo "controls evaluated $total"
echo "failed controls    $(val failed_controls)"
echo "compliant          $(val compliant)"
echo
echo "The whole report, with every violation:"
echo "  { printf '{\"input\":'; cat $facts; printf '}'; } | curl -s -d @- $base"
