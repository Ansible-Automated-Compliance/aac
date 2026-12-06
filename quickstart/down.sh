#!/usr/bin/env bash
# Remove the quickstart pod and its containers. Nothing else was created: no volumes, no files.
set -euo pipefail
engine=${AAC_QS_ENGINE:-podman}
"$engine" pod rm -f aac-quickstart >/dev/null 2>&1 || true
echo "Removed the aac-quickstart pod."
