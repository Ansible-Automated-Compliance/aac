# Quickstart OPA: queries only.
#
# OPA listens on 127.0.0.1 with no login, so that evaluate.sh and curl work with nothing to
# set up. A web page open in a browser on the same machine can still reach a loopback port
# (DNS rebinding), so the API is cut down to what the quickstart needs: asking for a decision
# and the health check. Loading, changing or deleting policy and data is refused.
package system.authz

import rego.v1

default allow := false

# ask for a decision: GET or POST /v1/data/...
allow if {
	input.method in {"GET", "POST"}
	input.path[0] == "v1"
	input.path[1] == "data"
}

# health check
allow if {
	input.method == "GET"
	input.path == ["health"]
}
