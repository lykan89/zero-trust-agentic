# Who may do what with OPA's own HTTP API. OPA asks this for every request when it runs with
# --authorization=basic (docker-compose.yml, deploy/chart/templates/platform.yaml).
#
# Without it, anyone who can reach port 8181 can rewrite the policy: one PATCH to
# /v1/data/tables/tool_roles/send_email lets customers send email. The rules come from files only, so no request
# may change them, whoever sends it. What the app needs is asking questions, and nothing else:
#   POST /v1/data/zta/...      a decision
#   POST /v1/data/tables[/...] one of the tables in data.json
#   GET  /v1/policies          the loaded rules, for the policy version in the answer cache's key
#   GET  /health               the readiness probe
# Everything else is refused, POST /v1/query included: it runs any Rego the caller writes, http.send too.
package system.authz

import rego.v1

default allow := false

allow if {
	input.method == "POST"
	array.slice(input.path, 0, 2) == ["v1", "data"]
	input.path[2] in {"zta", "tables"}
}

allow if {
	input.method == "GET"
	input.path in [["v1", "policies"], ["health"]]
}
