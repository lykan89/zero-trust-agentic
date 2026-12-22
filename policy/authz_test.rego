# Unit tests for authz.rego and log_mask.rego. Run: docker compose run --rm opa test /policy -v
package authz_test

import rego.v1

import data.system.authz
import data.system.log

may(method, path) if authz.allow with input as {"method": method, "path": path}

test_the_app_may_ask_for_decisions_and_tables if {
	may("POST", ["v1", "data", "zta", "decision"])
	may("POST", ["v1", "data", "zta", "route"])
	may("POST", ["v1", "data", "tables"])
	may("POST", ["v1", "data", "tables", "tool_order"])
	may("GET", ["v1", "policies"])
	may("GET", ["health"])
}

test_nobody_may_change_the_policy if {
	every method in ["PUT", "PATCH", "DELETE"] {
		not may(method, ["v1", "data", "tables", "tool_roles", "send_email"])
		not may(method, ["v1", "data", "zta"])
		not may(method, ["v1", "data"])
		not may(method, ["v1", "policies", "zta.rego"])
	}
}

test_no_other_endpoint_answers if {
	not may("POST", ["v1", "query"])
	not may("GET", ["v1", "query"])
	not may("POST", ["v1", "compile"])
	not may("POST", ["v1", "data"])
	not may("POST", ["v1", "data", "system", "authz"])
	not may("POST", ["v0", "data", "zta", "decision"])
	not may("GET", ["v1", "data", "tables"])
	not may("GET", ["v1", "config"])
	not may("GET", ["v1", "policies", "zta.rego"])
	not may("GET", ["metrics"])
	not may("POST", [""])
	not may("GET", [""])
}

test_the_decision_log_leaves_out_arguments_and_recipient if {
	event := {"input": {"tool": "send_email", "args": {"to": "tom@foodcart.test"}, "context": {"recipient": {"user": "tom"}}}}
	log.mask == {"/input/args", "/result/reason", "/input/context/recipient"} with input as event
}

test_the_decision_log_leaves_out_a_web_question if {
	event := {"input": {"tool": "research", "args": {"question": "q"}, "context": {"web": {"names": ["alice"]}}}}
	log.mask == {"/input/args", "/result/reason", "/input/context/web"} with input as event

	# what the web tool server asks (zta/web_question): the question and a reason that may repeat part of it
	log.mask == {"/input/args", "/result/reason"} with input as {"input": {"args": {"question": "q"}}}
}

test_the_decision_log_keeps_everything_else if {
	log.mask == set() with input as {"input": {"method": "GET", "path": "/tickets", "role": "hr"}}
}
