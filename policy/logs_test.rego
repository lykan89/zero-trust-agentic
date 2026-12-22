# Unit tests for logs.rego. Run: docker compose run --rm opa test /policy -v
package logs_test

import rego.v1

import data.system.log

email_event := {
	"path": "zta/decision",
	"input": {
		"tenant": "foodcart", "role": "manager", "user": "tom", "tool": "send_email",
		"args": {"to": "alice@foodcart.test", "subject": "Salary", "body": "92000"},
		"context": {"untrusted": true, "recipient": "alice@foodcart.test"},
	},
	"result": {"verdict": "approve", "rule": "email_approval", "reason": "Sends an email to alice@foodcart.test."},
}

test_email_arguments_become_their_names if {
	{"op": "upsert", "path": "/input/args", "value": ["body", "subject", "to"]} in log.mask with input as email_event
}

test_the_user_and_the_reason_are_removed if {
	m := log.mask with input as email_event
	{"op": "remove", "path": "/input/user"} in m
	{"op": "remove", "path": "/result/reason"} in m
}

test_only_true_or_false_labels_are_kept if {
	{"op": "upsert", "path": "/input/context", "value": {"untrusted": true}} in log.mask with input as email_event
}

test_what_the_log_needs_is_left_alone if {
	paths := {m.path | some m in log.mask} with input as email_event
	paths & {"/input/tool", "/input/role", "/input/tenant", "/result/rule", "/result/verdict"} == set()
}

test_a_field_nobody_listed_is_removed if {
	m := log.mask with input as {"input": {"role": "hr", "salary": 92000, "a/b": "x"}}
	{"op": "remove", "path": "/input/salary"} in m
	{"op": "remove", "path": "/input/a~1b"} in m
}

test_people_inside_objects_keep_role_and_organisation_only if {
	event := {"input": {"actor": {"user": "omar", "role": "admin", "tenant": "quickcart"}}}
	{"op": "upsert", "path": "/input/actor", "value": {"role": "admin", "tenant": "quickcart"}} in log.mask with input as event
}

test_arguments_that_are_not_an_object_are_removed if {
	{"op": "remove", "path": "/input/args"} in log.mask with input as {"input": {"tool": "x", "args": "secret text"}}
}

# A web question goes to an outside company, never to the log: not as an argument, not as the names found in it, and
# not in the reason of the web tool server's own question (zta/web_question), which may repeat part of it.
test_a_web_question_is_not_in_the_log if {
	event := {
		"input": {"tool": "research", "role": "hr", "args": {"question": "q"}, "context": {"web": {"names": ["alice"]}}},
		"result": {"verdict": "deny", "rule": "web_names", "reason": "It names alice."},
	}
	log.mask == {
		{"op": "upsert", "path": "/input/args", "value": ["question"]},
		{"op": "upsert", "path": "/input/context", "value": {}},
		{"op": "remove", "path": "/result/reason"},
	} with input as event
}
