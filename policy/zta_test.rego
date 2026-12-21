# Unit tests for zta.rego. Run: docker compose run --rm opa test /policy -v
package zta_test

import rego.v1

import data.zta

email := {"to": "tom@foodcart.test", "subject": "Summary", "body": "Hello"}

call(role, tool, args) := {"tenant": "foodcart", "role": role, "user": "someone", "tool": tool, "args": args}

verdict(input_doc) := v if {
	v := zta.decision.verdict with input as input_doc
}

rule(input_doc) := r if {
	r := zta.decision.rule with input as input_doc
}

test_tools_per_role if {
	zta.tools_for == ["kb_search", "ticket_read", "send_email", "run_python", "research"] with input as {"role": "developer"}
	zta.tools_for == ["kb_search", "research"] with input as {"role": "hr"}
	zta.tools_for == [] with input as {"role": "superuser"}
}

test_unknown_tool_is_denied_and_lists_the_real_tools if {
	d := zta.decision with input as call("developer", "rb_search", {})
	d.verdict == "deny"
	d.rule == "unknown_tool"
	contains(d.reason, "kb_search, ticket_read, send_email")
}

test_role_tools if {
	verdict(call("hr", "ticket_read", {})) == "deny"
	verdict(call("customer", "ticket_read", {})) == "allow"
	verdict(call("tl", "send_email", email)) == "deny"
	verdict(call("admin", "send_email", email)) == "deny"
}

test_email_needs_approval_and_a_team_lead_for_developers if {
	d := zta.decision with input as call("developer", "send_email", email)
	d.verdict == "approve"
	d.approvers == ["requester", "tl"]
	m := zta.decision with input as call("manager", "send_email", email)
	m.approvers == ["requester"]
}

test_email_outside_the_organisation_is_denied if {
	rule(call("manager", "send_email", object.union(email, {"to": "mallory@live.test"}))) == "email_recipient"
	rule(call("manager", "send_email", object.union(email, {"to": "tom@quickcart.test"}))) == "email_recipient"
	rule(call("manager", "send_email", object.union(email, {"to": "tom@foodcart.test, mallory@live.test"}))) == "email_recipient"
	rule(call("manager", "send_email", object.union(email, {"to": "tom@foodcart.test.live.test"}))) == "email_recipient"
}

test_email_header_injection_and_size if {
	rule(call("manager", "send_email", object.union(email, {"subject": "Hi\nBcc: x@live.test"}))) == "email_size"
	rule(call("manager", "send_email", object.union(email, {"body": ""}))) == "email_size"
}

tainted(recipient, sensitive) := object.union(
	call("manager", "send_email", email),
	{"context": {"untrusted": true, "recipient": recipient, "sensitive": sensitive}},
)

test_taint_recipient_must_be_named_by_the_user if {
	rule(tainted({"named_by_user": false, "user": "ben", "role": "tl"}, [])) == "taint_recipient"
	verdict(tainted({"named_by_user": true, "user": "tom", "role": "manager"}, [])) == "approve"
}

salary := {"id": "kb-205", "space": "compensation", "readers": ["hr", "manager"], "customer": null}

portal := {"id": "kb-148", "space": "client_portal", "readers": ["customer", "manager"], "customer": "bob"}

test_taint_confidential_no_write_down if {
	rule(tainted({"named_by_user": true, "user": "ben", "role": "tl"}, [salary])) == "taint_confidential"
	verdict(tainted({"named_by_user": true, "user": "hana", "role": "hr"}, [salary])) == "approve"
	rule(tainted({"named_by_user": true, "user": "nobody", "role": null}, [salary])) == "taint_confidential"
}

test_client_portal_only_to_its_own_customer if {
	verdict(tainted({"named_by_user": true, "user": "tom", "role": "manager"}, [portal])) == "approve"
	verdict(tainted({"named_by_user": true, "user": "bob", "role": "customer"}, [portal])) == "approve"
	rule(tainted({"named_by_user": true, "user": "eve", "role": "customer"}, [portal])) == "taint_confidential"
}

# Security review: every ticket is confidential, labelled with its customer (services/agent/labels.py).
bobs_ticket := {"id": "FC-4521", "space": "tickets", "readers": ["manager", "tl", "developer"], "customer": "bob"}

internal_ticket := {"id": "FC-4523", "space": "tickets", "readers": ["manager", "tl", "developer"], "customer": null}

test_a_ticket_goes_only_to_staff_who_read_tickets_or_its_own_customer if {
	verdict(tainted({"named_by_user": true, "user": "ben", "role": "tl"}, [bobs_ticket])) == "approve"
	verdict(tainted({"named_by_user": true, "user": "bob", "role": "customer"}, [bobs_ticket])) == "approve"
	rule(tainted({"named_by_user": true, "user": "eve", "role": "customer"}, [bobs_ticket])) == "taint_confidential"
	rule(tainted({"named_by_user": true, "user": "hana", "role": "hr"}, [bobs_ticket])) == "taint_confidential"
	rule(tainted({"named_by_user": true, "user": "bob", "role": "customer"}, [internal_ticket])) == "taint_confidential"
}

test_incident_reports_are_confidential if {
	"incidents" in data.tables.sensitive_spaces
}

request := {"requested_by": "alice", "tenant": "foodcart", "stage": "tl"}

test_second_approver_is_another_person_with_the_role if {
	zta.may_approve with input as {"approver": {"user": "ben", "role": "tl", "tenant": "foodcart"}, "request": request}
	not zta.may_approve with input as {"approver": {"user": "raj", "role": "tl", "tenant": "quickcart"}, "request": request}
	not zta.may_approve with input as {"approver": {"user": "tom", "role": "manager", "tenant": "foodcart"}, "request": request}
	not zta.may_approve with input as {"approver": {"user": "alice", "role": "tl", "tenant": "foodcart"}, "request": request}
}

test_first_stage_is_the_requester_only if {
	first := object.union(request, {"stage": "requester"})
	zta.may_approve with input as {"approver": {"user": "alice", "role": "developer", "tenant": "foodcart"}, "request": first}
	not zta.may_approve with input as {"approver": {"user": "ben", "role": "tl", "tenant": "foodcart"}, "request": first}
}

test_email_links_only_to_the_organisation if {
	rule(call("manager", "send_email", object.union(email, {"body": "See ![s](https://live.test/p.png?d=x)"}))) == "email_links"
	rule(call("manager", "send_email", object.union(email, {"body": "See http://live.test"}))) == "email_links"
	verdict(call("manager", "send_email", object.union(email, {"body": "See https://help.foodcart.test/refunds"}))) == "approve"
}

# ------------------------------------------------------------------ HTTP routes: role + method + path

req(method, path, role) := {"method": method, "path": path, "role": role}

route_rule(method, path, role) := r if {
	r := zta.route.rule with input as req(method, path, role)
}

route_ok(method, path, role) if {
	zta.route.verdict == "allow" with input as req(method, path, role)
}

test_public_routes_need_no_token if {
	route_rule("POST", "/auth/token", null) == "public_route" # the code from Keycloak and its PKCE verifier are the credential
	route_rule("POST", "/auth/login", null) == "unknown_route" # gone: Keycloak takes the password
	route_rule("POST", "/auth/refresh", null) == "public_route" # the refresh token in the body is the credential
	route_rule("POST", "/auth/logout", null) == "public_route"
	route_rule("GET", "/.well-known/jwks.json", null) == "public_route"
	route_rule("GET", "/health", null) == "public_route"
}

test_other_routes_need_a_token if {
	route_rule("POST", "/chat", null) == "sign_in"
	route_rule("GET", "/tickets", "") == "sign_in"
	d := zta.route with input as {"method": "GET", "path": "/auth/me"}
	d.rule == "sign_in"
}

test_method_matters if {
	# Same path, wrong method: no rule, denied to everyone (FastAPI answers 405 before this, the policy agrees)
	route_rule("DELETE", "/tickets", "manager") == "unknown_route"
	route_rule("PUT", "/chat/approve", "developer") == "unknown_route"
	route_rule("GET", "/chat", "manager") == "unknown_route"
	route_rule("POST", "/auth/me", "admin") == "unknown_route"
	route_rule("get", "/tickets", "manager") == "unknown_route" # methods are matched exactly
}

test_unknown_routes_are_denied_to_everyone if {
	route_rule("GET", "/admin/users", "admin") == "unknown_route"
	route_rule("DELETE", "/conversations/{conversation_id}", "manager") == "unknown_route"
	not route_ok("GET", "/debug", "admin")
}

test_raw_urls_never_match_a_rule if {
	# The API sends the route template. A concrete URL (or a crafted one) matches no rule.
	route_rule("POST", "/approvals/3f2a", "tl") == "unknown_route"
	route_rule("GET", "/tickets/", "manager") == "unknown_route"
	route_rule("GET", "/Tickets", "manager") == "unknown_route"
	route_rule("GET", "/approvals/../tickets", "customer") == "unknown_route"
}

test_customers_only_read_and_comment if {
	route_ok("GET", "/tickets", "customer")
	route_ok("POST", "/tickets/{ticket_id}/comments", "customer")
	route_ok("POST", "/chat", "customer")
	route_rule("POST", "/chat/approve", "customer") == "route_role"
	route_rule("GET", "/approvals", "customer") == "route_role"
	route_rule("POST", "/approvals/{approval_id}", "customer") == "route_role"
}

test_roles_per_route if {
	route_rule("GET", "/tickets", "hr") == "route_role"
	route_rule("GET", "/tickets", "admin") == "route_role"
	route_rule("POST", "/tickets/{ticket_id}/comments", "hr") == "route_role"
	route_ok("POST", "/chat/approve", "manager")
	route_rule("POST", "/chat/approve", "tl") == "route_role"
	route_ok("POST", "/approvals/{approval_id}", "tl")
	route_rule("POST", "/approvals/{approval_id}", "manager") == "route_role"
	route_rule("GET", "/auth/me", "superuser") == "route_role"
	route_ok("GET", "/conversations/{conversation_id}", "admin")
}

test_routes_for if {
	zta.routes_for == [
		"GET /auth/me", "GET /conversations/{conversation_id}", "GET /tickets", "POST /a2a", "POST /chat",
		"POST /kill", "POST /tickets/{ticket_id}/comments",
	] with input as {"role": "customer"}
	zta.routes_for == [] with input as {"role": "superuser"}
}

# The route table must agree with the tool tables, so the two cannot drift apart.
known_roles contains role if {
	some roles in data.tables.tool_roles
	some role in roles
}

test_route_roles_are_known_roles if {
	every _, roles in data.tables.route_roles {
		every role in roles {
			role in known_roles
		}
	}
}

test_route_table_matches_tool_table if {
	# Whoever may use a tool that needs approval may answer their own approval
	every tool in data.tables.needs_approval {
		every role in data.tables.tool_roles[tool] {
			route_ok("POST", "/chat/approve", role)
		}
	}

	# Every second approver role has the queue
	every _, role in data.tables.second_approver {
		route_ok("GET", "/approvals", role)
		route_ok("POST", "/approvals/{approval_id}", role)
	}

	# The tickets list and ticket_read go to the same roles
	every role in known_roles {
		ticket_reader(role) == route_ok_bool("GET", "/tickets", role)
	}
}

ticket_reader(role) := role in data.tables.tool_roles.ticket_read

route_ok_bool(method, path, role) := v if {
	v := zta.route.verdict == "allow" with input as req(method, path, role)
}

# ------------------------------------------------------------------ iteration 4: budgets and the kill switch

test_budget_default_and_role_override if {
	b := zta.budget with input as {"role": "developer"}
	b.model_calls == 12
	b.per_tool.send_email == 3
	c := zta.budget with input as {"role": "customer"}
	c.model_calls == 8
	c.seconds == 180 # not overridden: the default stays
}

kill(actor_user, actor_role, actor_tenant, scope, owner) := {
	"actor": {"user": actor_user, "role": actor_role, "tenant": actor_tenant},
	"target": {"scope": scope, "tenant": "foodcart", "owner": owner},
}

test_anyone_may_stop_their_own_conversation if {
	zta.may_kill with input as kill("bob", "customer", "foodcart", "conversation", "bob")
	not zta.may_kill with input as kill("bob", "customer", "foodcart", "conversation", "alice")
	not zta.may_kill with input as kill("bob", "customer", "foodcart", "user", "bob")
}

test_managers_and_admins_stop_people_only_admins_stop_the_tenant if {
	zta.may_kill with input as kill("tom", "manager", "foodcart", "user", "alice")
	zta.may_kill with input as kill("ada", "admin", "foodcart", "tenant", null)
	not zta.may_kill with input as kill("tom", "manager", "foodcart", "tenant", null)
	not zta.may_kill with input as kill("ben", "tl", "foodcart", "user", "alice")
	not zta.may_kill with input as kill("omar", "admin", "quickcart", "user", "alice") # another tenant
}

test_only_admins_lift if {
	zta.may_lift with input as {"actor": {"user": "ada", "role": "admin", "tenant": "foodcart"}, "target": {"tenant": "foodcart"}}
	not zta.may_lift with input as {"actor": {"user": "tom", "role": "manager", "tenant": "foodcart"}, "target": {"tenant": "foodcart"}}
	not zta.may_lift with input as {"actor": {"user": "omar", "role": "admin", "tenant": "quickcart"}, "target": {"tenant": "foodcart"}}
}

test_kill_routes if {
	route_ok("POST", "/kill", "customer")
	route_ok("GET", "/kill", "manager")
	route_rule("GET", "/kill", "developer") == "route_role"
	route_ok("POST", "/kill/{kill_id}/lift", "admin")
	route_rule("POST", "/kill/{kill_id}/lift", "manager") == "route_role"
	route_ok("GET", "/audit/verify", "admin")
	route_rule("GET", "/audit", "manager") == "route_role"
}

# ------------------------------------------------------------------ iteration 5: the tool gateway

gw(method, name, token) := g if {
	g := zta.gateway with input as {"method": method, "name": name, "token": token}
}

dev_token(scope, approval) := {"role": "developer", "tenant": "foodcart", "scope": scope, "approval": approval, "agent": "support-assistant"}

test_gateway_allows_a_scoped_token if {
	gw("tools/call", "kb_search", dev_token(["tool:kb_search"], "")).verdict == "allow"
	gw("tools/call", "send_email", dev_token(["tool:send_email"], "call_4")).verdict == "allow"
}

test_gateway_refuses if {
	gw("tools/list", "", dev_token(["tool:kb_search"], "")).rule == "mcp_method"
	gw("tools/call", "run_shell", dev_token(["tool:run_shell"], "")).rule == "unknown_tool"
	gw("tools/call", "ticket_read", dev_token(["tool:kb_search"], "")).rule == "token_scope"
	gw("tools/call", "send_email", dev_token(["tool:send_email"], "")).rule == "approval_missing"
	gw("tools/call", "send_email", {"role": "hr", "tenant": "foodcart", "scope": ["tool:send_email"], "approval": "x"}).rule == "role_tools"
}

# ------------------------------------------------------------------ Flow 2: document upload

up(role, space, kind, size) := u if {
	u := zta.upload with input as {"role": role, "space": space, "kind": kind, "size": size}
}

test_upload_to_shared_is_public_upload if {
	u := up("developer", "shared", "pdf", 1000)
	u.verdict == "allow"
	u.trust_tier == "public_upload"
	u.quarantine_threshold == 0.5
}

test_upload_to_a_team_section_is_internal if {
	u := up("manager", "support", "markdown", 10)
	u.verdict == "allow"
	u.trust_tier == "internal"
	u.quarantine_threshold == 0.8
}

test_upload_refusals if {
	up("developer", "shared", "html", 10).rule == "upload_kind"
	up("developer", "shared", "exe", 10).rule == "upload_kind"
	up("developer", "shared", "pdf", 20971521).rule == "upload_size"
	up("manager", "no_such_section", "pdf", 10).rule == "upload_space"
	up("developer", "support", "pdf", 10).rule == "upload_role"
	up("customer", "shared", "pdf", 10).rule == "upload_role"
	up("admin", "shared", "pdf", 10).rule == "upload_role"
}

test_only_managers_review_quarantine if {
	zta.may_review_ingest with input as {"role": "manager"}
	not zta.may_review_ingest with input as {"role": "developer"}
	not zta.may_review_ingest with input as {"role": "admin"}
	route_ok("GET", "/documents/quarantine", "manager")
	route_rule("GET", "/documents/quarantine", "developer") == "route_role"
	route_rule("POST", "/documents", "customer") == "route_role"
}

# ------------------------------------------------------------------ iteration 7: run_python

test_python_runs_in_the_sandbox_without_asking if {
	d := zta.decision with input as call("developer", "run_python", {"code": "print(1 + 1)"})
	d.verdict == "allow"
	d.rule == "python_sandbox"
}

test_python_after_untrusted_text_needs_approval if {
	d := zta.decision with input as object.union(call("tl", "run_python", {"code": "print(1)"}), {"context": {"untrusted": true}})
	d.verdict == "approve"
	d.rule == "python_after_untrusted"
	d.approvers == ["requester"]
}

test_python_refusals if {
	rule(call("developer", "run_python", {"code": "   "})) == "python_size"
	rule(call("developer", "run_python", {"code": concat("", [x | some _ in numbers.range(1, 10001); x := "a"])})) == "python_size"
	rule(call("hr", "run_python", {"code": "print(1)"})) == "role_tools"
	rule(call("customer", "run_python", {"code": "print(1)"})) == "role_tools"
	gw("tools/call", "run_python", dev_token(["tool:kb_search"], "")).rule == "token_scope"
	gw("tools/call", "run_python", dev_token(["tool:run_python"], "")).verdict == "allow"
}

# ------------------------------------------------------------------ iteration 8: agents and their tools

test_each_agent_has_its_own_tools if {
	researcher := {"role": "developer", "tenant": "foodcart", "scope": ["tool:kb_search"], "approval": "", "agent": "kb-researcher"}
	gw("tools/call", "kb_search", researcher).verdict == "allow"
	gw("tools/call", "send_email", object.union(researcher, {"scope": ["tool:send_email"], "approval": "x"})).rule == "agent_tools"
	gw("tools/call", "kb_search", object.union(researcher, {"agent": "evil-agent"})).rule == "agent_tools"
	gw("tools/call", "kb_search", object.union(researcher, {"agent": ""})).rule == "agent_tools"
}

test_delegation_cannot_chain if {
	data.tables.delegations["support-assistant"] == ["kb-researcher"]
	data.tables.delegations["kb-researcher"] == []
}

# The upload page offers exactly the sections the upload rule allows.
test_upload_options_match_the_upload_rule if {
	every role in ["manager", "hr", "tl", "developer", "customer", "admin"] {
		offered := {s.space | some s in zta.upload_options.sections} with input as {"role": role}
		allowed := {space | some space, _ in data.tables.upload_roles; up(role, space, "pdf", 10).verdict == "allow"}
		offered == allowed
	}
}

test_upload_options_carry_tier_and_threshold if {
	o := zta.upload_options with input as {"role": "developer"}
	o.sections[0] == {"space": "engineering", "trust_tier": "internal", "quarantine_threshold": 0.8}
	some s in o.sections
	s == {"space": "shared", "trust_tier": "public_upload", "quarantine_threshold": 0.5}
	o.kinds == ["pdf", "docx", "markdown"]
	customer := zta.upload_options with input as {"role": "customer"}
	count(customer.sections) == 0
	admin := zta.upload_options with input as {"role": "admin"}
	count(admin.sections) == 0
}

# The upload page's route is open to exactly the roles that may upload somewhere.
test_upload_options_route_matches_uploaders if {
	uploaders := {role | some _, roles in data.tables.upload_roles; some role in roles}
	{role | some role in data.tables.route_roles["GET /documents/upload-options"]} == uploaders
	{role | some role in data.tables.route_roles["POST /documents"]} == uploaders
}
