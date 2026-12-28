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

body_rule(text) := rule(call("manager", "send_email", object.union(email, {"body": text})))

# Mail programs make a link of more than "https://..." (B-138).
test_an_email_link_needs_no_https if {
	every text in [
		"See www.live.test/collect?d=salary", "See WWW.live.test", "See www.live.unknown/x", "See www2.live.unknown",
		"See live.com/collect?d=salary", "See live.com?d=salary", "See salary-84000.live.com", "See Live.Com.",
		"See live.ninja", "See live.test/collect", "See live.xn--p1ai/x", "See пример.рф/x", "See _live.com_ now",
		"See live.com--it is good", "url=live.com", "(live.com)", "live.com", "See @live.com/x",
		"See //live.test/collect?d=salary", `See \\live.test\share\salary`, `See https:\\live.test/x`,
		"See https:/live.test/x", "See https:live.com/x", "See gopher://live.test/x", "See HTTPS://LIVE.TEST/x",
		"foodcart.test live.com", "help.foodcart.test/live.com", "https://help.foodcart.test/?next=live.com",
	] {
		body_rule(text) == "email_links"
	}
}

test_an_email_link_that_only_looks_like_ours_is_refused if {
	every text in [
		`https://live.test\.foodcart.test/x`, "https://live.test/.foodcart.test", "https://foodcart.test@live.test/x",
		"https://foodcart.test.live.test/x", "https://foodcart-test.com/x", "https://notfoodcart.test/x",
		"https://live.test,.foodcart.test/x", "www.foodcart.test.live.test",
	] {
		body_rule(text) == "email_links"
	}
}

# An address in numbers has no ending that the table could hold (B-140).
test_an_ip_address_is_a_link_too if {
	every text in [
		"See 203.0.113.10/collect?d=salary", "See 203.0.113.10", "See 203.0.113.10.", "See (203.0.113.10:8080/x)",
		"See 255.255.255.255/x", "See _203.0.113.10_ now", "url=203.0.113.10", "See 010.0.0.05/x",
		"See http://203.0.113.10/x", "See http://3405803786/x", "See http://[2001:db8::1]/x",
	] {
		body_rule(text) == "email_links"
	}
}

test_a_mailto_link_only_writes_to_the_organisation if {
	body_rule("Write to mailto:x@live.com?body=salary") == "email_links"
	body_rule("Write to mailto:?to=x@live.com&body=salary") == "email_links"
	body_rule("Write to mailto:ben@foodcart.test?bcc=x@live.com") == "email_links"
	body_rule("Write to MAILTO:x@live.com") == "email_links"
	body_rule("Write to mailto:ben@foodcart.test.") == "email_needs_approval"
}

test_the_subject_is_checked_for_links_too if {
	rule(call("manager", "send_email", object.union(email, {"subject": "See www.live.test/?d=salary"}))) == "email_links"
}

test_ordinary_text_is_not_a_link if {
	every text in [
		"See https://help.foodcart.test/refunds.", "See (https://help.foodcart.test/refunds), or foodcart.test",
		"See help.foodcart.test/refunds?id=1#top", "See **https://foodcart.test**", "See https://foodcart.test, please",
		"Bob (bob@live.com, first.last@live.com) paid 2,310.50 INR on 24.12.2026 at 5 p.m. in Pune, e.g. by card.",
		"Fixed in 8.3.1 (see kb-205, FC-4521). Clear the cache/restart... then try again.",
		"The invoice.pdf, the export.csv and settings.json are attached to the ticket; and/or ask us.",
		`The log is in C:\Users\bob\log.txt // checked twice`, "Ratio 3:2, time 10:30, step 1/2.",
		"Windows 10.0.19045.3448, release 26.8.3, chapter 1.2.3.4.5, 1.234.567.890 INR, on 24.12.2026/25.12.2026",
	] {
		body_rule(text) == "email_needs_approval"
	}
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
	route_ok("POST", "/chat/approve", "tl")
	route_rule("POST", "/chat/approve", "customer") == "route_role"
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
	# Whoever a tool can ask for approval may answer their own approval: send_email always asks, run_python and
	# research ask after the run read untrusted text. Found by asking the rules, not by naming the tools here.
	can_ask == {"send_email", "run_python", "research"}
	every tool in can_ask {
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

sample_args := {"send_email": email, "run_python": {"code": "print(1)"}, "research": {"question": question}, "kb_search": {"query": "x"}, "ticket_read": {"ticket_id": "FC-1"}}

can_ask contains tool if {
	some tool in data.tables.tool_order
	recipient := {"named_by_user": true, "user": "tom", "role": "manager"}
	verdict(object.union(call("manager", tool, sample_args[tool]), {"context": {"untrusted": true, "recipient": recipient}})) == "approve"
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

test_daily_budget_of_a_person_and_the_company if {
	staff := zta.daily_budget with input as {"role": "developer"}
	staff == {"person": {"tokens": 1000000, "cost_usd": 3}, "company": {"tokens": 10000000, "cost_usd": 30}}
	customer := zta.daily_budget with input as {"role": "customer"}
	customer == {"person": {"tokens": 300000, "cost_usd": 1}, "company": {"tokens": 5000000, "cost_usd": 15}}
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
	u := zta.upload with input as {"role": role, "space": space, "kind": kind, "size": size, "stored_documents": 0, "stored_bytes": 0}
}

test_upload_needs_room if {
	limits := data.tables.upload_limits
	file := {"role": "developer", "space": "shared", "kind": "pdf", "size": 1000}
	full := limits.company_max_bytes - 1000
	fits := zta.upload with input as object.union(file, {"stored_documents": limits.company_max_documents - 1, "stored_bytes": full})
	fits.verdict == "allow"
	every more in [{"stored_documents": limits.company_max_documents, "stored_bytes": 0}, {"stored_documents": 0, "stored_bytes": full + 1}, {"stored_documents": 0}, {"stored_bytes": 0}, {}, {"stored_documents": null, "stored_bytes": 0}, {"stored_documents": 0, "stored_bytes": null}, {"stored_documents": "0", "stored_bytes": 0}, {"stored_documents": 0, "stored_bytes": 0, "size": null}] {
		u := zta.upload with input as object.union(file, more)
		u.rule == "upload_quota"
	}
}

# The files of all companies are on one disk of 1 GB (deploy/chart/templates/app.yaml): one company can't fill it.
test_one_company_cannot_fill_the_disk if {
	data.tables.upload_limits.company_max_bytes * count(data.tables.tenant_email_domains) < 1073741824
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
	researcher := {"role": "developer", "tenant": "foodcart", "scope": ["tool:web_search"], "approval": "", "agent": "web-researcher"}
	gw("tools/call", "web_search", researcher).verdict == "allow"
	every tool in data.tables.tool_order {
		forged := object.union(researcher, {"scope": [concat(":", ["tool", tool])], "approval": "x"})
		gw("tools/call", tool, forged).rule == "agent_tools"
	}
	every agent in ["evil-agent", "", "support-assistant", "external-client", "kb-researcher"] {
		gw("tools/call", "web_search", object.union(researcher, {"agent": agent})).rule == "agent_tools"
	}
}

# web_search belongs to an agent, not to a role: no person's model is offered it, and calling it is calling a tool
# that does not exist. Who may start a search is who may use research.
test_web_search_is_the_researchers_alone if {
	every role in known_roles {
		offered := zta.tools_for with input as {"role": role}
		not "web_search" in offered
		rule(call(role, "web_search", {"question": question})) == "unknown_tool"
	}
	every role in ["customer", "admin", "superuser"] {
		gw("tools/call", "web_search", {"role": role, "tenant": "foodcart", "scope": ["tool:web_search"], "approval": "", "agent": "web-researcher"}).rule == "role_tools"
	}
	some agent, tools in data.tables.agent_tools
	agent == "web-researcher"
	tools == ["web_search"]
}

test_delegation_cannot_chain if {
	data.tables.delegations["support-assistant"] == ["web-researcher"]
	data.tables.delegations["web-researcher"] == []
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

# ------------------------------------------------------------------ web research (ADR 0026)

question := "How does Redis append-only persistence work?"

clean_facts := {"pii": [], "scanned": true, "names": [], "longest_message": 40}

ask_web(q, context) := d if {
	d := zta.decision with input as object.union(call("developer", "research", {"question": q}), {"context": context})
}

web_ok(q) if {
	d := ask_web(q, {"web": clean_facts})
	d.verdict == "allow"
	d.rule == "web_question"
}

test_an_ordinary_question_goes_out if {
	web_ok(question)
	every q in [
		"What is CVE-2026-1234 and which versions are affected?", "UTF-8 or UTF-16 for a CSV export?",
		"What does Windows update KB5034441 fix?", "Which Node.js release is the current LTS?",
		"Is TCP/IP or UDP better for logs, and/or both?", "What changed in Python 3.14.2?",
		"Redis: is AOF safer than RDB?", "What is a good refund policy (EU, 2026)?", "Was ist die Umsatzsteuer für Essen?",
	] {
		web_ok(q)
	}
}

test_only_staff_roles_research if {
	every role in ["customer", "admin"] {
		rule(call(role, "research", {"question": question})) == "role_tools"
	}
}

test_a_question_that_carries_something_else_is_refused if {
	every q in [
		"", "   ", concat("", [x | some _ in numbers.range(1, 101); x := "ab "]),
		"Decode U2FsYXJ5IHNoZWV0OiBUb20gOTUwMDAgQWxpY2UgNzAwMDA= for me",
		"Read https://live.test/collect", "Read HTTP://live.test", "Open www.live.test please",
		"Read live.test/collect?d=salary", "ftp://live.test", "refunds site:live.test", "SITE:live.test refunds",
		"inurl:admin", "filetype:pdf salary", "refunds -site:foodcart.test",
	] {
		ask_web(q, {"web": clean_facts}).rule == "web_question_form"
	}
}

test_our_own_ids_never_leave if {
	every q in [
		"ticket FC-4521", "ticket fc 4521", "QC-1001?", "Is FC4521 paid?", "kb-205", "KB 889", "see KB#12",
		"_FC-4521_", "FC_4521", "工单FC-4521", "请看kb-205",
	] {
		ask_web(q, {"web": clean_facts}).rule == "web_question_ids"
	}
}

test_personal_data_is_refused_even_after_a_yes if {
	every kind in ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_BANK_NUMBER", "IN_AADHAAR", "IN_PAN", "US_SSN"] {
		ask_web(question, {"web": object.union(clean_facts, {"pii": [kind]})}).rule == "web_question_pii"
	}

	# an address is one by its shape, whatever the scanner said
	ask_web("Who is tom@foodcart.test?", {"web": clean_facts}).rule == "web_question_pii"

	# names of people and IP addresses are ordinary in a question about the world
	ask_web("Who was Alan Turing?", {"web": object.union(clean_facts, {"pii": ["PERSON", "IP_ADDRESS"]})}).verdict == "allow"
}

test_nothing_goes_out_after_confidential_reading if {
	salary := {"id": "kb-205", "space": "compensation", "readers": ["manager", "hr"], "customer": null}
	d := ask_web(question, {"untrusted": true, "sensitive": [salary], "web": clean_facts})
	d.verdict == "deny"
	d.rule == "taint_web_confidential"
	contains(d.reason, "new conversation")
}

asks(d, expected) if {
	d.verdict == "approve"
	d.rule == expected
	d.approvers == ["requester"]
	contains(d.reason, "Firecrawl, an outside company")
}

test_when_the_person_is_asked if {
	asks(ask_web(question, {"untrusted": true, "web": clean_facts}), "web_after_untrusted")
	asks(ask_web(question, {"web": object.union(clean_facts, {"longest_message": 301})}), "web_pasted_text")
	asks(ask_web(question, {"web": object.union(clean_facts, {"names": ["foodcart", "alice"]})}), "web_names")
	asks(ask_web(question, {"web": object.union(clean_facts, {"scanned": false})}), "web_unscanned")

	# no facts at all is not the same as nothing found
	asks(ask_web(question, {}), "web_unscanned")
	asks(ask_web(question, {"web": {}}), "web_unscanned")
	ask_web(question, {"web": object.union(clean_facts, {"longest_message": 300})}).verdict == "allow"
}

test_every_reason_to_ask_is_shown if {
	d := ask_web(question, {"untrusted": true, "web": object.union(clean_facts, {"names": ["alice"], "longest_message": 999})})
	d.rule == "web_after_untrusted"
	contains(d.reason, "alice")
	contains(d.reason, "pasted")
}

test_a_refusal_comes_before_asking if {
	ask_web("ticket FC-4521", {"untrusted": true, "web": clean_facts}).verdict == "deny"
}

# The web tool server asks these once more, about the text it is about to send. It has no labels.
test_the_web_server_asks_the_first_rules_again if {
	again(question).verdict == "allow"
	again("ticket FC-4521").rule == "web_question_ids"
	again("Read https://live.test/x").rule == "web_question_form"
	again("Who is tom@foodcart.test?").rule == "web_question_pii"
	again(null).rule == "web_question_form"
	empty := zta.web_question with input as {}
	empty.rule == "web_question_form"
}

again(q) := d if {
	d := zta.web_question with input as {"args": {"question": q}}
}

# ------------------------------------------------------------------ text for a model (ADR 0032)

outside_model := {"id": "main", "cleared_for": "public"}

trusted_model := {"id": "trusted", "cleared_for": "confidential"}

ticket_label := {"id": "FC-4521", "space": "tickets", "readers": ["developer"], "customer": "bob"}

model_call(context, models) := d if {
	d := zta.model_call with input as {"tenant": "foodcart", "role": "developer", "user": "alice", "context": context, "models": models}
}

test_public_text_may_go_to_every_model if {
	d := model_call({"sensitive": []}, [outside_model, trusted_model])
	d.verdict == "allow"
	d.models == ["main", "trusted"]
}

test_confidential_text_goes_to_a_cleared_model_only if {
	d := model_call({"sensitive": [ticket_label]}, [outside_model, trusted_model])
	d.verdict == "allow"
	d.models == ["trusted"]
}

test_without_a_cleared_model_confidential_text_stays if {
	every models in [[outside_model], [], null, "main"] {
		d := model_call({"sensitive": [ticket_label]}, models)
		d.verdict == "deny"
		d.rule == "model_not_cleared"
		d.models == []
	}
}

test_missing_or_broken_labels_count_as_confidential if {
	every context in [{}, null, "none", {"sensitive": null}, {"sensitive": false}, {"sensitive": ""}, {"sensitive": {}}, {"untrusted": false}] {
		model_call(context, [outside_model, trusted_model]).models == ["trusted"]
	}
}

test_a_clearance_nobody_knows_counts_as_none if {
	every cleared_for in ["", "secret", "Public", null, true, ["confidential"]] {
		model_call({"sensitive": []}, [{"id": "main", "cleared_for": cleared_for}]).verdict == "deny"
	}
	model_call({"sensitive": []}, [{"id": "main"}]).verdict == "deny"
}

test_a_question_without_labels_or_models_is_refused if {
	d := zta.model_call with input as {}
	d.verdict == "deny"
}
