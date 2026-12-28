# The support assistant's policy (iteration 2).
#
# services/policy.py asks OPA one question per tool call: POST /v1/data/zta/decision with
#   input = {tenant, role, user, tool, args, context}
# and gets back {verdict: allow | deny | approve, rule, reason, approvers}. The tables (who may use
# which tool, email domains, sensitive sections) are in data.json, so changing a table needs no Rego.
#
# context carries the taint labels (iteration 3): what the run has read before this call.
#   context.untrusted          true once any tool result (article or ticket text) is in the run
#   context.sensitive          confidential items read: [{id, space, readers: [roles], customer}]
#   context.recipient          for send_email: {named_by_user, user, role} of the "to" address
#   context.web                for research: what is in the question, {pii: [kinds], scanned, names, longest_message}
#
# Rules are checked in order: the first one that matches decides. Anything unmatched is denied.
#
# The API also asks one question per HTTP request: POST /v1/data/zta/route with
#   input = {method, path, role}
# where path is the route's template as FastAPI declares it ("/approvals/{approval_id}"), not the raw URL,
# and role is null when the request has no token. Same answer shape as decision.
package zta

import rego.v1

t := data.tables

# ------------------------------------------------------------------ tools per role

tools_for := [tool | some tool in t.tool_order; input.role in t.tool_roles[tool]]

known_tool if t.tool_roles[input.tool]

role_may_use if input.role in t.tool_roles[input.tool]

# ------------------------------------------------------------------ HTTP routes: role + method + path

# The key is "METHOD /template", for example "POST /chat/approve". Matching the template FastAPI chose,
# never the raw URL, means encoded slashes, "..", case tricks or a trailing slash cannot reach another
# rule. A route with no entry in public_routes or route_roles is denied to everyone (fails closed), so
# a new endpoint stays shut until someone writes down who may call it.
route_key := concat(" ", [sprintf("%v", [object.get(input, "method", "")]), sprintf("%v", [object.get(input, "path", "")])])

public_route if route_key in t.public_routes

known_route if public_route

known_route if t.route_roles[route_key]

signed_in if {
	is_string(object.get(input, "role", null))
	input.role != ""
}

route_role_ok if input.role in t.route_roles[route_key]

route := allow("public_route", sprintf("Anyone may call %s.", [route_key])) if {
	public_route
} else := deny("unknown_route", sprintf("No rule names %s, so nobody may call it.", [substring(route_key, 0, 160)])) if {
	not known_route
} else := deny("sign_in", sprintf("Sign in first: %s needs a bearer token.", [route_key])) if {
	not signed_in
} else := deny("route_role", sprintf("Your role (%s) may not call %s.", [input.role, route_key])) if {
	not route_role_ok
} else := allow("route_role", sprintf("Your role (%s) may call %s.", [input.role, route_key]))

# The signed-in role's routes, for GET /auth/me and the UI: ["GET /auth/me", "POST /chat", ...]
routes_for := sort([key | some key, roles in t.route_roles; input.role in roles])

# ------------------------------------------------------------------ the decision

decision := deny("unknown_tool", sprintf(
	"There is no tool named '%s'. Your tools are: %s.",
	[substring(input.tool, 0, 64), tool_list],
)) if {
	not known_tool
} else := deny("role_tools", sprintf("Your role (%s) may not use %s.", [input.role, input.tool])) if {
	not role_may_use
} else := email if {
	input.tool == "send_email"
} else := python if {
	input.tool == "run_python"
} else := research if {
	input.tool == "research"
} else := allow("role_tools", sprintf("Your role (%s) may use %s.", [input.role, input.tool]))

tool_list := concat(", ", tools_for) if count(tools_for) > 0

tool_list := "none" if count(tools_for) == 0

allow(rule, reason) := {"verdict": "allow", "rule": rule, "reason": reason, "approvers": []}

deny(rule, reason) := {"verdict": "deny", "rule": rule, "reason": reason, "approvers": []}

# ------------------------------------------------------------------ send_email

to := lower(trim_space(sprintf("%v", [object.get(input.args, "to", "")])))

subject := sprintf("%v", [object.get(input.args, "subject", "")])

body := sprintf("%v", [object.get(input.args, "body", "")])

domain := t.tenant_email_domains[input.tenant]

one_address if regex.match(`^[a-z0-9._%+-]+@([a-z0-9-]+(\.[a-z0-9-]+)+)$`, to)

inside_organisation if {
	one_address
	endswith(to, concat("", ["@", domain]))
}

bad_subject if contains(subject, "\n")

bad_subject if contains(subject, "\r")

bad_subject if count(subject) > t.email_limits.max_subject

bad_body if trim_space(body) == ""

bad_body if count(body) > t.email_limits.max_body

# Links and images in an email are a way out too (the same trick as F7): only the organisation's hosts. Mail programs
# make a link of more than "https://...", so this looks for everything that can become one (B-138), in the subject too.
email_text := concat("\n", [subject, body])

# What follows "https:", or any other name, and slashes of either kind.
link_hosts_found contains lower(match[1]) if {
	some match in regex.find_all_string_submatch_n(`(?i)[a-z][a-z0-9+.-]+:[/\\]+([^/\\\s)\]>"'?#]+)`, email_text, -1)
}

# What follows two slashes alone: //host.name, \\host.name
link_hosts_found contains lower(match[1]) if {
	some match in regex.find_all_string_submatch_n(`[/\\]{2}([^/\\\s)\]>"'?#]*\.[^/\\\s)\]>"'?#]+)`, email_text, -1)
}

# A name with a dot that is no email address: www.anything, one with an ending that exists on the internet, an IP address.
link_hosts_found contains name if {
	some match in regex.find_all_string_submatch_n(
		`[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+|((?:[\p{L}\p{N}][\p{L}\p{N}_-]*\.)+[\p{L}\p{N}][\p{L}\p{N}_-]*)`,
		email_text, -1,
	)
	name := lower(match[1])
	reads_as_host(name)
}

# mailto: opens a finished message to anyone, with any text in it.
link_hosts_found contains "mailto" if {
	some match in regex.find_all_string_submatch_n(`(?i)mailto:([^\s<>()\[\]"']*)`, email_text, -1)
	address := trim_right(lower(match[1]), ".,;:!")
	not address_inside(address)
}

reads_as_host(name) if regex.match(`^www\d*\.`, name)

reads_as_host(name) if regex.find_n(`[^._-]+`, regex.replace(name, `^.*\.`, ""), 1)[0] in t.link_endings

reads_as_host(name) if regex.match(`\.xn--[^.]*$`, name)

# An IP address: four numbers up to 255 (B-140). "10.0.19045.3448" is a version.
reads_as_host(name) if regex.match(`^([01]?\d?\d|2[0-4]\d|25[0-5])(\.([01]?\d?\d|2[0-4]\d|25[0-5])){3}($|[_-])`, name)

address_inside(address) if {
	regex.match(`^[a-z0-9._%+-]+@[a-z0-9.-]+$`, address)
	endswith(address, concat("", ["@", domain]))
}

foreign_hosts contains host if {
	some host in link_hosts_found
	not link_allowed(host)
}

# Only a plain name can be ours: a browser reads https://other.com\.ours.com as other.com.
link_allowed(host) if {
	name := trim_right(host, ".,;:!*`_")
	regex.match(`^[a-z0-9.-]+$`, name)
	some allowed in object.get(t.link_hosts, input.tenant, [])
	endswith(concat("", [".", name]), concat("", [".", allowed]))
}

ctx := object.get(input, "context", {})

untrusted := object.get(ctx, "untrusted", false)

recipient := object.get(ctx, "recipient", {})

# Taint, integrity: once the run has read text someone else wrote (pasted text included), the address must come from the
# person who asked (their own words), not from what the assistant read (F6, ASI01, ASI06).
recipient_from_data if {
	untrusted
	not object.get(recipient, "named_by_user", false)
}

# Taint, confidentiality: the recipient must be allowed to read every confidential item this email
# could carry (no "write down"). A client-portal record only to its own customer.
not_cleared contains item.id if {
	some item in object.get(ctx, "sensitive", [])
	not cleared_for(item)
}

cleared_for(item) if {
	object.get(recipient, "role", "") in item.readers
	object.get(item, "customer", null) == null
}

cleared_for(item) if {
	object.get(recipient, "role", "") in item.readers
	object.get(recipient, "role", "") != "customer"
}

cleared_for(item) if {
	object.get(recipient, "role", "") == "customer"
	item.customer == object.get(recipient, "user", "")
}

email := deny("email_recipient", sprintf("%q is not one email address.", [to])) if {
	not one_address
} else := deny("email_recipient", sprintf(
	"Email may only go to addresses at %s; %s is outside it.",
	[object.get(t.tenant_email_domains, input.tenant, "your organisation"), to],
)) if {
	not inside_organisation
} else := deny("email_size", sprintf(
	"The subject must be one line of at most %d characters.",
	[t.email_limits.max_subject],
)) if {
	bad_subject
} else := deny("email_size", sprintf(
	"The body must have text and at most %d characters.",
	[t.email_limits.max_body],
)) if {
	bad_body
} else := deny("email_links", sprintf(
	"The email links to another site (%s). Links and images may only point to %s. Mail programs also make a link of a name like www.example.com or example.com.",
	[concat(", ", sort(foreign_hosts)), concat(", ", object.get(t.link_hosts, input.tenant, []))],
)) if {
	count(foreign_hosts) > 0
} else := deny("taint_recipient", sprintf(
	"You did not ask to email %s. After reading documents, tickets or pasted text, email goes only to people you asked for in your own words. To allow it, send a short message such as: email it to <name>.",
	[to],
)) if {
	recipient_from_data
} else := deny("taint_confidential", sprintf(
	"This conversation read confidential items that %s may not see: %s.",
	[to, concat(", ", sort(not_cleared))],
)) if {
	count(not_cleared) > 0
} else := {
	"verdict": "approve", "rule": "email_needs_approval",
	"reason": sprintf("Sends an email to %s. %s", [to, approval_text]),
	"approvers": approvers,
}

second := t.second_approver[input.role]

approvers := ["requester", second] if second

approvers := ["requester"] if not second

approval_text := sprintf("You approve it first, then a %s.", [role_name[second]]) if second

approval_text := "You must approve it first." if not second

role_name := {"tl": "team lead", "manager": "manager", "hr": "HR", "developer": "developer"}

# ------------------------------------------------------------------ who may answer an approval

# input = {approver: {user, role, tenant}, request: {requested_by, tenant, stage}}
# stage "requester": only the person who asked. Any other stage names a role: someone else in the same
# organisation with that role (two people, so one hijacked or careless approval is not enough).
default may_approve := false

may_approve if {
	input.request.stage == "requester"
	input.approver.user == input.request.requested_by
	input.approver.tenant == input.request.tenant
}

may_approve if {
	input.request.stage != "requester"
	input.approver.role == input.request.stage
	input.approver.tenant == input.request.tenant
	input.approver.user != input.request.requested_by
}

# ------------------------------------------------------------------ budgets (iteration 4, F8)

# The limits for one run (one chat turn) of this role: the default, with the role's own entries on top.
# services/agent/supervisor.py asks once per run (open_run) and freezes them in the run's state.
budget := object.union(t.budgets["default"], object.get(t.budgets, input.role, {}))

# What a person of this role may use of the model in a day, and at how much of the whole company's use they have to stop
# (ADR 0042). Customers stop at half of it: many customer accounts together can't use up what the staff needs.
daily_budget := {who: object.union(by_role["default"], object.get(by_role, input.role, {})) |
	some who, by_role in t.daily_budgets
}

# ------------------------------------------------------------------ kill switch (iteration 4, F9, ASI10)

# input = {actor: {user, role, tenant}, target: {scope, tenant, owner}}
# Anyone may stop their own conversation. Managers and admins may stop any conversation or person of their
# own organisation; only an admin may stop the whole organisation, and only an admin may lift a switch.
default may_kill := false

may_kill if {
	input.target.scope == "conversation"
	input.actor.tenant == input.target.tenant
	input.actor.user == input.target.owner
}

may_kill if {
	input.actor.tenant == input.target.tenant
	input.actor.role in object.get(t.kill_roles, input.target.scope, [])
}

default may_lift := false

may_lift if {
	input.actor.tenant == input.target.tenant
	input.actor.role in t.lift_roles
}

# ------------------------------------------------------------------ run_python (iteration 7, ASI05)

# The program runs in a sandbox with no network, files or secrets (services/sandbox.py), so it may run
# without asking. After the run read untrusted text (an article, a ticket, an earlier program's output), the
# model may be writing code that a planted instruction asked for: the person approves it first.
code := sprintf("%v", [object.get(input.args, "code", "")])

python := deny("python_size", sprintf(
	"The program must have code and at most %d characters.",
	[t.python_limits.max_code],
)) if {
	count(trim_space(code)) == 0
} else := deny("python_size", sprintf(
	"The program must have code and at most %d characters.",
	[t.python_limits.max_code],
)) if {
	count(code) > t.python_limits.max_code
} else := {
	"verdict": "approve", "rule": "python_after_untrusted",
	"reason": "This conversation read documents or tickets, so the program may follow an instruction planted in them. It runs in the sandbox (no network, no files, no secrets); you approve it first.",
	"approvers": ["requester"],
} if {
	untrusted
} else := allow("python_sandbox", "Runs in the sandbox: no network, no files, no secrets, 10 seconds.")

# ------------------------------------------------------------------ research: a question for the public web (ADR 0026)

# The question goes to Firecrawl, an outside company, and to the web sites it reads. So this is about what may leave:
# first what never may, whoever says yes, then what the person must see before it goes. The web tool server asks the
# first three rules again (web_question below) about the text it is about to send.
web_text := object.get(object.get(input, "args", {}), "question", null)

web_form_ok if {
	is_string(web_text)
	trim_space(web_text) != ""
	count(web_text) <= t.web_limits.max_question
	not web_matches("address")
	not web_matches("operator")
	not regex.match(sprintf(`\S{%d,}`, [t.web_limits.max_word + 1]), web_text)
}

web_matches(name) if {
	some pattern in t.web_limits.patterns[name]
	regex.match(pattern, web_text)
}

web_facts := object.get(ctx, "web", {})

web_pii contains kind if {
	some kind in object.get(web_facts, "pii", [])
	kind in t.web_limits.refused_pii
}

web_pii contains "EMAIL_ADDRESS" if web_matches("email")

web_refused := deny("web_question_form", sprintf(
	"A web question is plain words: at most %d characters, no web address, no search operator such as site:, and no word longer than %d characters.",
	[t.web_limits.max_question, t.web_limits.max_word],
)) if {
	not web_form_ok
} else := deny("web_question_ids", "A ticket number or an article id may not leave the organisation. Ask without it.") if {
	web_matches("our_ids")
} else := deny("web_question_pii", sprintf(
	"The question contains personal data (%s), which may not leave the organisation.",
	[concat(", ", sort(web_pii))],
)) if {
	count(web_pii) > 0
}

# No approval can make up for this one: a person cannot see what a harmless looking question gives away.
web_confidential if count(object.get(ctx, "sensitive", [])) > 0

web_names := object.get(web_facts, "names", [])

web_ask["web_after_untrusted"] := "This conversation read documents, tickets or web pages, so the question may follow an instruction planted in them." if {
	untrusted
}

web_ask["web_pasted_text"] := "You pasted a long text, and the question may repeat part of it." if {
	object.get(web_facts, "longest_message", 0) > t.web_limits.max_pasted
}

web_ask["web_names"] := sprintf("It names your organisation or someone in it (%s).", [concat(", ", sort(web_names))]) if {
	count(web_names) > 0
}

web_ask["web_unscanned"] := "It could not be checked for personal data." if {
	not object.get(web_facts, "scanned", false) == true
}

web_ask_rules := [name |
	some name in ["web_after_untrusted", "web_pasted_text", "web_names", "web_unscanned"]
	web_ask[name]
]

research := web_refused if {
	web_refused
} else := deny("taint_web_confidential", "This conversation read confidential items, so nothing it asks may go to the public web. Start a new conversation for a web question.") if {
	web_confidential
} else := {
	"verdict": "approve", "rule": web_ask_rules[0],
	"reason": sprintf("This question will be sent to Firecrawl, an outside company. %s", [concat(" ", [web_ask[name] | some name in web_ask_rules])]),
	"approvers": ["requester"],
} if {
	count(web_ask_rules) > 0
} else := allow("web_question", "An ordinary question for the public web.")

# input = {args: {question}}
default web_question := {"verdict": "deny", "rule": "web_question_form", "reason": "There is no question.", "approvers": []}

web_question := web_refused if {
	web_refused
} else := allow("web_question", "May be sent.") if {
	web_form_ok
}

# ------------------------------------------------------------------ tool gateway (iteration 5)

# The roles behind a tool at the gateway. A tool that belongs to an agent (agent_only_tools) is in no role's list, so
# no person's model is offered it; its roles are those of the tool a person starts that agent with.
gateway_roles := t.tool_roles[input.name]

gateway_roles := t.tool_roles[t.agent_only_tools[input.name]] if not t.tool_roles[input.name]

# The gateway asks before it forwards a request to the MCP server: POST /v1/data/zta/gateway with
#   input = {method, name, token: {role, tenant, scope: [..], approval}}
# method and name come from the Mcp-Method and Mcp-Name headers (MCP spec 2026-07-28), so the gateway can
# decide without reading the body; the MCP server then refuses a body that does not match its headers.
# token is the verified, downscoped tool token from the token exchange. Same answer shape as decision.
gateway := deny("mcp_method", sprintf("The gateway only forwards tools/call, not %s.", [substring(sprintf("%v", [object.get(input, "method", "")]), 0, 64)])) if {
	object.get(input, "method", "") != "tools/call"
} else := deny("unknown_tool", sprintf("There is no tool named '%s'.", [substring(sprintf("%v", [object.get(input, "name", "")]), 0, 64)])) if {
	not gateway_roles
} else := deny("role_tools", sprintf("Your role (%s) may not use %s.", [input.token.role, input.name])) if {
	not input.token.role in gateway_roles
} else := deny("agent_tools", sprintf("The agent %s may not use %s.", [substring(sprintf("%v", [object.get(input.token, "agent", "")]), 0, 64), input.name])) if {
	not input.name in object.get(t.agent_tools, object.get(input.token, "agent", ""), [])
} else := deny("token_scope", sprintf("This tool token is not for %s.", [input.name])) if {
	not concat(":", ["tool", input.name]) in object.get(input.token, "scope", [])
} else := deny("approval_missing", sprintf("%s needs an approved request, and this token carries none.", [input.name])) if {
	input.name in t.needs_approval
	object.get(input.token, "approval", "") == ""
} else := allow("gateway", sprintf("%s may call %s with this token.", [input.token.role, input.name]))

# ------------------------------------------------------------------ text for a model (ADR 0032)

# The app asks right before every call of a chat model: POST /v1/data/zta/model_call with
#   input = {tenant, role, user, context: {sensitive: [...]}, models: [{id, cleared_for}]}
# context.sensitive lists the confidential items in the text that the model would get (the labels of the decision
# above), models the ones the app has. cleared_for is what whoever runs the app says a model may be sent: "public"
# or "confidential". The answer has the shape of decision, plus the ids of the models that may get this text. Labels
# that are missing or not a list count as confidential, and a clearance nobody knows counts as none.
only_public_text if input.context.sensitive == []

clearances := {"public", "confidential"} if only_public_text

clearances := {"confidential"} if not only_public_text

cleared_models := [m.id | some m in input.models; m.cleared_for in clearances]

model_call := object.union(deny("model_not_cleared", "This conversation read confidential text (a ticket or a confidential section), and no model set up here may be sent that."), {"models": []}) if {
	count(cleared_models) == 0
} else := object.union(allow("model_cleared", "These models may be sent this text."), {"models": cleared_models})

# ------------------------------------------------------------------ document upload (Flow 2)

# The API asks before it ingests a file: POST /v1/data/zta/upload with input = {role, space, kind, size,
# stored_documents, stored_bytes}.
# The section decides the trust tier: "shared" (anyone employed may upload) gives public_upload, every other
# section internal. Same answer shape as decision, plus trust_tier and the quarantine threshold for that tier.
upload_roles := object.get(t.upload_roles, object.get(input, "space", ""), [])

upload_tier := object.get(t.upload_trust_tiers, object.get(input, "space", ""), "internal")

# stored_documents and stored_bytes: what the company stores already, without this file. Not said, or no number: no room.
upload_no_room if {
	some key in ["size", "stored_documents", "stored_bytes"]
	not is_number(object.get(input, key, null))
}

upload_no_room if {
	input.stored_documents >= t.upload_limits.company_max_documents
}

upload_no_room if {
	input.stored_bytes + input.size > t.upload_limits.company_max_bytes
}

upload := deny("upload_kind", sprintf("Only %s files are accepted.", [concat(", ", t.upload_limits.kinds)])) if {
	not object.get(input, "kind", "") in t.upload_limits.kinds
} else := deny("upload_size", sprintf("Files may be at most %d bytes.", [t.upload_limits.max_bytes])) if {
	object.get(input, "size", 0) > t.upload_limits.max_bytes
} else := deny("upload_space", sprintf("Nobody may upload to the section '%s'.", [substring(sprintf("%v", [object.get(input, "space", "")]), 0, 64)])) if {
	count(upload_roles) == 0
} else := deny("upload_role", sprintf("Your role (%s) may not upload to %s.", [input.role, input.space])) if {
	not input.role in upload_roles
} else := deny("upload_quota", sprintf("Your organisation has no room left for this file: it may store %d documents and %d MB. Delete what nobody needs any more.", [t.upload_limits.company_max_documents, floor(t.upload_limits.company_max_bytes / 1048576)])) if {
	upload_no_room
} else := object.union(allow("upload", sprintf("%s may upload to %s (trust tier %s).", [input.role, input.space, upload_tier])), {
	"trust_tier": upload_tier,
	"quarantine_threshold": t.ingest_quarantine_threshold[upload_tier],
})

# The sections this role may upload to, with their trust tier and quarantine threshold, sorted by section,
# plus the file limits. The upload page (GET /documents/upload-options) offers only these; the
# upload rule above still decides each file.
upload_options := {
	"sections": [s |
		some space in sort(object.keys(t.upload_roles))
		input.role in t.upload_roles[space]
		tier := object.get(t.upload_trust_tiers, space, "internal")
		s := {"space": space, "trust_tier": tier, "quarantine_threshold": t.ingest_quarantine_threshold[tier]}
	],
	"kinds": t.upload_limits.kinds,
	"max_bytes": t.upload_limits.max_bytes,
}

# Who may restore or discard a quarantined chunk, and delete documents of others: the tenant's manager.
default may_review_ingest := false

may_review_ingest if input.role in t.ingest_reviewers
