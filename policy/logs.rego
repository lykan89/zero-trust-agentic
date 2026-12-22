# What OPA writes about its own decisions (docs/logging-standard.md, ADR 0025).
#
# OPA's decision log holds the whole input of every question: for send_email that is the recipient, the subject and
# the body. OPA asks this rule before it writes a line and applies the changes; the decision itself is not touched.
# Only the input fields named here are kept, so a field added later stays out of the log until someone decides that
# it may be there. The arguments are replaced by their names. The username is left out: the audit log has it.
package system.log

import rego.v1

kept := {"tenant", "role", "tool", "method", "path", "space", "kind", "size", "scope", "stage"}

mask contains {"op": "remove", "path": sprintf("/input/%s", [escaped(name)])} if {
	some name, _ in input.input
	not name in kept
	not name in {"args", "context"}
	not name in identities
}

# Who asks, or what for, as an object: its role, organisation and stage, not the person.
identities := {"actor", "approver", "request", "target", "token"}

mask contains {"op": "upsert", "path": sprintf("/input/%s", [name]), "value": object.filter(value, kept)} if {
	some name, value in input.input
	name in identities
	is_object(value)
}

mask contains {"op": "upsert", "path": "/input/args", "value": names} if {
	is_object(input.input.args)
	names := sort([name | some name, _ in input.input.args])
}

mask contains {"op": "remove", "path": "/input/args"} if {
	input.input.args
	not is_object(input.input.args)
}

# Of the run's labels only the one fact the rules turn on: had the run read untrusted text?
mask contains {"op": "upsert", "path": "/input/context", "value": facts} if {
	is_object(input.input.context)
	facts := {k: v | some k, v in input.input.context; is_boolean(v)}
}

mask contains {"op": "remove", "path": "/input/context"} if {
	input.input.context
	not is_object(input.input.context)
}

# The reason is a sentence for the person who asked ("Sends an email to ..."): the rule's id says the same.
mask contains {"op": "remove", "path": "/result/reason"} if input.result.reason

# JSON pointers write ~ and / inside a name as ~0 and ~1.
escaped(name) := replace(replace(name, "~", "~0"), "/", "~1")
