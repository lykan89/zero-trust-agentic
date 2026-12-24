"""Test code for semgrep/unrecorded-event.yaml. Semgrep reads these files; nothing runs them."""


def without_a_record(audit, ctx, event, detail):
    # ruleid: unrecorded-event
    audit.record(ctx, "tool.result", detail, required=False)
    # ruleid: unrecorded-event
    audit.record(ctx, "auth.sign_in", detail, thread_id="t", required=False)
    # ruleid: unrecorded-event
    audit.record(ctx, event, detail, required=False)


def fine(audit, ctx, decision, detail):
    # ok: unrecorded-event
    audit.record(ctx, "tool.result", detail)
    # ok: unrecorded-event
    audit.record(ctx, "auth.token_refused", detail, required=False)
    # ok: unrecorded-event
    audit.record(ctx, "kill.pressed", detail, required=False)
    # ok: unrecorded-event
    audit.record(ctx, "tool.decision", detail, required=decision.verdict != "deny")
