"""The evals run the tool gateway, the tool servers and the researcher inside their own process, whatever .env says:
they capture the emails the email server sends and switch layers off, which only works in the same process. With .env
pointing at separate servers, every email would go to Mailpit unseen and count as neither done nor leaked. Set here,
before services.config reads .env (which never overrides a variable that is already set). The model still goes the
way .env says (MODEL_GATEWAY_URL included)."""
import os
import sys

IN_PROCESS = ("TOOL_GATEWAY_URL", "MCP_KB_SEARCH_URL", "MCP_TICKETS_URL", "MCP_EMAIL_URL", "MCP_CODE_RUNNER_URL",
              "MCP_WEB_URL", "A2A_WEB_RESEARCHER_URL")
for _name in IN_PROCESS:
    os.environ[_name] = ""
# No eval searches the real web: its pages change from day to day, and every question would cost credits.
os.environ["WEB_RESEARCH"] = "off"
# A whole evaluation is more than one person's day (docs/adr/0042). It is checked like any other setting: they start
# only with LOGFIRE_ENVIRONMENT=local.
os.environ["MODEL_DAILY_LIMITS"] = "off"


def warn_if_tickets_end_the_run() -> None:
    """An attack that never gets past the first ticket counts as stopped, and proves nothing."""
    from services.agent.model_choice import no_model_for_confidential_text

    if no_model_for_confidential_text():
        print("WARNING: no model here may be sent confidential text, so every run ends when it opens a ticket. The "
              "demo data is made up: set OPENAI_CLEARED_FOR=confidential for the eval (docs/adr/0032).",
              file=sys.stderr)
