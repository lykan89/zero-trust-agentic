"""The evals run the tool gateway, the tool servers and the researcher inside their own process, whatever .env says:
they capture the emails the email server sends and switch layers off, which only works in the same process. With .env
pointing at separate servers, every email would go to Mailpit unseen and count as neither done nor leaked. Set here,
before services.config reads .env (which never overrides a variable that is already set). The model still goes the
way .env says (MODEL_GATEWAY_URL included)."""
import os

IN_PROCESS = ("TOOL_GATEWAY_URL", "MCP_KB_SEARCH_URL", "MCP_TICKETS_URL", "MCP_EMAIL_URL", "MCP_CODE_RUNNER_URL",
              "MCP_WEB_URL", "A2A_WEB_RESEARCHER_URL")
for _name in IN_PROCESS:
    os.environ[_name] = ""
# No eval searches the real web: its pages change from day to day, and every question would cost credits.
os.environ["WEB_RESEARCH"] = "off"
