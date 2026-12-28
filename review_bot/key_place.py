"""Job 1, first step: may only the code on main read the model's key? If not, the review doesn't run and says why.

    python -m review_bot.key_place      (writes key_problem=<text> to GITHUB_OUTPUT; empty when all is well)

A secret of the repository goes to any workflow that a branch brings along. One in an environment goes only to the
branches the environment allows. GitHub makes an environment that a workflow names and nobody has set up, and allows
every branch in it, so the setting is read here."""
from __future__ import annotations

import os
import urllib.error

from review_bot.github import GitHub

ENVIRONMENT = "pr-review"
HOW = "review_bot/README.md, \"Set up the model\""
EVERY_BRANCH = f"the model's key is a secret of the repository, so the code on every branch can read it ({HOW})"
MISSING = f"the environment {ENVIRONMENT} is not set up ({HOW})"
TOO_OPEN = f"the environment {ENVIRONMENT} has to allow only the branch main ({HOW})"
UNKNOWN = f"the settings of the environment {ENVIRONMENT} could not be read"


def problem(github: GitHub, repository_has_it: bool) -> str:
    if repository_has_it:
        return EVERY_BRANCH
    place = f"/environments/{ENVIRONMENT}"
    try:
        # "Protected branches only" is not enough: without such a rule GitHub takes every branch for one.
        chosen = (github.call("GET", place).get("deployment_branch_policy") or {}).get("custom_branch_policies")
        allowed = github.call("GET", f"{place}/deployment-branch-policies")["branch_policies"] if chosen else []
        if [(rule["name"], rule.get("type", "branch")) for rule in allowed] != [("main", "branch")]:
            return TOO_OPEN
    except urllib.error.HTTPError as error:
        return MISSING if error.code == 404 else UNKNOWN
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return UNKNOWN
    return ""


def main() -> None:
    github = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"], int(os.environ["PR_NUMBER"]),
                    os.environ["GITHUB_TOKEN"])
    found = problem(github, os.environ["REPOSITORY_HAS_THE_KEY"] != "false")
    if found:
        print(f"::warning title=Review bot::{found}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"key_problem={found}\n")


if __name__ == "__main__":
    main()
