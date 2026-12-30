"""The documentation against the repository: links lead somewhere, the layout names every module, the route table is the
policy's, and the README's numbers are those of the last eval. Needs none of the app's services."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from services.eval import gate

ROOT = Path(__file__).resolve().parents[1]


def _pages(folder: Path = ROOT) -> list[Path]:
    """Every page of the repository, without environments, notes of one computer and the red team's results."""
    pages = []
    for entry in sorted(folder.iterdir()):
        if entry.is_dir():
            hidden = entry.name.startswith(".") and entry.name != ".github"
            pages += [] if hidden or entry.name in ("node_modules", "results") else _pages(entry)
        elif entry.suffix == ".md":
            pages.append(entry)
    return pages


FENCE = re.compile(r"^ *(```|~~~).*?^ *\1 *$", re.S | re.M)


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _anchors(path: Path) -> set[str]:
    """The names GitHub gives a page's headings: lower case, no punctuation, a dash for each space, -1 for a repeat."""
    seen: dict[str, int] = {}
    names = set()
    for heading in re.findall(r"^#{1,6} +(.+?) *#* *$", FENCE.sub("", _text(path)), re.M):
        words = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).replace("`", "").replace("*", "")
        name = re.sub(r"[^\w\- ]", "", words.lower()).replace(" ", "-")
        names.add(f"{name}-{seen[name]}" if name in seen else name)
        seen[name] = seen.get(name, 0) + 1
    return names


@pytest.mark.parametrize("page", _pages(), ids=lambda p: p.relative_to(ROOT).as_posix())
def test_every_link_leads_somewhere(page):
    text = re.sub(r"`[^`\n]*`", "", FENCE.sub("", _text(page)))
    broken = []
    for target in re.findall(r"\]\(<?([^)\s>]+)", text):
        if re.match(r"[a-z][a-z0-9+.-]*:", target):
            continue  # another site
        path, _, anchor = target.partition("#")
        file = (page.parent / path).resolve() if path else page
        if not file.exists() or (anchor and file.suffix == ".md" and anchor not in _anchors(file)):
            broken.append(target)
    assert not broken


def test_the_layout_names_every_module_of_services():
    """A name counts on a line that starts with its folder, so a file isn't covered by a namesake elsewhere."""
    lines = re.sub(r"\n {6,}", " ", _text(ROOT / "docs" / "layout.md")).splitlines()
    missing = []
    for file in sorted((ROOT / "services").rglob("*.py")):
        name = file.relative_to(ROOT).as_posix()
        if file.name.startswith("__"):
            continue
        folder = f"{file.parent.relative_to(ROOT).as_posix()}/"
        named = re.compile(rf"\b{re.escape(file.name)}\b")
        if not any(line.startswith(name) or (line.startswith(f"{folder} ") and named.search(line)) for line in lines):
            missing.append(name)
    assert not missing


def test_every_atlas_technique_points_at_a_threat_that_is_there():
    threats, atlas = _text(ROOT / "THREAT_MODEL.md").split("\n## The same threats in MITRE ATLAS", 1)
    names = set(re.findall(r"^\| ([^|]+?) \([^()|]+\) \|", threats, re.M))
    rows = re.findall(r"^\| \[(AML\.T\d{4}(?:\.\d{3})?)\]\(https://atlas\.mitre\.org/techniques/(\S+?)\) "
                      r"[^|]+\|[^|]+\| ([^|]+) \|$", atlas, re.M)
    assert len(rows) > 20 and all(shown == linked for shown, linked, _ in rows)
    assert not {t for *_, above in rows for t in above.split("; ")} - names


def test_the_route_table_is_the_policys():
    """docs/how-it-works.md, "API routes": every route once, with the roles that policy/data.json gives it."""
    names = {"manager": "manager", "HR": "hr", "team lead": "tl", "developer": "developer", "customer": "customer",
             "admin": "admin"}
    section = _text(ROOT / "docs" / "how-it-works.md").split("\n## API routes", 1)[1].split("\n## ", 1)[0]
    told: dict[str, set[str]] = {}
    for left, right in re.findall(r"^\| (`.+?) \| (.+?) \|$", section, re.M):
        who = re.sub(r"\([^)]*\)", "", right)
        roles = set() if who.startswith("anyone") else set(names.values()) if who.startswith("every role") else {
            role for name, role in names.items() if re.search(rf"\b{name}\b", who)}
        for route in re.findall(r"`([A-Z]+ [^`]+)`", left):
            assert route not in told, route
            told[route] = roles
    tables = json.loads(_text(ROOT / "policy" / "data.json"))["tables"]
    rules = {route: set() for route in tables["public_routes"]}
    rules |= {route: set(who) for route, who in tables["route_roles"].items()}
    assert told == rules


def test_the_readmes_numbers_are_those_of_the_last_eval():
    """Its table stands in docs/eval-results.md too, above the older runs, and counts as many attacks as the gate."""
    rows = re.findall(r"^\| (?:react|plan|web)\b.*\|$", _text(ROOT / "README.md"), re.M)
    newest = _text(ROOT / "docs" / "eval-results.md").split("\n## The controls: scripted model, run of ")[1]
    assert len(rows) == 3 and all(row in newest for row in rows)
    assert all(f"/{count})" in newest for count in gate.ATTACKS.values())


def test_the_tool_table_is_the_policys():
    """docs/how-it-works.md, "Role rules": the tools in each role's row are the ones that OPA lets it use."""
    section = _text(ROOT / "docs" / "how-it-works.md").split("\n## Role rules", 1)[1].split("\n## ", 1)[0]
    roles = {"Manager": "manager", "HR": "hr", "Team lead": "tl", "Developer": "developer", "Customer": "customer",
             "Admin": "admin"}
    known = json.loads(_text(ROOT / "policy" / "data.json"))["tables"]["tool_roles"]
    for name, role in roles.items():
        cell = re.search(rf"^\| {name} \|.*\| ([^|]*) \|$", section, re.M).group(1)
        told = {tool for tool in known if re.search(rf"\b{tool}\b", cell)}
        assert told == {tool for tool, who in known.items() if role in who}, name
