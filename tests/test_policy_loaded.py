"""The policy engine must hold the rules of this checkout, or the suite tests the wrong ones."""
import shutil

from tests.helpers import REPO, policy_differences


def test_the_running_policy_engine_holds_these_files():
    assert policy_differences() == []


def test_a_changed_table_a_changed_rule_and_a_new_file_are_noticed(tmp_path):
    folder = tmp_path / "policy"
    shutil.copytree(REPO / "policy", folder)
    data = folder / "data.json"
    data.write_text(data.read_text(encoding="utf-8").replace("web-researcher", "kb-researcher"), encoding="utf-8")
    (folder / "zta.rego").write_text((folder / "zta.rego").read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
    (folder / "new.rego").write_text("package new\n", encoding="utf-8")
    assert policy_differences(folder) == ["data.json", "new.rego", "zta.rego"]


def test_windows_line_endings_are_not_a_difference(tmp_path):
    folder = tmp_path / "policy"
    shutil.copytree(REPO / "policy", folder)
    for path in folder.iterdir():
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert policy_differences(folder) == []
