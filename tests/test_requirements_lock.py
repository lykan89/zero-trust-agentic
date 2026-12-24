"""requirements.lock, which the tests on GitHub and the app image install, follows requirements.txt."""
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from services import config


def packages(name: str) -> dict[str, str]:
    """Package name -> its exact version, or the address it is downloaded from."""
    lines = (config.REPO_ROOT / name).read_text(encoding="utf-8").splitlines()
    wanted = [Requirement(line.split(" #")[0].rstrip(" \\")) for line in lines if line[:1].isalnum()]
    return {canonicalize_name(r.name): r.url or str(r.specifier) for r in wanted}


def test_the_lock_file_has_the_versions_of_requirements_txt():
    locked = packages("requirements.lock")
    behind = {name for name, version in packages("requirements.txt").items() if locked.get(name) != version}
    assert not behind, "make requirements.lock again with the command at its top"
