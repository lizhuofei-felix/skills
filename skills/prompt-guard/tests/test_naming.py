import json
import re
import tomllib
from pathlib import Path


def test_skill_names_match_repository_convention():
    repo = Path(__file__).resolve().parents[3]
    marketplace = repo / ".claude-plugin" / "marketplace.json"
    plugins = json.loads(marketplace.read_text(encoding="utf-8"))["plugins"]

    for skill in sorted((repo / "skills").iterdir()):
        if not skill.is_dir():
            continue
        name = skill.name
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+){1,2}", name), f"Invalid skill name: {name}"
        assert not name.startswith(("claude-", "agent-")), f"Reserved prefix in skill name: {name}"

        skill_file = skill / "SKILL.md"
        assert skill_file.is_file(), f"{name} is missing SKILL.md"
        front_matter = re.match(
            r"\A---[ \t]*\n(.*?)^---[ \t]*$",
            skill_file.read_text(encoding="utf-8"),
            re.MULTILINE | re.DOTALL,
        )
        assert front_matter, f"{name}/SKILL.md is missing front matter"
        name_field = re.search(
            r"""^name:[ \t]+(['"]?)([a-z0-9-]+)\1(?:[ \t]+#.*)?[ \t]*$""",
            front_matter[1],
            re.MULTILINE,
        )
        assert name_field and name_field[2] == name, f"{name}/SKILL.md name must be {name}"

        readme = skill / "README.md"
        if readme.exists():
            title = re.search(
                r"^ {0,3}#(?:[ \t]+(.*?)(?:[ \t]+#+)?)?[ \t]*$",
                readme.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
            assert title and title[1] == name, f"{name}/README.md H1 must be {name}"

        pyproject = skill / "pyproject.toml"
        if pyproject.exists():
            project = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {})
            if "name" in project:
                assert project["name"] == name, f"{name}/pyproject.toml project.name must be {name}"

        skill_path = f"./skills/{name}"
        assert any(
            plugin.get("name") == name
            and isinstance(plugin.get("skills"), list)
            and skill_path in plugin["skills"]
            for plugin in plugins
        ), f"marketplace.json must list {skill_path} under plugin {name}"
