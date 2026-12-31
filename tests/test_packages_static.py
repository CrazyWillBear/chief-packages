"""Static invariants that must hold for EVERY package manifest in the repo.

Parametrized over discovered manifests so a newly added package is covered
automatically. The invariants checked here (name/description present, name ==
dir, declared skills exist on disk) were verified to hold across all existing
packages; the mcp_servers block is validated through chief core's real loader
whenever it is non-empty (most existing packages declare an empty ``{}``).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
import yaml
from conftest import repo_root


def _discover_manifests() -> list[Path]:
    return sorted(repo_root().glob("*/manifest.yaml"))


def _skill_within_package(manifest_path: Path, entry: str) -> bool:
    """True iff a ``skills:`` entry resolves inside its own package dir.

    This repo later becomes an install source, so an entry like
    ``../other-pkg/skills/x`` reaching outside the package is rejected.
    """
    pkg_dir = manifest_path.parent.resolve()
    skill_dir = (manifest_path.parent / entry).resolve()
    return skill_dir == pkg_dir or pkg_dir in skill_dir.parents


MANIFESTS = _discover_manifests()


def test_repo_has_packages() -> None:
    # Guards against a broken discovery glob silently parametrizing to nothing.
    assert MANIFESTS, "no */manifest.yaml discovered under the repo root"


@pytest.mark.parametrize(
    "manifest_path", MANIFESTS, ids=[p.parent.name for p in MANIFESTS]
)
def test_manifest_is_well_formed(manifest_path: Path) -> None:
    data = yaml.safe_load(manifest_path.read_text())
    assert isinstance(data, dict), f"{manifest_path}: manifest must be a mapping"

    name = data.get("name")
    assert isinstance(name, str) and name.strip(), f"{manifest_path}: needs a name"

    desc = data.get("description")
    assert isinstance(desc, str) and desc.strip(), (
        f"{manifest_path}: needs a description"
    )

    assert name == manifest_path.parent.name, (
        f"{manifest_path}: name '{name}' != dir '{manifest_path.parent.name}'"
    )

    skills = data.get("skills")
    if skills:
        assert isinstance(skills, list)
        for entry in skills:
            # A declared skill must live inside its own package dir (this repo
            # later becomes an install source — a ``../other-pkg/...`` entry is
            # rejected, not silently accepted).
            assert _skill_within_package(manifest_path, str(entry)), (
                f"{manifest_path}: declared skill '{entry}' resolves outside "
                "the package dir"
            )
            skill_dir = manifest_path.parent / str(entry)
            assert skill_dir.is_dir(), (
                f"{manifest_path}: declared skill '{entry}' not found on disk"
            )


@pytest.mark.parametrize(
    "manifest_path", MANIFESTS, ids=[p.parent.name for p in MANIFESTS]
)
def test_manifest_mcp_servers_validate(
    manifest_path: Path, core_available: bool
) -> None:
    data = yaml.safe_load(manifest_path.read_text())
    servers = data.get("mcp_servers")
    if not servers:
        pytest.skip("no mcp_servers declared")
    if not core_available:
        pytest.skip("chief core checkout not found — cannot run the real loader")
    from chief.mcp_manifest import validate_mcp_servers

    problems = validate_mcp_servers(manifest_path, servers)
    assert problems == [], f"{manifest_path}: {problems}"


def test_skill_within_package_rejects_escape(tmp_path: Path) -> None:
    manifest = tmp_path / "pkg" / "manifest.yaml"
    manifest.parent.mkdir(parents=True)
    (tmp_path / "other" / "skills" / "x").mkdir(parents=True)
    (manifest.parent / "skills" / "own").mkdir(parents=True)

    assert _skill_within_package(manifest, "skills/own")
    assert not _skill_within_package(manifest, "../other/skills/x")
    assert not _skill_within_package(manifest, "/etc")


@pytest.mark.parametrize(
    "manifest_path", MANIFESTS, ids=[p.parent.name for p in MANIFESTS]
)
def test_only_a_package_that_needs_a_restart_asks_for_one(manifest_path: Path) -> None:
    # A restart cuts off subagents and open approval cards. Skills go live without
    # one; hooks, MCP servers and config.yaml are read at boot.
    pkg = manifest_path.parent
    data = yaml.safe_load(manifest_path.read_text())
    installer = (pkg / "install.sh").read_text()
    boots = bool(data.get("hooks") or data.get("mcp_servers"))
    asks = {
        name: "`restart`" in (pkg / name).read_text()
        for name in ("INSTALL.md", "UNINSTALL.md")
    }
    assert asks == {
        "INSTALL.md": boots or "chief.config_apply" in installer,
        "UNINSTALL.md": boots,
    }
    assert boots or "`restart`" not in installer


INSTALLERS = sorted(repo_root().glob("*/install.sh"))


@pytest.mark.parametrize(
    "installer", INSTALLERS, ids=[p.parent.name for p in INSTALLERS]
)
def test_installer_reads_from_its_own_dir_and_registers_as_cloned(
    installer: Path,
) -> None:
    # This repo is cloned to data/packages/, never packages/ (that is core's
    # bundled dir), so a `packages/<name>/...` source path fails on a real
    # install. Read from the script's own dir instead (`here=` pattern).
    text = installer.read_text()
    name = installer.parent.name
    assert f"packages/{name}/" not in text.replace(f"data/packages/{name}/", ""), (
        f"{installer}: copies from packages/{name}/ — use "
        '$(dirname "${BASH_SOURCE[0]}") instead'
    )
    assert "--source bundled" not in text, (
        f"{installer}: packages from this repo register with --source cloned"
    )
    # registry_apply defaults to bundled when --source is omitted, so every
    # registration must name cloned explicitly.
    for line in text.splitlines():
        if "chief.registry_apply" in line and not line.lstrip().startswith("#"):
            assert "--source cloned" in line, (
                f"{installer}: registry_apply without --source cloned: {line.strip()}"
            )


# Core is read-only on a box: a package's deps live in its own environment
# (core docs/EXTENDING.md, "Python dependencies"), never core's pyproject.
PACKAGE_DOCS = sorted(
    [
        *repo_root().glob("*/install.sh"),
        *repo_root().glob("*/INSTALL.md"),
        *repo_root().glob("*/UNINSTALL.md"),
        *repo_root().glob("*/skills/*/SKILL.md"),
    ]
)


@pytest.mark.parametrize(
    "doc", PACKAGE_DOCS, ids=[str(p.relative_to(repo_root())) for p in PACKAGE_DOCS]
)
def test_no_package_touches_cores_pyproject(doc: Path) -> None:
    text = doc.read_text()
    assert "pyproject" not in text, f"{doc}: never edit core's pyproject.toml"
    if doc.name != "install.sh":
        return
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        assert not re.search(r"\buv (sync|add|remove|lock)\b", line), (
            f"{doc}: changes core's environment: {line.strip()}"
        )


DEP_PACKAGES = [
    m.parent
    for m in MANIFESTS
    if (yaml.safe_load(m.read_text()) or {}).get("python_deps")
]
# python_deps are import names; these differ from the dist name pyproject lists.
DIST_NAMES = {"docx": "python-docx"}


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@pytest.mark.parametrize("pkg", DEP_PACKAGES, ids=[p.name for p in DEP_PACKAGES])
def test_package_with_python_deps_builds_its_own_env(pkg: Path) -> None:
    name = pkg.name
    deps = yaml.safe_load((pkg / "manifest.yaml").read_text())["python_deps"]
    pyproject = tomllib.loads((pkg / "pyproject.toml").read_text())
    assert "build-system" not in pyproject, f"{name}: a virtual project, no build"
    declared = {
        _norm(re.match(r"[A-Za-z0-9._-]+", d)[0])  # type: ignore[index]
        for d in pyproject["project"]["dependencies"]
    }
    assert declared == {_norm(DIST_NAMES.get(d, d)) for d in deps}

    install = (pkg / "install.sh").read_text()
    assert f'uv run python -m chief.pkg.env sync {name} "$here"' in install
    uninstall = (pkg / "UNINSTALL.md").read_text()
    assert (
        f'uv run --project "$CHIEF_CODE" python -m chief.pkg.env remove {name}'
        in uninstall
    )
    # Every script the skill runs imports its deps from the package env.
    for skill in pkg.glob("skills/*/SKILL.md"):
        for run in re.findall(r"uv run[^\n]*", skill.read_text()):
            assert re.match(rf"uv run --project packages/{name}(?![\w-])", run), (
                f"{skill}: {run}"
            )


@pytest.mark.parametrize("pkg", DEP_PACKAGES, ids=[p.name for p in DEP_PACKAGES])
def test_package_env_deps_are_capped_below_the_next_major(pkg: Path) -> None:
    # An uncapped dep resolves to whatever is newest when the env is built: mcp 2
    # dropped Server.list_tools and broke playwright's host on the first install.
    pyproject = tomllib.loads((pkg / "pyproject.toml").read_text())
    for dep in pyproject["project"]["dependencies"]:
        assert "<" in dep, f"{pkg.name}: {dep!r} needs an upper bound"


NETWORK_PACKAGES = ["duckduckgo-search", "youtube-content"]


@pytest.mark.parametrize("name", NETWORK_PACKAGES)
def test_network_package_names_its_command_for_the_gate(name: str) -> None:
    # chief's shell has no network; an unnamed command runs offline and fails
    # instead of reaching an approval card.
    prefix = f"uv run --project packages/{name}"
    install = (repo_root() / name / "install.sh").read_text()
    assert f'uv run python - "{prefix}"' in install
    assert "shell.network_commands=" in install
    assert prefix in (repo_root() / name / "UNINSTALL.md").read_text()


def test_ddgs_skill_never_redirects_results_to_a_file() -> None:
    # `ddgs ... -o json` writes a file and prints nothing, so chief saw no results.
    skill = repo_root() / "duckduckgo-search/skills/duckduckgo-search/SKILL.md"
    for run in re.findall(r"ddgs (?:text|news)[^\n]*", skill.read_text()):
        assert " -o " not in f"{run} ", run
