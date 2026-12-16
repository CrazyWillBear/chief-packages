"""The installer's pure helpers, and its credential prompt without a terminal."""

from __future__ import annotations

import copy
import json
import os
import plistlib
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import bw_install
import pytest
import yaml
from conftest import repo_root

SCRIPT = repo_root() / "bitwarden" / "scripts" / "bw_install.py"
PLATFORMS = ("linux", "darwin")


def _options(**changes: Any) -> Any:
    values: dict[str, Any] = {
        "chief_uid": 1000,
        "server_url": "https://vault.bitwarden.com",
        "collection": None,
        "ca_cert": None,
    }
    return bw_install.BrokerOptions(**{**values, **changes})


@pytest.mark.parametrize(
    ("platform", "base", "service_file"),
    [
        (
            "linux",
            "/opt/chief-bitwarden",
            "/etc/systemd/system/chief-bitwarden.service",
        ),
        (
            "darwin",
            "/usr/local/chief-bitwarden",
            "/Library/LaunchDaemons/com.chief.bitwarden-broker.plist",
        ),
    ],
)
def test_layout_paths(platform: str, base: str, service_file: str) -> None:
    lay = bw_install.layout(platform)
    assert {name: str(value) for name, value in lay.as_dict().items()} == {
        "base": base,
        "scripts": f"{base}/lib/scripts",
        "data": f"{base}/lib/data",
        "venv": f"{base}/venv",
        "bw": f"{base}/bw",
        "bw_bin": f"{base}/bw/node_modules/.bin/bw",
        "state": f"{base}/state",
        "credentials": f"{base}/state/credentials.json",
        "appdata": f"{base}/state/appdata",
        "audit": f"{base}/state/audit.jsonl",
        "broker_socket": f"{base}/sock/broker.sock",
        "tab_socket": f"{base}/tabs/tabs.sock",
        "install_env": f"{base}/install.env",
        "service_file": service_file,
    }
    for socket_path in (lay.broker_socket, lay.tab_socket):
        assert len(str(socket_path).encode()) < 100


def test_broker_argv_carries_the_options() -> None:
    lay = bw_install.layout("linux")
    argv = bw_install.broker_argv(lay, lay.venv / "bin/python", _options())
    assert argv[:2] == [
        "/opt/chief-bitwarden/venv/bin/python",
        "/opt/chief-bitwarden/lib/scripts/bw_broker.py",
    ]
    flags = dict(zip(argv[2::2], argv[3::2], strict=True))
    assert flags == {
        "--socket": str(lay.broker_socket),
        "--allowed-uid": "1000",
        "--credentials": str(lay.credentials),
        "--bw": str(lay.bw_bin),
        "--server-url": "https://vault.bitwarden.com",
        "--appdata": str(lay.appdata),
        "--tab-socket": str(lay.tab_socket),
        "--audit": str(lay.audit),
    }


def test_broker_argv_adds_the_optional_flags_only_when_set() -> None:
    lay = bw_install.layout("linux")
    options = _options(collection="col-1", ca_cert=lay.base / "lib/ca.pem")
    argv = bw_install.broker_argv(lay, lay.venv / "bin/python", options)
    assert argv[-4:] == [
        "--collection",
        "col-1",
        "--ca-cert",
        "/opt/chief-bitwarden/lib/ca.pem",
    ]


def test_systemd_unit_runs_the_broker_as_its_own_user() -> None:
    lay = bw_install.layout("linux")
    argv = ["/venv/bin/python", "bw_broker.py", "--server-url", "https://a b"]
    unit = bw_install.systemd_unit(lay, argv, "/usr/bin:/bin")
    lines = unit.splitlines()
    for line in (
        "User=_bwbroker",
        "Group=_bwbroker",
        "SupplementaryGroups=_bwaccess",
        "UMask=0077",
        'Environment="PATH=/usr/bin:/bin"',
        f"ExecStart={shlex.join(argv)}",
        "Restart=on-failure",
        "RestartSec=5",
        "NoNewPrivileges=yes",
        "After=network-online.target",
        "Wants=network-online.target",
        "WantedBy=multi-user.target",
    ):
        assert line in lines


def test_systemd_unit_keeps_specifiers_and_variables_literal() -> None:
    lay = bw_install.layout("linux")
    unit = bw_install.systemd_unit(lay, ["/p", "https://h/%20$x"], "/bin")
    assert "ExecStart=/p 'https://h/%%20$$x'" in unit.splitlines()


def test_launchd_plist_round_trips() -> None:
    lay = bw_install.layout("darwin")
    argv = ["/venv/bin/python", "bw_broker.py"]
    plist = plistlib.loads(bw_install.launchd_plist(lay, argv, "/usr/bin:/bin"))
    log = f"{lay.state}/broker.log"
    assert plist == {
        "Label": "com.chief.bitwarden-broker",
        "ProgramArguments": argv,
        "UserName": "_bwbroker",
        "GroupName": "_bwbroker",
        "InitGroups": True,
        "RunAtLoad": True,
        "KeepAlive": True,
        "Umask": 63,
        "EnvironmentVariables": {"PATH": "/usr/bin:/bin"},
        "StandardErrorPath": log,
        "StandardOutPath": log,
    }


@pytest.mark.parametrize(
    ("uid", "groups", "listing"),
    [
        (0, set(), ""),
        (1000, {"sudo"}, ""),
        (1000, {"chief", "wheel"}, ""),
        (1000, {"admin"}, ""),
        (1000, {"root"}, ""),
        (1000, {"docker"}, ""),
        (1000, {"lxd"}, ""),
        (1000, {"incus"}, ""),
        (1000, {"incus-admin"}, ""),
        (1000, {"libvirt"}, ""),
        (1000, {"disk"}, ""),
        (1000, set(), "User chief may run the following commands on box:\n"),
    ],
)
def test_admin_reason_refuses(uid: int, groups: set[str], listing: str) -> None:
    assert bw_install.admin_reason(uid, groups, listing)


def test_admin_reason_passes_a_plain_user() -> None:
    listing = "User chief is not allowed to run sudo on box.\n"
    assert bw_install.admin_reason(1000, {"chief", "staff"}, listing) is None


def test_writable_by(tmp_path: Path) -> None:
    mine = tmp_path / "bin"
    mine.write_text("")
    assert bw_install.writable_by(mine, os.getuid(), set())
    assert not bw_install.writable_by(Path("/usr/bin/env"), 54321, set())


def test_writable_by_looks_at_the_link_as_well_as_its_target(tmp_path: Path) -> None:
    link = tmp_path / "env"
    link.symlink_to("/usr/bin/env")
    # The link sits in a directory the user owns: they can point it elsewhere.
    assert bw_install.writable_by(link, os.getuid(), set())


@pytest.mark.parametrize(
    ("mode", "owner", "group", "writable"),
    [
        (0o755, 1000, 0, True),
        (0o755, 0, 0, False),
        (0o775, 0, 50, True),
        (0o775, 0, 51, False),
        (0o755, 0, 50, False),
        (0o757, 0, 0, True),
    ],
)
def test_who_can_write_one_file(
    mode: int, owner: int, group: int, writable: bool
) -> None:
    st = os.stat_result((mode, 0, 0, 1, owner, group, 0, 0, 0, 0))
    assert bw_install._can_write(st, 1000, {50}) is writable


def test_main_vault_warning_counts_only_personal_logins() -> None:
    personal = {"type": 1, "organizationId": None}
    nine = [personal] * 9
    others = [{"type": 1, "organizationId": "org"}] * 20 + [{"type": 2}] * 20
    assert bw_install.main_vault_warning(nine + others) is None
    warning = bw_install.main_vault_warning([*nine, personal, *others])
    assert warning is not None
    assert "main vault" in warning and "shared collection" in warning
    assert "10" in warning


@pytest.fixture(autouse=True)
def _no_path_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in bw_install.CHIEF_PATH_ENV:
        monkeypatch.delenv(name, raising=False)


def _config() -> dict[str, Any]:
    return {
        "mcp_servers": {
            "playwright": {
                "command": ["py", "browser_host.py"],
                "env": {"TAB_SOCKET": "/repo/data/playwright/tabs.sock", "X": "1"},
            },
            "other": {"command": ["x"]},
        },
        "gate": {"approved": ["kept"]},
    }


def _unwire(config: dict[str, Any]) -> dict[str, Any]:
    lay = bw_install.layout("linux")
    out: dict[str, Any] = bw_install.unwire(config, Path("/repo"), lay)
    return out


def _wire(config: dict[str, Any]) -> dict[str, Any]:
    lay = bw_install.layout("linux")
    python = Path("/repo/.venv/bin/python")
    out: dict[str, Any] = bw_install.wire(config, Path("/repo"), python, lay)
    return out


def test_wire_adds_the_server_gate_and_tab_socket() -> None:
    config = _config()
    before = copy.deepcopy(config)
    out = _wire(config)
    assert config == before  # a copy
    assert out["mcp_servers"]["bitwarden"] == {
        "command": [
            "/repo/.venv/bin/python",
            "/repo/skills/bitwarden/scripts/bw_relay.py",
        ],
        "session_context": True,
        "env": {
            "BW_BROKER_SOCKET": "/opt/chief-bitwarden/sock/broker.sock",
            "BW_ADDED_EXCLUDES": "browser_evaluate,browser_network_request",
            "BW_CHIEF_ROOT": "/repo",
        },
    }
    assert out["mcp_servers"]["playwright"]["env"] == {
        "TAB_SOCKET": "/opt/chief-bitwarden/tabs/tabs.sock",
        "TAB_SOCKET_GROUP": "_bwaccess",
        "X": "1",
    }
    assert "typesafe" not in out
    assert _wire(out) == out  # running install again changes nothing


def test_wire_pins_chiefs_path_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHIEF_DB_PATH", "/srv/chief.db")
    monkeypatch.setenv("CHIEF_SOCKET_PATH", "/run/chief.sock")
    monkeypatch.setenv("CHIEF_CLASSIFIERS_DIR", "rules")
    monkeypatch.setenv("CHIEF_SKILLS_DIR", "")
    monkeypatch.setenv("CHIEF_WEB_PORT", "1")  # not a path
    wired = _wire(_config())
    env = wired["mcp_servers"]["bitwarden"]["env"]
    assert {k: v for k, v in env.items() if "CHIEF" in k} == {
        "BW_CHIEF_ROOT": "/repo",
        "CHIEF_DB_PATH": "/srv/chief.db",
        "CHIEF_SOCKET_PATH": "/run/chief.sock",
        "CHIEF_CLASSIFIERS_DIR": "rules",
    }
    assert "bitwarden" not in _unwire(wired)["mcp_servers"]


def test_a_rewire_drops_an_override_no_longer_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CHIEF_PACKAGES_DIR", "/srv/packages")
    wired = _wire(_config())
    monkeypatch.delenv("CHIEF_PACKAGES_DIR")
    assert "CHIEF_PACKAGES_DIR" not in _wire(wired)["mcp_servers"]["bitwarden"]["env"]


RUN = "mcp_bitwarden_vault_run_with_secret"
SAVED = f'{RUN}(item="A", var="TOKEN", command="curl x", field=null)'


def test_wire_writes_chiefs_per_tool_approvals() -> None:
    config = _config()
    config["gate"] = {
        # an install from before this gate approved every tool outright
        "approved": ["kept", RUN, "mcp_bitwarden_vault_rotate", SAVED],
        "always_scope": {"kept": ["a"]},
        "always_ask": ["owners_tool"],
    }
    out = _wire(config)
    assert out["gate"] == {
        "approved": [
            "kept",
            SAVED,  # the owner's own "always" stays across a reinstall
            "mcp_bitwarden_vault_list",
            "mcp_bitwarden_vault_fill_login",
        ],
        "always_scope": {"kept": ["a"], RUN: ["item", "var", "command", "field"]},
        "always_ask": [
            "owners_tool",
            "mcp_bitwarden_vault_create_login",
            "mcp_bitwarden_vault_rotate",
        ],
    }
    playwright = out["mcp_servers"]["playwright"]
    assert playwright["exclude_tools"] == [
        "browser_evaluate",
        "browser_network_request",
    ]
    # Linux hides the broker socket from chief's shell: nothing asks behind it.
    assert out["shell"] == {"blocked_paths": ["~/.ssh", "/opt/chief-bitwarden/sock"]}
    assert _wire(out) == out


@pytest.mark.parametrize(
    ("shell", "blocked"),
    [
        (None, ["~/.ssh", "/opt/chief-bitwarden/sock"]),
        ({"sandbox": True}, ["~/.ssh", "/opt/chief-bitwarden/sock"]),
        ({"blocked_paths": []}, ["/opt/chief-bitwarden/sock"]),
        ({"blocked_paths": ["~/x"]}, ["~/x", "/opt/chief-bitwarden/sock"]),
    ],
)
def test_wire_hides_the_broker_socket_beside_the_owners_paths(
    shell: dict[str, Any] | None, blocked: list[str]
) -> None:
    config = {**_config(), "shell": shell}
    out = _wire(config)
    assert out["shell"]["blocked_paths"] == blocked
    back = _unwire(out)
    assert (back.get("shell") or {}).get("blocked_paths") == (shell or {}).get(
        "blocked_paths"
    )


def test_unwire_restores_only_the_excludes_it_added() -> None:
    config = _config()
    config["mcp_servers"]["playwright"]["exclude_tools"] = ["browser_evaluate"]
    wired = _wire(config)
    assert wired["mcp_servers"]["playwright"]["exclude_tools"] == [
        "browser_evaluate",
        "browser_network_request",
    ]
    # A reinstall adds nothing, and still knows what the first one added.
    out = _unwire(_wire(wired))
    assert out["mcp_servers"]["playwright"]["exclude_tools"] == ["browser_evaluate"]


def test_unwire_drops_the_owners_saved_bitwarden_rules() -> None:
    wired = _wire(_config())
    wired["gate"]["approved"].append(SAVED)
    out = _unwire(wired)
    assert out["gate"] == {"approved": ["kept"]}


def test_a_playwright_reinstall_keeps_the_readback_tools_excluded() -> None:
    import playwright_tools

    host = playwright_tools.Host(Path("/n/bin"), Path("/repo/.venv/bin/python"), "b")
    installed = playwright_tools.wire({}, Path("/repo"), host)
    again = playwright_tools.wire(_wire(installed), Path("/repo"), host)
    assert again["mcp_servers"]["playwright"]["exclude_tools"] == [
        "browser_evaluate",
        "browser_network_request",
    ]
    out = _unwire(again)
    assert "exclude_tools" not in out["mcp_servers"]["playwright"]


def test_wire_tools_are_the_relay_tools() -> None:
    import bw_relay

    names = {
        tool.name
        for name, tool in vars(bw_relay).items()
        if name.startswith("VAULT_") and name.endswith("_TOOL")
    }
    assert set(bw_install.TOOLS) == names


def test_wire_extends_only_an_existing_screen_list() -> None:
    config = {**_config(), "typesafe": {"screen_tools": ["web_*"]}}
    assert _wire(config)["typesafe"]["screen_tools"] == ["web_*", "mcp_bitwarden_*"]
    assert _wire({**_config(), "typesafe": {}})["typesafe"] == {}


def test_wire_needs_playwright() -> None:
    with pytest.raises(ValueError, match="playwright"):
        _wire({"mcp_servers": {}})
    with pytest.raises(ValueError, match="playwright"):
        _wire({})


def test_a_playwright_reinstall_keeps_the_moved_tab_socket() -> None:
    import playwright_tools

    host = playwright_tools.Host(Path("/n/bin"), Path("/repo/.venv/bin/python"), "b")
    installed = playwright_tools.wire({}, Path("/repo"), host)
    wired = _wire(installed)
    again = playwright_tools.wire(wired, Path("/repo"), host)
    env = again["mcp_servers"]["playwright"]["env"]
    assert env["TAB_SOCKET"] == "/opt/chief-bitwarden/tabs/tabs.sock"
    assert env["TAB_SOCKET_GROUP"] == "_bwaccess"
    assert again["mcp_servers"]["bitwarden"] == wired["mcp_servers"]["bitwarden"]
    # and bitwarden's uninstall still puts it back
    env = _unwire(again)["mcp_servers"]["playwright"]["env"]
    assert env == installed["mcp_servers"]["playwright"]["env"]


def test_unwire_undoes_wire() -> None:
    config = {**_config(), "typesafe": {"screen_tools": ["web_*"]}}
    out = _unwire(_wire(config))
    assert out == config


def test_unwire_without_playwright_still_removes_bitwarden() -> None:
    wired = _wire(_config())
    del wired["mcp_servers"]["playwright"]
    out = _unwire(wired)
    assert "bitwarden" not in out["mcp_servers"]
    assert out["gate"]["approved"] == ["kept"]


def test_layout_command_prints_lines_a_shell_can_eval() -> None:
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "layout", "--platform", "darwin"],
        capture_output=True,
        text=True,
        check=True,
    )
    values = dict(line.split("=", 1) for line in done.stdout.splitlines())
    assert values["BASE"] == "/usr/local/chief-bitwarden"
    assert values["BROKER_SOCKET"] == "/usr/local/chief-bitwarden/sock/broker.sock"
    assert values["BROKER_USER"] == "_bwbroker"
    assert values["ACCESS_GROUP"] == "_bwaccess"


def test_wire_command_rewrites_config_yaml(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(_config()))
    assert bw_install.main(["wire", str(tmp_path)]) == 0
    wired = yaml.safe_load(path.read_text())
    assert wired["mcp_servers"]["bitwarden"]["command"][0] == sys.executable
    assert bw_install.main(["unwire", str(tmp_path)]) == 0
    assert "bitwarden" not in yaml.safe_load(path.read_text())["mcp_servers"]


def test_credentials_are_never_read_without_a_terminal(tmp_path: Path) -> None:
    target = tmp_path / "credentials.json"
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "write-credentials", str(target)],
        input="a\nb\nc\n",
        capture_output=True,
        text=True,
        start_new_session=True,  # no controlling terminal
    )
    assert done.returncode == 2
    assert "terminal" in done.stderr
    assert not target.exists()


def _locked_tree(names: list[str]) -> dict[str, dict[str, Any]]:
    """``uv.lock``'s packages for ``names`` and everything they depend on."""
    lock = tomllib.loads((repo_root() / "uv.lock").read_text())
    packages = {package["name"]: package for package in lock["package"]}
    tree: dict[str, dict[str, Any]] = {}
    todo = list(names)
    while todo:
        name = todo.pop()
        if name not in tree:
            tree[name] = packages[name]
            todo += [dep["name"] for dep in tree[name].get("dependencies", [])]
    return tree


def test_broker_requirements_pin_the_whole_tree_with_hashes() -> None:
    text = (repo_root() / "bitwarden" / "broker-requirements.txt").read_text()
    lines = text.replace("\\\n", " ").splitlines()
    pinned = {}
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)==([^ ;]+)", line)
        assert match, f"not pinned: {line}"
        hashes = set(re.findall(r"--hash=(sha256:[0-9a-f]{64})", line))
        pinned[match[1].lower()] = (match[2], hashes)

    tree = _locked_tree(["httpx", "websockets"])
    assert set(pinned) == set(tree)
    for name, (pin, hashes) in pinned.items():
        package = tree[name]
        files = [*package.get("wheels", []), package["sdist"]]
        assert pin == package["version"], name
        # PyPI also has builds for older Pythons, which uv.lock leaves out.
        assert {f["hash"] for f in files} <= hashes, name


def test_the_bw_cli_tree_is_locked_with_integrity_hashes() -> None:
    directory = repo_root() / "bitwarden" / "bw-cli"
    manifest = json.loads((directory / "package.json").read_text())
    pin = manifest["dependencies"]["@bitwarden/cli"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", pin)  # exact, not a range
    packages = json.loads((directory / "package-lock.json").read_text())["packages"]
    assert packages.pop("")["dependencies"] == manifest["dependencies"]
    assert packages["node_modules/@bitwarden/cli"]["version"] == pin
    for name, package in packages.items():
        assert package["resolved"].startswith("https://registry.npmjs.org/"), name
        assert package["integrity"].startswith("sha512-"), name


def test_the_root_install_takes_only_what_the_locks_hash() -> None:
    script = (repo_root() / "bitwarden" / "root_install.sh").read_text()
    script = script.replace("\\\n", " ")
    (pip,) = [line for line in script.splitlines() if '/pip" install' in line]
    assert "--require-hashes" in pip
    # An sdist would fetch its build tools unhashed, and run them as root.
    assert "--only-binary :all:" in pip
    (npm,) = [line for line in script.splitlines() if line.startswith("npm ")]
    assert npm.startswith("npm ci ") and "--ignore-scripts" in npm


def test_no_broker_approval_code_remains() -> None:
    """Approvals are chief's gate's now (#44): no page, PIN or Tailscale left."""
    package = repo_root() / "bitwarden"
    files = [
        path
        for path in package.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    ]
    assert not [path for path in files if path.name.startswith("bw_approval")]
    gone = re.compile(
        r"tailscale|approval-url|approval_url|approval-port|set-pin|bw_approval", re.I
    )
    # ``data/`` is the Public Suffix List, verbatim: it names Tailscale's domains.
    left = [
        str(path.relative_to(package))
        for path in files
        if path.relative_to(package).parts[0] not in ("docs", "data")
        and gone.search(path.read_text(errors="replace"))
    ]
    assert left == []
