#!/usr/bin/env python3
"""bitwarden: everything install and uninstall need that is not plain shell.

``root_install.sh`` (run by the owner, as root) takes the fixed layout, the
service files and the checks from here; ``install.sh`` (run by chief) takes the
``config.yaml`` wiring. The layout is fixed on purpose: nothing chief can write
decides where root puts things.

Stdlib-only at import (``yaml`` and ``bw_vault`` are imported only by the
commands that need them) and free of any ``chief`` import: it runs under root's
``python3`` and from the installed skill dir, and the tests import it bare.
"""

from __future__ import annotations

import argparse
import copy
import getpass
import json
import os
import plistlib
import shlex
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BROKER_USER = "_bwbroker"
ACCESS_GROUP = "_bwaccess"  # who may reach the two sockets: the broker and chief
SERVER_NAME = "bitwarden"
TOOLS = (
    "vault_list",
    "vault_fill_login",
    "vault_create_login",
    "vault_rotate",
    "vault_run_with_secret",
)
# chief's gate decides every call; the broker asks nothing. A fill is bound to
# the item's sites, so it needs no card.
APPROVED = (f"mcp_{SERVER_NAME}_vault_list", f"mcp_{SERVER_NAME}_vault_fill_login")
# "always" covers one item's secret in one exact command.
SCOPED = {
    f"mcp_{SERVER_NAME}_vault_run_with_secret": ["item", "var", "command", "field"]
}
# A card every call: each makes or changes a credential.
ALWAYS_ASK = (
    f"mcp_{SERVER_NAME}_vault_create_login",
    f"mcp_{SERVER_NAME}_vault_rotate",
)
# playwright's tools that could read a filled password back off the page (#40)
READBACK = ("browser_evaluate", "browser_network_request")
MARKER = "BW_ADDED_EXCLUDES"  # the ones wire added, so unwire removes only those
GATED_PREFIX = f"mcp_{SERVER_NAME}_"
DEFAULT_BLOCKED = ["~/.ssh"]  # core's own shell.blocked_paths, lost if we set it
SCREEN_PATTERN = f"mcp_{SERVER_NAME}_*"
# chief's env overrides that move a path. The relay is started without them, and
# needs them to wall a run off as the daemon walls off the shell.
CHIEF_PATH_ENV = (
    "CHIEF_DB_PATH",
    "CHIEF_SOCKET_PATH",
    "CHIEF_SKILLS_DIR",
    "CHIEF_AGENTS_DIR",
    "CHIEF_CLASSIFIERS_DIR",
    "CHIEF_PACKAGES_DIR",
)
MAIN_VAULT_ITEMS = 10  # this many personal logins looks like the owner's own vault
LAUNCHD_LABEL = "com.chief.bitwarden-broker"
SYSTEMD_UNIT = "chief-bitwarden.service"
CLIENT_ID_PROMPT = "chief's Bitwarden API key client_id: "
CLIENT_SECRET_PROMPT = "chief's Bitwarden API key client_secret: "
MASTER_PASSWORD_PROMPT = "chief's Bitwarden master password: "
NO_TERMINAL = (
    "this script reads chief's Bitwarden credentials from your terminal; run it "
    "yourself in a terminal"
)
# Membership of any of these is root, or one command away from it.
_ADMIN_GROUPS = frozenset(
    {"root", "sudo", "wheel", "admin", "disk", "docker", "lxd", "incus"}
    | {"incus-admin", "libvirt"}
)
_LOGIN_TYPE = 1


@dataclass(frozen=True)
class Layout:
    base: Path
    scripts: Path
    data: Path
    venv: Path
    bw: Path  # the npm prefix
    bw_bin: Path
    state: Path  # broker-only
    credentials: Path
    appdata: Path
    audit: Path
    broker_socket: Path
    tab_socket: Path  # in a directory chief owns: the browser host binds it
    install_env: Path
    service_file: Path

    def as_dict(self) -> dict[str, Path]:
        return asdict(self)


def layout(platform: str) -> Layout:
    if platform.startswith("linux"):
        base = Path("/opt/chief-bitwarden")
        service_file = Path("/etc/systemd/system") / SYSTEMD_UNIT
    elif platform == "darwin":
        base = Path("/usr/local/chief-bitwarden")
        service_file = Path("/Library/LaunchDaemons") / f"{LAUNCHD_LABEL}.plist"
    else:
        raise ValueError(f"unsupported platform {platform!r}")
    state = base / "state"
    bw = base / "bw"
    return Layout(
        base=base,
        scripts=base / "lib" / "scripts",
        data=base / "lib" / "data",  # bw_match reads it as scripts/../data
        venv=base / "venv",
        bw=bw,
        bw_bin=bw / "node_modules" / ".bin" / "bw",
        state=state,
        credentials=state / "credentials.json",
        appdata=state / "appdata",
        audit=state / "audit.jsonl",
        broker_socket=base / "sock" / "broker.sock",
        tab_socket=base / "tabs" / "tabs.sock",
        install_env=base / "install.env",
        service_file=service_file,
    )


@dataclass(frozen=True)
class BrokerOptions:
    chief_uid: int
    server_url: str
    collection: str | None
    ca_cert: Path | None


def broker_argv(lay: Layout, venv_python: Path, opts: BrokerOptions) -> list[str]:
    argv = [
        str(venv_python),
        str(lay.scripts / "bw_broker.py"),
        "--socket",
        str(lay.broker_socket),
        "--allowed-uid",
        str(opts.chief_uid),
        "--credentials",
        str(lay.credentials),
        "--bw",
        str(lay.bw_bin),
        "--server-url",
        opts.server_url,
        "--appdata",
        str(lay.appdata),
        "--tab-socket",
        str(lay.tab_socket),
        "--audit",
        str(lay.audit),
    ]
    if opts.collection:
        argv += ["--collection", opts.collection]
    if opts.ca_cert:
        argv += ["--ca-cert", str(opts.ca_cert)]
    return argv


def _literal(text: str) -> str:
    """``text`` in a unit file, where ``%`` and ``$`` would be expanded."""
    return text.replace("%", "%%").replace("$", "$$")


def systemd_unit(lay: Layout, argv: list[str], path_env: str) -> str:
    command = " ".join(_literal(shlex.quote(arg)) for arg in argv)
    path = path_env.replace("%", "%%")
    return f"""[Unit]
Description=chief bitwarden broker
After=network-online.target
Wants=network-online.target

[Service]
User={BROKER_USER}
Group={BROKER_USER}
SupplementaryGroups={ACCESS_GROUP}
UMask=0077
Environment="PATH={path}"
ExecStart={command}
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
"""


def launchd_plist(lay: Layout, argv: list[str], path_env: str) -> bytes:
    log = str(lay.state / "broker.log")
    return plistlib.dumps(
        {
            "Label": LAUNCHD_LABEL,
            "ProgramArguments": argv,
            "UserName": BROKER_USER,
            "GroupName": BROKER_USER,
            "InitGroups": True,  # how it gets _bwaccess
            "RunAtLoad": True,
            "KeepAlive": True,
            "Umask": 0o077,
            "EnvironmentVariables": {"PATH": path_env},
            "StandardErrorPath": log,
            "StandardOutPath": log,
        }
    )


def admin_reason(uid: int, groups: set[str], sudo_listing: str) -> str | None:
    """Why this user could read the broker's files anyway, or None."""
    if uid == 0:
        return "chief runs as root"
    admin = sorted(groups & _ADMIN_GROUPS)
    if admin:
        return f"chief's user is in the {', '.join(admin)} group"
    if "may run the following" in sudo_listing:
        return "chief's user has sudo rights"
    return None


def _can_write(st: os.stat_result, uid: int, gids: set[int]) -> bool:
    return bool(
        st.st_uid == uid
        or (st.st_mode & stat.S_IWGRP and st.st_gid in gids)
        or st.st_mode & stat.S_IWOTH
    )


def writable_by(path: Path, uid: int, gids: set[int]) -> bool:
    """Whether that user could change what running ``path`` runs: the file, or
    any directory on the way to it, as named or once its links are resolved."""
    named, real = path.absolute(), path.resolve()
    seen = {real, *real.parents, *named.parents}
    return any(_can_write(p.stat(), uid, gids) for p in seen)


def main_vault_warning(items: list[dict[str, Any]]) -> str | None:
    personal = sum(
        1 for i in items if i.get("type") == _LOGIN_TYPE and not i.get("organizationId")
    )
    if personal < MAIN_VAULT_ITEMS:
        return None
    return (
        f"WARNING: this account holds {personal} logins of its own, so it looks "
        "like your main vault. chief will be able to list every item in it and, "
        "with your approval, use it. Better: give chief a separate Bitwarden "
        "account, and share only the logins it needs into a shared collection."
    )


def _union(current: object, additions: list[str]) -> list[str]:
    merged = list(current) if isinstance(current, list) else []
    merged += [item for item in additions if item not in merged]
    return merged


def wire(
    config: dict[str, Any], root: Path, python: Path, lay: Layout
) -> dict[str, Any]:
    """``config`` with the relay added, the browser host's tab socket moved
    where the broker can reach it, chief's approvals set for each tool, the
    read-back tools unregistered and the broker's socket hidden from the shell
    (a copy). The relay gets ``root`` and the path overrides in this process's
    env, which is chief's when its shell runs install.sh."""
    out = copy.deepcopy(config)
    servers = out.get("mcp_servers") or {}
    playwright = servers.get("playwright")
    if not playwright:
        raise ValueError(
            "mcp_servers.playwright is not in config.yaml: install playwright first"
        )
    out["mcp_servers"] = servers

    excluded = playwright.get("exclude_tools") or []
    added = _union(_added_excludes(servers), [t for t in READBACK if t not in excluded])
    playwright["exclude_tools"] = _union(excluded, list(READBACK))

    relay = root / "skills" / SERVER_NAME / "scripts" / "bw_relay.py"
    servers[SERVER_NAME] = {
        "command": [str(python), str(relay)],
        "session_context": True,
        "env": {
            "BW_BROKER_SOCKET": str(lay.broker_socket),
            MARKER: ",".join(added),
            "BW_CHIEF_ROOT": str(root.resolve()),
            **{k: os.environ[k] for k in CHIEF_PATH_ENV if os.environ.get(k)},
        },
    }
    env = playwright["env"] = playwright.get("env") or {}
    env["TAB_SOCKET"] = str(lay.tab_socket)
    env["TAB_SOCKET_GROUP"] = ACCESS_GROUP

    gate = out["gate"] = out.get("gate") or {}
    # A bare name approves the whole tool; a saved scoped rule has a "(".
    approved = [
        rule
        for rule in gate.get("approved") or []
        if not (rule.startswith(GATED_PREFIX) and "(" not in rule)
    ]
    gate["approved"] = _union(approved, list(APPROVED))
    gate["always_scope"] = {**(gate.get("always_scope") or {}), **SCOPED}
    gate["always_ask"] = _union(gate.get("always_ask"), list(ALWAYS_ASK))

    shell = out["shell"] = out.get("shell") or {}
    blocked = shell.get("blocked_paths")
    shell["blocked_paths"] = _union(
        DEFAULT_BLOCKED if blocked is None else blocked,
        [str(lay.broker_socket.parent)],
    )
    # Only extend an explicit screen list: absent means core screens mcp_*.
    typesafe = out.get("typesafe")
    if isinstance(typesafe, dict) and "screen_tools" in typesafe:
        typesafe["screen_tools"] = _union(typesafe["screen_tools"], [SCREEN_PATTERN])
    return out


def _added_excludes(servers: dict[str, Any]) -> list[str]:
    env = (servers.get(SERVER_NAME) or {}).get("env") or {}
    return [tool for tool in str(env.get(MARKER) or "").split(",") if tool]


def unwire(config: dict[str, Any], root: Path, lay: Layout) -> dict[str, Any]:
    """``config`` without what :func:`wire` added, or the owner's saved
    bitwarden rules (a copy)."""
    out = copy.deepcopy(config)
    servers = out.get("mcp_servers") or {}
    added = _added_excludes(servers)
    servers.pop(SERVER_NAME, None)
    playwright = servers.get("playwright") or {}
    env = playwright.get("env")
    if env and env.get("TAB_SOCKET_GROUP") == ACCESS_GROUP:
        env["TAB_SOCKET"] = str(root / "data" / "playwright" / "tabs.sock")
        del env["TAB_SOCKET_GROUP"]
    if "exclude_tools" in playwright:
        kept = [t for t in playwright["exclude_tools"] or [] if t not in added]
        playwright["exclude_tools"] = kept
        if not kept:
            del playwright["exclude_tools"]

    gate = out.get("gate") or {}
    if "approved" in gate:
        gate["approved"] = [
            t for t in gate["approved"] or [] if not t.startswith(GATED_PREFIX)
        ]
    scopes = {
        tool: scope
        for tool, scope in (gate.get("always_scope") or {}).items()
        if not tool.startswith(GATED_PREFIX)
    }
    asked = [t for t in gate.get("always_ask") or [] if not t.startswith(GATED_PREFIX)]
    for key, left in (("always_scope", scopes), ("always_ask", asked)):
        if left:
            gate[key] = left
        else:
            gate.pop(key, None)

    shell = out.get("shell") or {}
    if "blocked_paths" in shell:
        socket_dir = str(lay.broker_socket.parent)
        left = [p for p in shell["blocked_paths"] or [] if p != socket_dir]
        shell["blocked_paths"] = left
        if left == DEFAULT_BLOCKED:  # the same as not saying
            del shell["blocked_paths"]
    if "shell" in out and not out["shell"]:
        del out["shell"]

    typesafe = out.get("typesafe")
    if isinstance(typesafe, dict) and "screen_tools" in typesafe:
        typesafe["screen_tools"] = [
            p for p in typesafe["screen_tools"] or [] if p != SCREEN_PATTERN
        ]
    return out


def _rewrite_config(root: Path, wiring: bool) -> int:
    import yaml

    root = root.resolve()
    path = root / "config.yaml"
    config = (yaml.safe_load(path.read_text()) if path.exists() else None) or {}
    try:
        lay = layout(sys.platform)
        if wiring:
            out = wire(config, root, Path(sys.executable), lay)
        else:
            out = unwire(config, root, lay)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    path.write_text(yaml.safe_dump(out, sort_keys=False))
    return 0


def _user_ids(user: str) -> tuple[int, set[int]]:
    import pwd

    entry = pwd.getpwnam(user)
    return entry.pw_uid, set(os.getgrouplist(user, entry.pw_gid))


def _group_name(gid: int) -> str:
    import grp

    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _admin_check(user: str) -> int:
    uid, gids = _user_ids(user)
    try:
        done = subprocess.run(
            ["sudo", "-n", "-l", "-U", user],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        listing = done.stdout
    except FileNotFoundError:
        listing = ""  # no sudo on this machine
    reason = admin_reason(uid, {_group_name(g) for g in gids}, listing)
    if reason:
        print(reason)
        return 1
    return 0


def _write_credentials(path: Path) -> int:
    # getpass falls back to stdin without a terminal; chief could feed that.
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
    except OSError:
        print(NO_TERMINAL, file=sys.stderr)
        return 2
    credentials = {
        "client_id": getpass.getpass(CLIENT_ID_PROMPT),
        "client_secret": getpass.getpass(CLIENT_SECRET_PROMPT),
        "master_password": getpass.getpass(MASTER_PASSWORD_PROMPT),
    }
    if not all(credentials.values()):
        print("all three are needed; nothing was written", file=sys.stderr)
        return 1
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(credentials, f)
    return 0


def _check_vault(args: argparse.Namespace) -> int:
    """Log in once as the broker; 1 if that fails, 3 with a warning to confirm."""
    import asyncio

    import bw_vault

    try:
        vault = bw_vault.BwVault(
            args.bw,
            args.appdata,
            args.server_url,
            bw_vault.load_credentials(args.credentials),
            0,
            ca_cert=args.ca_cert,
        )
        items = asyncio.run(vault.items_for_check())
    except Exception as exc:  # its text could hold anything but for our own
        detail = str(exc) if isinstance(exc, bw_vault.VaultUnavailable) else ""
        print(
            f"could not log in with those credentials ({detail or type(exc).__name__})",
            file=sys.stderr,
        )
        return 1
    warning = main_vault_warning(items)
    if warning:
        print(warning)
        return 3
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="bitwarden install helpers")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("layout", help="the fixed paths, for a shell to eval")
    show.add_argument("--platform", default=sys.platform)
    for name in ("wire", "unwire"):
        commands.add_parser(name, help=f"{name} ROOT/config.yaml").add_argument(
            "root", type=Path
        )
    commands.add_parser("admin-check").add_argument("user")
    trusted = commands.add_parser("trusted-binary")
    trusted.add_argument("path", type=Path)
    trusted.add_argument("user")
    commands.add_parser("write-credentials").add_argument("path", type=Path)
    service = commands.add_parser("service", help="print the unit or the plist")
    service.add_argument("--platform", default=sys.platform)
    service.add_argument("--chief-uid", type=int, required=True)
    service.add_argument("--server-url", required=True)
    service.add_argument("--collection")
    service.add_argument("--ca-cert", type=Path)
    service.add_argument("--path", required=True, help="the service's PATH")
    check = commands.add_parser("check-vault")
    check.add_argument("--credentials", type=Path, required=True)
    check.add_argument("--bw", required=True)
    check.add_argument("--server-url", required=True)
    check.add_argument("--appdata", type=Path, required=True)
    check.add_argument("--ca-cert", type=Path)
    return parser


def _service(args: argparse.Namespace) -> int:
    lay = layout(args.platform)
    options = BrokerOptions(
        args.chief_uid,
        args.server_url,
        args.collection,
        args.ca_cert,
    )
    argv = broker_argv(lay, lay.venv / "bin" / "python", options)
    if args.platform == "darwin":
        sys.stdout.buffer.write(launchd_plist(lay, argv, args.path))
    else:
        sys.stdout.write(systemd_unit(lay, argv, args.path))
    return 0


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.command == "layout":
        values: dict[str, object] = {
            **{k.upper(): v for k, v in layout(args.platform).as_dict().items()},
            "BROKER_USER": BROKER_USER,
            "ACCESS_GROUP": ACCESS_GROUP,
            "LAUNCHD_LABEL": LAUNCHD_LABEL,
            "SYSTEMD_UNIT": SYSTEMD_UNIT,
        }
        for key, value in values.items():
            print(f"{key}={shlex.quote(str(value))}")
        return 0
    if args.command in ("wire", "unwire"):
        return _rewrite_config(args.root, args.command == "wire")
    if args.command == "admin-check":
        return _admin_check(args.user)
    if args.command == "trusted-binary":
        uid, gids = _user_ids(args.user)
        if writable_by(args.path, uid, gids):
            print(f"{args.user} can change {args.path}")
            return 1
        return 0
    if args.command == "write-credentials":
        return _write_credentials(args.path)
    if args.command == "service":
        return _service(args)
    return _check_vault(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
