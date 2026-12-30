"""Core's real tool gate over stand-in tools, built from a wired ``config.yaml``.

The policy, rules, scope hooks and card flow are core's own; only what a tool
does and the owner's answer are the test's. Imports ``chief``, so a test checks
``core_available`` first and imports this module inside itself.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from chief.approvals import Answer, Approval
from chief.audit import AuditLog
from chief.gate import GatedTools, GatePolicy
from chief.gate_cards import Parked
from chief.gate_rules import CoreRules
from chief.hooks.registry import HookRegistry
from chief.hooks.scope import ScopeHook, scope_reader
from chief.provider.base import ToolCall, ToolSpec
from chief.tools import Tool, ToolContext, ToolRegistry

try:
    from chief.config.coerce import always_scope
except ImportError:  # core v0.28.0 and older
    from chief.config.coerce_scope import always_scope

Run = Callable[..., Awaitable[str]]
SESSION = "cli:t"
SCOPE_TIMEOUT_SECONDS = 10.0


@dataclass
class Box:
    """A gated session whose cards the test answers by hand."""

    gated: Any
    questions: list[str]
    held: list[tuple[int, Any]]
    ran: list[str]
    promoted: list[str]
    audit: Path

    async def call(self, name: str, /, **arguments: object) -> str:
        call = ToolCall(id="1", name=name, arguments=arguments)
        result: str = await self.gated.dispatch(call)
        return result

    async def settle(self, verdict: Approval = Approval.EVERYWHERE) -> str:
        """Answer the oldest open card; what its thread is woken with."""
        number, settle = self.held.pop(0)
        told: str = (await settle(number, Answer(verdict))).text
        return told

    def outcomes(self) -> list[str]:
        lines = self.audit.read_text().splitlines()
        return [json.loads(line)["outcome"] for line in lines]


def gate_from_config(
    config: dict[str, Any],
    tools: dict[str, Run],
    tmp_path: Path,
    scope: tuple[str, ScopeHook] | None = None,
    floor: tuple[Path, ...] = (),
) -> Box:
    """``config``'s ``gate`` block over ``tools`` (their gated names), with
    ``scope`` as one package's scope hook and ``floor`` as core's safety files."""
    gate = config.get("gate") or {}
    policy = GatePolicy(
        never=frozenset(gate.get("never") or []),
        approved=set(gate.get("approved") or []),
        rules=CoreRules(
            instance=tmp_path,
            floor_paths=floor,
            always_ask=frozenset(gate.get("always_ask") or []),
        ),
        always_scope=always_scope(gate.get("always_scope") or {}),
    )
    questions: list[str] = []
    held: list[tuple[int, Any]] = []
    ran: list[str] = []
    promoted: list[str] = []

    registry = ToolRegistry()
    for name, run in tools.items():

        async def counted(_name: str = name, _run: Run = run, **kwargs: Any) -> str:
            ran.append(_name)
            return await _run(**kwargs)

        spec = ToolSpec(name=name, description=".", parameters={})
        registry.register(Tool(spec, counted))

    def on_always(rule: str) -> None:
        promoted.append(rule)
        policy.allow_always(rule)

    async def ask(context: Any, question: str) -> Approval:
        raise AssertionError("every card here is parked")

    async def park(
        context: Any,
        question: Callable[[int], str],
        settle: Callable[..., Any],
        notice: str,
        call: str,
    ) -> Parked:
        number = len(questions) + 1
        questions.append(question(number))
        held.append((number, settle))
        return Parked(number, held=False)

    hooks = HookRegistry()
    if scope is not None:
        hooks.register_scope(*scope)
    audit = tmp_path / "gate-audit.jsonl"
    gated = GatedTools(
        registry=registry,
        policy=policy,
        audit=AuditLog(audit),
        context=ToolContext(thread_key=SESSION, channel="cli"),
        ask=ask,
        park=park,
        on_always=on_always,
        scope=scope_reader(hooks, SCOPE_TIMEOUT_SECONDS, logging.getLogger(__name__)),
    )
    return Box(gated, questions, held, ran, promoted, audit)
