"""The owner's phone, for tests: a Chrome tab with a virtual passkey
authenticator, and the approval page served for it to visit."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from typing import Any

import cdp_client
import uvicorn
from starlette.types import ASGIApp


class Phone:
    """One tab. Its authenticator, and so any passkey it enrols, lives with it."""

    def __init__(self, cdp_port: int, target: str, conn: Any) -> None:
        self._port = cdp_port
        self._target = target
        self._conn = conn

    @classmethod
    async def open(cls, cdp_port: int) -> Phone:
        target = await cdp_client.create_tab(cdp_port, "about:blank")
        url = await cdp_client.page_ws_url(cdp_port, target)
        conn = await cdp_client.CdpConnection.open(url)
        await conn.send("WebAuthn.enable", {"enableUI": False})
        await conn.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        return cls(cdp_port, target, conn)

    async def visit(self, url: str) -> None:
        await self._conn.send("Page.navigate", {"url": url})
        loaded = f"document.readyState === 'complete' && location.href === {url!r}"
        async with asyncio.timeout(20):
            while True:
                with contextlib.suppress(cdp_client.CdpError, AssertionError):
                    if await self.run(loaded):
                        return
                await asyncio.sleep(0.05)

    async def run(self, expression: str) -> Any:
        """Evaluate as if the owner had tapped; a thrown error fails."""
        result = await self._conn.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": True,
                "userGesture": True,
                "returnByValue": True,
            },
        )
        if "exceptionDetails" in result:
            raise AssertionError(json.dumps(result["exceptionDetails"]))
        return result["result"].get("value")

    async def close(self) -> None:
        await self._conn.close()
        await cdp_client.close_tab(self._port, self._target)


@contextlib.asynccontextmanager
async def served(app: ASGIApp, port: int) -> AsyncIterator[None]:
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            access_log=False,
            log_config=None,
            lifespan="off",
        )
    )
    task = asyncio.create_task(server.serve())
    async with asyncio.timeout(10):
        while not server.started:
            assert not task.done(), "the page server exited"
            await asyncio.sleep(0.02)
    try:
        yield
    finally:
        server.should_exit = True
        await task
