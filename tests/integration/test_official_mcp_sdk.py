"""End-to-end integration test using the official MCP Python SDK against live sagad."""

from __future__ import annotations

import asyncio
import json
import os
import sys

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def run_check(url: str, token: str) -> None:
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient(headers=headers) as http_client:
        async with streamable_http_client(url, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                server_info = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)
                assert server_info is not None and server_info.name == "sagad", f"unexpected serverInfo: {server_info}"

                tools_resp = await session.list_tools()
                tool_names = [t.name for t in tools_resp.tools]
                assert len(tool_names) >= 1, f"expected at least 1 tool, got {tool_names}"

                # Multi-step sequence in a single session should share one run_id.
                res1 = await session.call_tool(
                    "stripe.customer_balance.credit",
                    {
                        "customer_id": "cus_McpSdk1",
                        "amount_cents": 2500,
                        "currency": "usd",
                        "reason": "MCP SDK e2e step 1",
                    },
                )
                assert not getattr(res1, "is_error", getattr(res1, "isError", False)), f"step 1 returned error: {res1}"
                text1 = json.loads(res1.content[0].text)
                run1 = text1.get("run_id")
                assert run1, f"missing run_id in {text1}"

                res2 = await session.call_tool(
                    "stripe.customer_balance.credit",
                    {
                        "customer_id": "cus_McpSdk1",
                        "amount_cents": 1500,
                        "currency": "usd",
                        "reason": "MCP SDK e2e step 2",
                    },
                )
                assert not getattr(res2, "is_error", getattr(res2, "isError", False)), f"step 2 returned error: {res2}"
                text2 = json.loads(res2.content[0].text)
                assert text2.get("run_id") == run1, f"expected shared run_id {run1}, got {text2.get('run_id')}"
                assert text2.get("step_seq", 0) > text1.get("step_seq", 0), "expected incrementing step_seq"

                print(f"OK: official MCP SDK verified (run_id={run1}, steps={text1['step_seq']},{text2['step_seq']})")


def main() -> int:
    url = os.environ.get("SAGAD_LIVE_MCP_URL", "http://127.0.0.1:8080/mcp")
    token = os.environ.get("SAGAD_AGENT_TOKEN", "quickstart-agent-token")
    base = url.removesuffix("/mcp")
    r = httpx.get(f"{base}/healthz", timeout=5.0)
    r.raise_for_status()
    asyncio.run(run_check(url, token))
    return 0


if __name__ == "__main__":
    sys.exit(main())
