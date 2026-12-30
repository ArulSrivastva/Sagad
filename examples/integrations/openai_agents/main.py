"""Dispatch a sample tool call against a local Sagad sandbox."""

import os
import asyncio
import json

from agents import function_tool
from agents.tool_context import ToolContext
from sagad import AwaitingGateError, SagadClient


def dispute_order(order_id: str) -> str:
    """Mark a sandbox order as disputed."""
    client = SagadClient(
        gateway_url=os.getenv("SAGAD_GATEWAY_URL", "http://127.0.0.1:8080"),
        agent_token=os.environ["SAGAD_AGENT_TOKEN"],
    )
    with client.run(run_id=os.getenv("SAGAD_RUN_ID")):
        try:
            result = client.call_tool("postgres.orders.update_status", {
                "order_id": order_id, "new_status": "disputed",
            })
        except AwaitingGateError as exc:
            return f"AWAITING_GATE: pause and inspect with sagactl diff {exc.run_id}"
        return result.state


if __name__ == "__main__":
    tool = function_tool(dispute_order, failure_error_function=None)
    args = json.dumps({"order_id": "ord_8821"})
    context = ToolContext(context=None, tool_name=tool.name,
                          tool_call_id="call_1", tool_arguments=args)
    print(asyncio.run(tool.on_invoke_tool(context, args)))
