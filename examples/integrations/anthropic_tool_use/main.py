"""Dispatch a sample tool call against a local Sagad sandbox."""

import os
from anthropic.types import ToolUseBlock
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
    # In a live response, dispatch each tool_use block by its allowlisted name.
    block = ToolUseBlock(type="tool_use", id="toolu_1", name="dispute_order",
                         input={"order_id": "ord_8821"})
    if block.name == "dispute_order":
        result = dispute_order(block.input["order_id"])
        print({"type": "tool_result", "tool_use_id": block.id, "content": result})
