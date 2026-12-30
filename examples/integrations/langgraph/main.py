"""Dispatch a sample tool call against a local Sagad sandbox."""

import os
from langchain_core.messages import AIMessage
from langgraph.graph import MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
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
    node = ToolNode([dispute_order], handle_tool_errors=False)
    message = AIMessage(content="", tool_calls=[
        {"name": "dispute_order", "args": {"order_id": "ord_8821"}, "id": "call_1"}
    ])
    graph = StateGraph(MessagesState)
    graph.add_node("tools", node)
    graph.set_entry_point("tools")
    print(graph.compile().invoke({"messages": [message]})["messages"][-1].content)
