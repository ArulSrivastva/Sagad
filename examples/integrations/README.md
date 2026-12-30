# Route a tool call through Sagad

Each example dispatches a sample model response without calling a model. It
**writes to order ord_8821** through the gateway. Use the local quickstart
sandbox only. Start Docker and run these commands from the repository root
with Python 3.11 or newer.

```bash
docker compose -f examples/quickstart/docker-compose.yml up -d --build
python3 -m venv .venv
source .venv/bin/activate
python -m pip install langgraph openai-agents anthropic
export PYTHONPATH="$PWD/sdks/python/src"
export SAGAD_GATEWAY_URL=http://127.0.0.1:8080
read -rs -p "Local SAGAD_AGENT_TOKEN from the quickstart compose file: " SAGAD_AGENT_TOKEN
export SAGAD_AGENT_TOKEN
```

After the gateway starts, choose one example. They all request the same
status change. Each invocation starts a fresh run unless you set SAGAD_RUN_ID.

```bash
python examples/integrations/langgraph/main.py
python examples/integrations/openai_agents/main.py
python examples/integrations/anthropic_tool_use/main.py
```

LangGraph routes an AIMessage through a ToolNode. OpenAI Agents invokes a
function tool with a ToolContext. Anthropic dispatches a ToolUseBlock and
returns a matching tool_result. Each prints the gateway state. On
AWAITING_GATE, stop dispatching and inspect the run with the printed command
using your operator credentials. Keep those credentials out of the agent.

Stop the sandbox with `docker compose -f examples/quickstart/docker-compose.yml down`.
