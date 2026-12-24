# sagad (Python SDK)

Zero-dependency Python client SDK for the [Sagad](https://github.com/ArulSrivastva/Sagad) MCP `2026-07-28` gateway.

## Installation

```bash
pip install sagad
```

## Quick Start

```python
from sagad import SagadClient

client = SagadClient("http://127.0.0.1:8080/mcp", token="your-agent-token")
with client.run("run_123"):
    result = client.call_tool("update_ticket", {"ticket_id": "tkt_1", "status": "closed"})
```

## License

Apache-2.0
