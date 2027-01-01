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

## Pytest Plugin

`sagad` registers a native `pytest11` entry point (`sagad = "sagad.pytest_plugin"`) with no mandatory dependencies. Installing `sagad` in a pytest environment automatically exposes the `undo_verifier` fixture and the `@pytest.mark.undo_verify` marker.

If running directly from source without installing the package, register the plugin in `conftest.py`:

```python
pytest_plugins = ["sagad.pytest_plugin"]
```

`undo_verifier.verify(...)` runs `probe (S0) -> action -> probe (S1) -> revert -> probe (S2)` using deep copies of the probed state and returns an `UndoVerificationResult(s0, s1, s2, action_result, restored)`. It also accepts plain callables when `probe=` and `revert=` are passed explicitly (`probe()` takes no arguments; `revert(action_result)` receives the return value).

### Fixture Usage (Sync and Async `@undoable`)

Both synchronous and asynchronous `@undoable` functions (and callbacks) are supported:

```python
from sagad import undoable


def test_add_item_restores_state(undo_verifier) -> None:
    store = {"balance": 100, "items": ["a"]}

    def probe_state() -> dict[str, object]:
        return {"balance": store["balance"], "items": list(store["items"])}

    def revert_add(item: str, amount: int) -> None:
        store["balance"] -= amount
        store["items"].remove(item)

    @undoable(revert=revert_add, probe=probe_state)
    def add_item(item: str, amount: int) -> str:
        store["balance"] += amount
        store["items"].append(item)
        return item

    res = undo_verifier.verify(add_item, "b", amount=25)
    assert res.restored is True
    assert res.s0 == {"balance": 100, "items": ["a"]}
    assert res.s1 == {"balance": 125, "items": ["a", "b"]}
    assert res.s2 == res.s0


def test_async_undoable_restores_state(undo_verifier) -> None:
    box = {"value": 0}

    async def probe_async() -> int:
        return box["value"]

    async def revert_async(delta: int) -> None:
        box["value"] -= delta

    @undoable(revert=revert_async, probe=probe_async)
    async def inc_async(delta: int) -> int:
        box["value"] += delta
        return box["value"]

    res = undo_verifier.verify(inc_async, 7)
    assert res.s0 == 0
    assert res.s1 == 7
    assert res.s2 == 0
```

### Declarative Marker Usage

Use `@pytest.mark.undo_verify` to run verification automatically before the test body executes (when requesting the `undo_verifier` fixture). Supported marker keywords are `target`, `args`, `kwargs`, `probe`, `revert`, and `require_mutation` (defaults to `True`):

```python
import pytest


@pytest.mark.undo_verify(add_item, args=("b",), kwargs={"amount": 25})
def test_add_item_marker(undo_verifier) -> None:
    assert undo_verifier is not None
```

You can also pass `target=` as a keyword argument (`@pytest.mark.undo_verify(target=add_item, args=("b",), kwargs={"amount": 25})`), or use bare `@pytest.mark.undo_verify` and call `undo_verifier.verify(...)` inside the test body.

### Failure Modes (`UndoVerificationError`)

`UndoVerificationError` (a subclass of `AssertionError`) is raised with scrubbed state representations (`scrub_text`) in two cases:

- **No-op action** (`require_mutation=True` and `S1 == S0`): raises `undo_verify failed: action did not mutate probed state (S0 == S1 == ...)`. Pass `require_mutation=False` to skip this check.
- **Lying or partial undo** (`S2 != S0`): raises `undo_verify failed: state not restored after undo (S0=..., S1=..., S2=...)`.

```python
import pytest
from sagad import undoable
from sagad.pytest_plugin import UndoVerificationError


def test_detects_lying_partial_and_noop(undo_verifier) -> None:
    state = {"count": 10, "tag": "init"}

    def probe() -> dict[str, object]:
        return dict(state)

    @undoable(revert=lambda: None, probe=probe)
    def lying_increment() -> None:
        state["count"] += 5

    with pytest.raises(UndoVerificationError, match="state not restored"):
        undo_verifier.verify(lying_increment)

    state["count"] = 10

    def partial_revert() -> None:
        state["count"] -= 5  # forgets to restore state["tag"]

    @undoable(revert=partial_revert, probe=probe)
    def partial_mutation() -> None:
        state["count"] += 5
        state["tag"] = "mutated"

    with pytest.raises(UndoVerificationError, match="state not restored"):
        undo_verifier.verify(partial_mutation)

    @undoable(revert=lambda: None, probe=probe)
    def noop_action() -> None:
        return None

    with pytest.raises(UndoVerificationError, match="did not mutate"):
        undo_verifier.verify(noop_action)
```

Missing `probe` or `revert` callbacks raise `ValueError`.

## License

Apache-2.0
