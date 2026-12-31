"""Tests for the native Sagad pytest plugin (undo_verifier fixture and undo_verify marker)."""

from __future__ import annotations

import sys
import tomllib
import unittest
from pathlib import Path

try:
    import pytest
except ImportError:  # CI runs unittest discovery without pytest installed
    raise unittest.SkipTest("pytest is not installed") from None

SDK_ROOT = Path(__file__).resolve().parents[1]
if str(SDK_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(SDK_ROOT / "src"))

from sagad import undoable  # noqa: E402
from sagad.pytest_plugin import UndoVerificationError  # noqa: E402


def test_pyproject_registers_pytest11_without_mandatory_deps() -> None:
    data = tomllib.loads((SDK_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["dependencies"] == []
    assert data["project"]["entry-points"]["pytest11"]["sagad"] == "sagad.pytest_plugin"


@pytest.mark.undo_verify
def test_undo_verifier_passes_on_clean_s0_s1_s2_restoration(undo_verifier) -> None:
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


def test_undo_verifier_fails_on_lying_and_partial_undos(undo_verifier) -> None:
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


def test_undo_verifier_fails_when_action_does_not_mutate_state(undo_verifier) -> None:
    state = {"x": 1}

    @undoable(revert=lambda: None, probe=lambda: dict(state))
    def noop_action() -> None:
        return None

    with pytest.raises(UndoVerificationError, match="did not mutate"):
        undo_verifier.verify(noop_action)


def test_undo_verifier_supports_async_undoable(undo_verifier) -> None:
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
