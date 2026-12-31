"""Native pytest plugin exposing the ``undo_verifier`` fixture and ``undo_verify`` marker."""

from __future__ import annotations

import asyncio
import copy
import inspect
from dataclasses import dataclass
from typing import Any, Callable

from .redact import scrub_text
from .undoable import _prepare_callback_call

try:
    import pytest
except ImportError:  # pragma: no cover - pytest is only needed when running under pytest
    pytest = None  # type: ignore[assignment]


class UndoVerificationError(AssertionError):
    """Raised when ``undo_verifier`` detects a missing mutation or failed S0 -> S1 -> S2 restoration."""


@dataclass(frozen=True)
class UndoVerificationResult:
    """Captured states from an ``S0 -> S1 -> S2`` undo verification run."""

    s0: Any
    s1: Any
    s2: Any
    action_result: Any = None
    restored: bool = True


def _run_maybe_async(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


class UndoVerifier:
    """Verifies ``S0 -> S1 -> S2`` state restoration for ``@sagad.undoable`` or probe/act/revert tuples."""

    def verify(
        self,
        target: Callable[..., Any],
        *args: Any,
        probe: Callable[..., Any] | None = None,
        revert: Callable[..., Any] | None = None,
        require_mutation: bool = True,
        **kwargs: Any,
    ) -> UndoVerificationResult:
        """Execute probe (S0) -> act -> probe (S1) -> revert -> probe (S2) and assert S2 == S0."""
        spec = getattr(target, "_sagad_undoable", None)

        if isinstance(spec, dict):
            fn_sig: inspect.Signature = spec["sig"]
            probe_fn = probe or spec.get("probe")
            revert_fn = revert or spec.get("revert")
            if probe_fn is None:
                raise ValueError("undo_verifier requires a probe= callback on @undoable or passed explicitly")
            if revert_fn is None:
                raise ValueError("undo_verifier requires a revert= callback on @undoable or passed explicitly")

            p_args, p_kwargs = _prepare_callback_call(probe_fn, fn_sig, args, kwargs, include_result=False)
            s0 = copy.deepcopy(_run_maybe_async(probe_fn, *p_args, **p_kwargs))
            action_result = _run_maybe_async(target, *args, **kwargs)
            s1 = copy.deepcopy(_run_maybe_async(probe_fn, *p_args, **p_kwargs))

            if require_mutation and s1 == s0:
                raise UndoVerificationError(
                    f"undo_verify failed: action did not mutate probed state (S0 == S1 == {scrub_text(repr(s0))})"
                )

            r_args, r_kwargs = _prepare_callback_call(
                revert_fn,
                fn_sig,
                args,
                kwargs,
                result=action_result,
                include_result=True,
            )
            _run_maybe_async(revert_fn, *r_args, **r_kwargs)
            s2 = copy.deepcopy(_run_maybe_async(probe_fn, *p_args, **p_kwargs))
        else:
            if probe is None or revert is None:
                raise ValueError("Plain callables require explicit probe= and revert= callbacks")
            s0 = copy.deepcopy(_run_maybe_async(probe))
            action_result = _run_maybe_async(target, *args, **kwargs)
            s1 = copy.deepcopy(_run_maybe_async(probe))

            if require_mutation and s1 == s0:
                raise UndoVerificationError(
                    f"undo_verify failed: action did not mutate probed state (S0 == S1 == {scrub_text(repr(s0))})"
                )

            _run_maybe_async(revert, action_result)
            s2 = copy.deepcopy(_run_maybe_async(probe))

        if s2 != s0:
            raise UndoVerificationError(
                "undo_verify failed: state not restored after undo "
                f"(S0={scrub_text(repr(s0))}, S1={scrub_text(repr(s1))}, S2={scrub_text(repr(s2))})"
            )

        return UndoVerificationResult(s0=s0, s1=s1, s2=s2, action_result=action_result, restored=True)


def pytest_configure(config: Any) -> None:
    """Register the ``undo_verify`` marker cleanly with pytest."""
    config.addinivalue_line(
        "markers",
        "undo_verify(target=None, ...): verify S0 -> S1 -> S2 state restoration using Sagad undo_verifier.",
    )


if pytest is not None:

    @pytest.fixture
    def undo_verifier(request: Any) -> UndoVerifier:
        """Provide an ``UndoVerifier`` instance and run declarative ``@pytest.mark.undo_verify`` checks if given."""
        verifier = UndoVerifier()
        marker = request.node.get_closest_marker("undo_verify")
        if marker is not None:
            target = marker.args[0] if marker.args else marker.kwargs.get("target")
            if target is not None:
                call_args = tuple(marker.kwargs.get("args", ()))
                call_kwargs = dict(marker.kwargs.get("kwargs", {}))
                verifier.verify(
                    target,
                    *call_args,
                    probe=marker.kwargs.get("probe"),
                    revert=marker.kwargs.get("revert"),
                    require_mutation=marker.kwargs.get("require_mutation", True),
                    **call_kwargs,
                )
        return verifier
