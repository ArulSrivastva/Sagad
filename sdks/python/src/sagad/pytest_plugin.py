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


@dataclass(frozen=True)
class RetryVerificationResult:
    """Captured states from a timeout/retry duplicate-write verification run."""

    s0: Any
    s1: Any
    s1_retry: Any
    s2: Any = None
    canary_before: Any = None
    canary_after: Any = None
    idempotency_key: str = ""
    action_result: Any = None
    retry_result: Any = None
    passed: bool = True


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

    def verify_retry(
        self,
        target: Callable[..., Any],
        *args: Any,
        probe: Callable[..., Any],
        idempotency_key: str = "sagad-retry-check-1",
        canary_probe: Callable[..., Any] | None = None,
        revert: Callable[..., Any] | None = None,
        require_mutation: bool = True,
        **kwargs: Any,
    ) -> RetryVerificationResult:
        """Verify that retrying a write with the same idempotency_key does not mutate twice.

        Executes:
        1. Read baseline target state ``S0`` (and optional canary ``C0``).
        2. Call ``target(..., idempotency_key=...)`` and read ``S1``.
        3. Call ``target(..., idempotency_key=...)`` again (simulating retry after timeout)
           and read ``S1_retry``. Assert ``S1_retry == S1`` and ``canary_probe() == C0``.
        4. If ``revert`` is supplied, undo and assert ``S2 == S0``.
        """
        call_kwargs = dict(kwargs)
        call_kwargs.setdefault("idempotency_key", idempotency_key)

        s0 = copy.deepcopy(_run_maybe_async(probe))
        c0 = copy.deepcopy(_run_maybe_async(canary_probe)) if canary_probe is not None else None

        first_res = _run_maybe_async(target, *args, **call_kwargs)
        s1 = copy.deepcopy(_run_maybe_async(probe))
        if require_mutation and s1 == s0:
            raise UndoVerificationError(
                f"verify_retry failed: action did not mutate probed state (S0 == S1 == {scrub_text(repr(s0))})"
            )

        retry_res = _run_maybe_async(target, *args, **call_kwargs)
        s1_retry = copy.deepcopy(_run_maybe_async(probe))
        if s1_retry != s1:
            raise UndoVerificationError(
                "verify_retry failed: duplicate write detected on retry "
                f"(S1={scrub_text(repr(s1))}, S1_retry={scrub_text(repr(s1_retry))})"
            )

        c1 = None
        if canary_probe is not None:
            c1 = copy.deepcopy(_run_maybe_async(canary_probe))
            if c1 != c0:
                raise UndoVerificationError(
                    "verify_retry failed: untouched canary record mutated "
                    f"(C0={scrub_text(repr(c0))}, C1={scrub_text(repr(c1))})"
                )

        s2 = None
        if revert is not None:
            _run_maybe_async(revert, first_res)
            s2 = copy.deepcopy(_run_maybe_async(probe))
            if s2 != s0:
                raise UndoVerificationError(
                    "verify_retry failed: state not restored after undo "
                    f"(S0={scrub_text(repr(s0))}, S1={scrub_text(repr(s1))}, S2={scrub_text(repr(s2))})"
                )

        return RetryVerificationResult(
            s0=s0,
            s1=s1,
            s1_retry=s1_retry,
            s2=s2,
            canary_before=c0,
            canary_after=c1,
            idempotency_key=call_kwargs["idempotency_key"],
            action_result=first_res,
            retry_result=retry_res,
            passed=True,
        )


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
