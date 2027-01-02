"""Lost-response fault helper for write-diff testing in Python."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class LostResponseResult:
    """Outcome of executing a write callable under a simulated lost-response fault."""

    first_result: Any
    retry_result: Any
    retried: bool
    verdict: str  # "COMPLETED" or "NO_RETRY"
    idempotency_key: str
    simulated_error: str
    retry_error: str = ""


def run_with_lost_response(
    fn: Callable[..., Any],
    *args: Any,
    idempotency_key: str = "sagad-lost-response-1",
    **kwargs: Any,
) -> LostResponseResult:
    """Run ``fn`` once (allowing it to commit), simulate a lost response, and retry with the same key.

    If the retry raises or does not complete, returns ``verdict="NO_RETRY"`` and
    ``retried=False`` rather than falsely reporting success.
    """
    call_kwargs = dict(kwargs)
    call_kwargs.setdefault("idempotency_key", idempotency_key)

    first_result = fn(*args, **call_kwargs)
    sim_err = TimeoutError("sagad simulated lost response after commit")
    try:
        retry_result = fn(*args, **call_kwargs)
    except BaseException as exc:  # noqa: BLE001
        return LostResponseResult(
            first_result=first_result,
            retry_result=None,
            retried=False,
            verdict="NO_RETRY",
            idempotency_key=call_kwargs["idempotency_key"],
            simulated_error=str(sim_err),
            retry_error=f"{type(exc).__name__}: {exc}",
        )
    return LostResponseResult(
        first_result=first_result,
        retry_result=retry_result,
        retried=True,
        verdict="COMPLETED",
        idempotency_key=call_kwargs["idempotency_key"],
        simulated_error=str(sim_err),
    )
