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
    idempotency_key: str
    simulated_error: str


def run_with_lost_response(
    fn: Callable[..., Any],
    *args: Any,
    idempotency_key: str = "sagad-lost-response-1",
    **kwargs: Any,
) -> LostResponseResult:
    """Run ``fn`` once (allowing it to commit), simulate a lost response, and retry with the same key.

    Designed for pairing with ``sagactl writes check --fault lost-response`` or
    Postgres trigger journals so duplicate writes become immediately visible.
    """
    call_kwargs = dict(kwargs)
    call_kwargs.setdefault("idempotency_key", idempotency_key)

    first_result = fn(*args, **call_kwargs)
    sim_err = TimeoutError("sagad simulated lost response after commit")
    retry_result = fn(*args, **call_kwargs)
    return LostResponseResult(
        first_result=first_result,
        retry_result=retry_result,
        retried=True,
        idempotency_key=call_kwargs["idempotency_key"],
        simulated_error=str(sim_err),
    )
