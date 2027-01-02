"""Zero-YAML transactional `@undoable(revert=...)` decorator and async-safe context managers."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, TypeVar

from .errors import SagadError
from .redact import scrub_any, scrub_text

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class LeftoversReport:
    """Structured report emitted when a rollback partially fails."""

    target: str = ""
    reason_code: str = ""
    undone: list[str] = field(default_factory=list)
    failed_undos: list[str] = field(default_factory=list)
    residual_diffs: list[dict[str, str]] = field(default_factory=list)
    human_instructions: list[str] = field(default_factory=list)

    def scrub(self) -> LeftoversReport:
        """Return a redacted copy safe for logs, exceptions, and CI artifacts."""
        return LeftoversReport(
            target=scrub_text(self.target),
            reason_code=scrub_text(self.reason_code),
            undone=[scrub_text(u) for u in self.undone],
            failed_undos=[scrub_text(f) for f in self.failed_undos],
            residual_diffs=[
                {k: scrub_text(str(v)) for k, v in d.items()}
                for d in self.residual_diffs
            ],
            human_instructions=[scrub_text(h) for h in self.human_instructions],
        )

    def to_dict(self) -> dict[str, Any]:
        s = self.scrub()
        return {
            "target": s.target,
            "reason_code": s.reason_code,
            "undone": s.undone,
            "failed_undos": s.failed_undos,
            "residual_diffs": s.residual_diffs,
            "human_instructions": s.human_instructions,
        }

    def format_text(self) -> str:
        s = self.scrub()
        lines = [f"Leftovers Report ({s.target or 'python-tx'})"]
        if s.reason_code:
            lines.append(f"Reason: {s.reason_code}")
        lines.append("What was undone:")
        lines.extend([f"  - {u}" for u in s.undone] or ["  - (none)"])
        lines.append("What failed to undo:")
        lines.extend([f"  - {f}" for f in s.failed_undos] or ["  - (none)"])
        if s.residual_diffs:
            lines.append("Residual state diffs:")
            for diff in s.residual_diffs:
                lines.append(f"  - expected={diff.get('want')} actual={diff.get('got')}")
        if s.human_instructions:
            lines.append("Recommended human action:")
            lines.extend([f"  - {instr}" for instr in s.human_instructions])
        return "\n".join(lines)


class SagaRollbackError(SagadError):
    """Raised when one or more revert callbacks fail during LIFO rollback."""

    def __init__(
        self,
        message: str,
        leftovers: LeftoversReport,
        cause: BaseException | None = None,
    ) -> None:
        clean_leftovers = leftovers.scrub()
        clean_msg = scrub_text(message)
        super().__init__(clean_msg, code=-32007, data=clean_leftovers.to_dict())
        self.leftovers = clean_leftovers
        self.cause = cause


@dataclass
class _RecordedStep:
    step_name: str
    fn_sig: inspect.Signature
    args: tuple[Any, ...]
    kwargs: dict[str, Any]
    result: Any
    pre_state: Any
    revert_fn: Callable[..., Any]
    probe_fn: Callable[..., Any] | None
    on_leftover: str
    status: str = "COMMITTED"
    call_key: str = ""
    revert_on_uncertain: bool = False
    error_text: str = ""


@dataclass(frozen=True)
class RevertRetryPolicy:
    """Bounded exponential backoff and per-attempt timeout policy for async revert callbacks."""

    max_attempts: int = 1
    base_delay_s: float = 0.05
    max_delay_s: float = 2.0
    backoff_factor: float = 2.0
    attempt_timeout_s: float | None = None
    retry_on: tuple[type[BaseException], ...] = (
        TimeoutError,
        ConnectionError,
        OSError,
        asyncio.TimeoutError,
    )
    should_retry: Callable[[BaseException], bool] | None = None

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.base_delay_s < 0:
            raise ValueError("base_delay_s must be >= 0")
        if self.max_delay_s < 0:
            raise ValueError("max_delay_s must be >= 0")
        if self.backoff_factor < 1.0:
            raise ValueError("backoff_factor must be >= 1.0")
        if self.attempt_timeout_s is not None and self.attempt_timeout_s <= 0:
            raise ValueError("attempt_timeout_s must be > 0 when set")

    def delay_for_attempt(self, attempt: int) -> float:
        """Compute bounded backoff delay (in seconds) after a failed 1-indexed attempt."""
        if attempt < 1 or self.base_delay_s == 0 or self.max_delay_s == 0:
            return 0.0
        raw = self.base_delay_s * (self.backoff_factor ** (attempt - 1))
        return min(self.max_delay_s, raw)

    def is_retryable(self, exc: BaseException) -> bool:
        """Return True iff exc is a transient Exception eligible for retry (never CancelledError)."""
        if isinstance(exc, asyncio.CancelledError) or not isinstance(exc, Exception):
            return False
        if self.should_retry is not None:
            return bool(self.should_retry(exc))
        return isinstance(exc, self.retry_on)


async def run_async_revert_with_retry(
    fn: Callable[[], Any],
    policy: RevertRetryPolicy | None = None,
    *,
    sleep_fn: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> tuple[Any, int]:
    """Execute a sync or async revert callable with bounded retry/backoff and optional timeout.

    Returns ``(result, attempts_used)``. ``asyncio.CancelledError`` is never caught or retried.
    """
    eff = policy or RevertRetryPolicy()
    for attempt in range(1, eff.max_attempts + 1):
        try:
            res = fn()
            if inspect.isawaitable(res):
                if eff.attempt_timeout_s is not None:
                    res = await asyncio.wait_for(res, timeout=eff.attempt_timeout_s)
                else:
                    res = await res
            return res, attempt
        except asyncio.CancelledError:
            raise
        except BaseException as exc:  # noqa: BLE001
            if attempt >= eff.max_attempts or not eff.is_retryable(exc):
                raise
            delay = eff.delay_for_attempt(attempt)
            if delay > 0:
                await sleep_fn(delay)
    raise AssertionError("unreachable")  # pragma: no cover


class _UndoStack:
    def __init__(
        self,
        name: str = "UndoContext",
        retry_policy: RevertRetryPolicy | None = None,
    ) -> None:
        self.name = name
        self.retry_policy = retry_policy
        self.steps: list[_RecordedStep] = []
        self.dedup_cache: dict[tuple[str, str], Any] = {}
        self.rolled_back = False

    def lookup_cached(self, step_name: str, call_key: str) -> tuple[bool, Any]:
        k = (step_name, call_key)
        if k in self.dedup_cache:
            return True, self.dedup_cache[k]
        return False, None

    def append_step(self, step: _RecordedStep) -> None:
        self.steps.append(step)

    def mark_committed(self, step: _RecordedStep, result: Any) -> None:
        step.result = result
        step.status = "COMMITTED"
        if step.call_key:
            self.dedup_cache[(step.step_name, step.call_key)] = result

    def mark_uncertain_error(self, step: _RecordedStep, exc: BaseException) -> None:
        step.status = "UNCERTAIN_AFTER_ERROR"
        step.error_text = scrub_text(f"{type(exc).__name__}: {exc}")


_current_undo_stack: contextvars.ContextVar[_UndoStack | None] = contextvars.ContextVar(
    "sagad_python_undo_stack", default=None
)


def _bind_call_args(fn_sig: inspect.Signature, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    bound = fn_sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


def _prepare_callback_call(
    cb: Callable[..., Any],
    step_sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    result: Any = None,
    pre_state: Any = None,
    include_result: bool = False,
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    cb_sig = inspect.signature(cb)
    params = cb_sig.parameters
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    has_varpos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values())

    if len(params) == 0:
        return (), {}

    named_args = _bind_call_args(step_sig, args, kwargs)
    if include_result:
        if "result" not in named_args:
            named_args["result"] = result
        if "pre_state" not in named_args:
            named_args["pre_state"] = pre_state

    if has_varpos and has_varkw:
        return args, kwargs
    if has_varkw:
        return (), named_args

    call_kwargs: dict[str, Any] = {}
    for pname, param in params.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if pname in named_args:
            call_kwargs[pname] = named_args[pname]
        elif include_result and len(params) == 1 and param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            return (result,), {}
    return (), call_kwargs


def _record_uncertain_without_probe(
    step: _RecordedStep,
    failed_undos: list[str],
    residual_diffs: list[dict[str, str]],
    instructions: list[str],
) -> None:
    detail = step.error_text or "raised before returning"
    failed_undos.append(f"{step.step_name}: UNKNOWN_STATE_AFTER_ERROR ({detail})")
    residual_diffs.append({"want": "KNOWN_STATE", "got": "UNKNOWN_STATE_AFTER_ERROR"})
    if step.on_leftover:
        instructions.append(step.on_leftover)
    else:
        instructions.append("Verify external target state manually before retrying or rolling back.")


def _record_uncertain_probe_failure(
    step: _RecordedStep,
    probe_exc: BaseException,
    failed_undos: list[str],
    residual_diffs: list[dict[str, str]],
    instructions: list[str],
) -> None:
    failed_undos.append(f"{step.step_name}: probe failed after error ({probe_exc}) -> UNKNOWN")
    residual_diffs.append({"want": repr(scrub_any(step.pre_state)), "got": "UNKNOWN"})
    if step.on_leftover:
        instructions.append(step.on_leftover)
    else:
        instructions.append("Verify external target state manually before retrying or rolling back.")


def _raise_if_rollback_failed(
    stack: _UndoStack,
    cause: BaseException | None,
    undone: list[str],
    failed_undos: list[str],
    residual_diffs: list[dict[str, str]],
    instructions: list[str],
    has_unknown: bool,
) -> None:
    if not failed_undos:
        return
    reason_code = "UNKNOWN_STATE_AFTER_ERROR" if has_unknown else "ROLLBACK_PARTIAL_FAILURE"
    rep = LeftoversReport(
        target=stack.name,
        reason_code=reason_code,
        undone=undone,
        failed_undos=failed_undos,
        residual_diffs=residual_diffs,
        human_instructions=instructions,
    ).scrub()
    raise SagaRollbackError(
        f"rollback failed ({reason_code}) across {len(failed_undos)} step(s): {'; '.join(failed_undos)}",
        leftovers=rep,
        cause=cause,
    ) from cause


def _rollback_sync_stack(stack: _UndoStack, cause: BaseException | None = None) -> None:
    if stack.rolled_back or not stack.steps:
        stack.rolled_back = True
        return
    stack.rolled_back = True

    undone: list[str] = []
    failed_undos: list[str] = []
    residual_diffs: list[dict[str, str]] = []
    instructions: list[str] = []
    has_unknown = False

    for step in reversed(stack.steps):
        uncertain = step.status in ("IN_FLIGHT", "UNCERTAIN_AFTER_ERROR")
        if uncertain:
            if step.probe_fn is not None:
                try:
                    p_args, p_kwargs = _prepare_callback_call(
                        step.probe_fn, step.fn_sig, step.args, step.kwargs, include_result=False
                    )
                    cur_state = step.probe_fn(*p_args, **p_kwargs)
                except BaseException as probe_exc:  # noqa: BLE001
                    has_unknown = True
                    _record_uncertain_probe_failure(step, probe_exc, failed_undos, residual_diffs, instructions)
                    continue
                if cur_state == step.pre_state:
                    step.status = "CONFIRMED_UNCOMMITTED"
                    undone.append(f"{step.step_name} (verified unchanged)")
                    continue
            elif not step.revert_on_uncertain:
                has_unknown = True
                _record_uncertain_without_probe(step, failed_undos, residual_diffs, instructions)
                continue

        try:
            r_args, r_kwargs = _prepare_callback_call(
                step.revert_fn,
                step.fn_sig,
                step.args,
                step.kwargs,
                result=step.result,
                pre_state=step.pre_state,
                include_result=True,
            )
            res = step.revert_fn(*r_args, **r_kwargs)
            if inspect.isawaitable(res):
                raise RuntimeError(
                    f"async revert callback for {step.step_name} cannot run inside synchronous UndoContext; use AsyncUndoContext"
                )
            if step.probe_fn is not None:
                p_args, p_kwargs = _prepare_callback_call(
                    step.probe_fn, step.fn_sig, step.args, step.kwargs, include_result=False
                )
                post_state = step.probe_fn(*p_args, **p_kwargs)
                if post_state != step.pre_state:
                    failed_undos.append(f"{step.step_name}: post-revert state mismatch")
                    residual_diffs.append(
                        {
                            "want": repr(scrub_any(step.pre_state)),
                            "got": repr(scrub_any(post_state)),
                        }
                    )
                    if step.on_leftover:
                        instructions.append(step.on_leftover)
                    continue
            if uncertain:
                step.status = "REVERTED_AFTER_ERROR"
            undone.append(step.step_name)
        except BaseException as revert_exc:  # noqa: BLE001 - must continue unwinding earlier steps
            failed_undos.append(f"{step.step_name}: {revert_exc}")
            if step.on_leftover:
                instructions.append(step.on_leftover)
            if step.probe_fn is not None:
                try:
                    p_args, p_kwargs = _prepare_callback_call(
                        step.probe_fn, step.fn_sig, step.args, step.kwargs, include_result=False
                    )
                    post_state = step.probe_fn(*p_args, **p_kwargs)
                    if post_state != step.pre_state:
                        residual_diffs.append(
                            {
                                "want": repr(scrub_any(step.pre_state)),
                                "got": repr(scrub_any(post_state)),
                            }
                        )
                except BaseException:  # noqa: BLE001
                    pass

    _raise_if_rollback_failed(stack, cause, undone, failed_undos, residual_diffs, instructions, has_unknown)


async def _maybe_await(val: Any) -> Any:
    if inspect.isawaitable(val):
        return await val
    return val


async def _rollback_async_stack(stack: _UndoStack, cause: BaseException | None = None) -> None:
    if stack.rolled_back or not stack.steps:
        stack.rolled_back = True
        return
    stack.rolled_back = True

    undone: list[str] = []
    failed_undos: list[str] = []
    residual_diffs: list[dict[str, str]] = []
    instructions: list[str] = []
    has_unknown = False

    for step in reversed(stack.steps):
        uncertain = step.status in ("IN_FLIGHT", "UNCERTAIN_AFTER_ERROR")
        if uncertain:
            if step.probe_fn is not None:
                try:
                    p_args, p_kwargs = _prepare_callback_call(
                        step.probe_fn, step.fn_sig, step.args, step.kwargs, include_result=False
                    )
                    cur_state = await _maybe_await(step.probe_fn(*p_args, **p_kwargs))
                except BaseException as probe_exc:  # noqa: BLE001
                    has_unknown = True
                    _record_uncertain_probe_failure(step, probe_exc, failed_undos, residual_diffs, instructions)
                    continue
                if cur_state == step.pre_state:
                    step.status = "CONFIRMED_UNCOMMITTED"
                    undone.append(f"{step.step_name} (verified unchanged)")
                    continue
            elif not step.revert_on_uncertain:
                has_unknown = True
                _record_uncertain_without_probe(step, failed_undos, residual_diffs, instructions)
                continue

        try:
            r_args, r_kwargs = _prepare_callback_call(
                step.revert_fn,
                step.fn_sig,
                step.args,
                step.kwargs,
                result=step.result,
                pre_state=step.pre_state,
                include_result=True,
            )
            if stack.retry_policy is not None:
                await run_async_revert_with_retry(
                    lambda: step.revert_fn(*r_args, **r_kwargs),
                    stack.retry_policy,
                )
            else:
                await _maybe_await(step.revert_fn(*r_args, **r_kwargs))
            if step.probe_fn is not None:
                p_args, p_kwargs = _prepare_callback_call(
                    step.probe_fn, step.fn_sig, step.args, step.kwargs, include_result=False
                )
                post_state = await _maybe_await(step.probe_fn(*p_args, **p_kwargs))
                if post_state != step.pre_state:
                    failed_undos.append(f"{step.step_name}: post-revert state mismatch")
                    residual_diffs.append(
                        {
                            "want": repr(scrub_any(step.pre_state)),
                            "got": repr(scrub_any(post_state)),
                        }
                    )
                    if step.on_leftover:
                        instructions.append(step.on_leftover)
                    continue
            if uncertain:
                step.status = "REVERTED_AFTER_ERROR"
            undone.append(step.step_name)
        except asyncio.CancelledError:
            raise
        except BaseException as revert_exc:  # noqa: BLE001 - continue unwinding earlier steps
            failed_undos.append(f"{step.step_name}: {revert_exc}")
            if step.on_leftover:
                instructions.append(step.on_leftover)
            if step.probe_fn is not None:
                try:
                    p_args, p_kwargs = _prepare_callback_call(
                        step.probe_fn, step.fn_sig, step.args, step.kwargs, include_result=False
                    )
                    post_state = await _maybe_await(step.probe_fn(*p_args, **p_kwargs))
                    if post_state != step.pre_state:
                        residual_diffs.append(
                            {
                                "want": repr(scrub_any(step.pre_state)),
                                "got": repr(scrub_any(post_state)),
                            }
                        )
                except BaseException:  # noqa: BLE001
                    pass

    _raise_if_rollback_failed(stack, cause, undone, failed_undos, residual_diffs, instructions, has_unknown)


class UndoContext:
    """Synchronous context manager isolating undo callbacks per thread/context."""

    def __init__(self, name: str = "UndoContext") -> None:
        self._stack = _UndoStack(name=name)
        self._token: contextvars.Token[_UndoStack | None] | None = None

    def __enter__(self) -> UndoContext:
        self._token = _current_undo_stack.set(self._stack)
        return self

    def rollback(self) -> None:
        """Manually unwind all completed `@undoable` steps in strict LIFO order."""
        _rollback_sync_stack(self._stack, cause=None)

    def __exit__(self, exc_type: Any, exc: BaseException | None, tb: Any) -> bool:
        try:
            if exc is not None:
                _rollback_sync_stack(self._stack, cause=exc)
        finally:
            if self._token is not None:
                _current_undo_stack.reset(self._token)
        return False


class AsyncUndoContext:
    """Async context manager isolating undo callbacks per asyncio Task via contextvars."""

    def __init__(
        self,
        name: str = "AsyncUndoContext",
        retry_policy: RevertRetryPolicy | None = None,
    ) -> None:
        self._stack = _UndoStack(name=name, retry_policy=retry_policy)
        self._token: contextvars.Token[_UndoStack | None] | None = None

    async def __aenter__(self) -> AsyncUndoContext:
        self._token = _current_undo_stack.set(self._stack)
        return self

    async def rollback(self) -> None:
        """Manually unwind all completed `@undoable` steps in strict LIFO order."""
        await _rollback_async_stack(self._stack, cause=None)

    async def __aexit__(self, exc_type: Any, exc: BaseException | None, tb: Any) -> bool:
        try:
            if exc is not None:
                await _rollback_async_stack(self._stack, cause=exc)
        finally:
            if self._token is not None:
                _current_undo_stack.reset(self._token)
        return False


def _extract_call_key(fn_sig: inspect.Signature, kwargs: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    raw_key = ""
    cleaned = dict(kwargs)
    for k in ("call_key", "idempotency_key"):
        if k in cleaned:
            val = cleaned[k]
            if k not in fn_sig.parameters and not any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in fn_sig.parameters.values()
            ):
                cleaned.pop(k)
            if val is not None and raw_key == "":
                raw_key = str(val)
    return raw_key, cleaned


def undoable(
    revert: Callable[..., Any],
    probe: Callable[..., Any] | None = None,
    on_leftover: str = "",
    name: str = "",
    revert_on_uncertain: bool = False,
) -> Callable[[F], F]:
    """Decorate a sync or async mutating function with zero-YAML rollback tracking."""
    if not callable(revert):
        raise TypeError("undoable(revert=...) requires a callable revert function")

    def decorator(fn: F) -> F:
        fn_sig = inspect.signature(fn)
        step_label = name or f"{fn.__module__}.{fn.__qualname__}"
        spec = {
            "fn": fn,
            "revert": revert,
            "probe": probe,
            "on_leftover": on_leftover,
            "name": step_label,
            "sig": fn_sig,
            "revert_on_uncertain": revert_on_uncertain,
        }

        if asyncio.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                call_key, fwd_kwargs = _extract_call_key(fn_sig, kwargs)
                stack = _current_undo_stack.get()
                if stack is not None and call_key:
                    found, cached = stack.lookup_cached(step_label, call_key)
                    if found:
                        return cached

                pre_state = None
                if probe is not None:
                    p_args, p_kwargs = _prepare_callback_call(probe, fn_sig, args, fwd_kwargs, include_result=False)
                    pre_state = await _maybe_await(probe(*p_args, **p_kwargs))

                step: _RecordedStep | None = None
                active_stack = stack
                if active_stack is None and (probe is not None or revert_on_uncertain):
                    active_stack = _UndoStack(name=step_label)
                if active_stack is not None:
                    step = _RecordedStep(
                        step_name=step_label,
                        fn_sig=fn_sig,
                        args=args,
                        kwargs=fwd_kwargs,
                        result=None,
                        pre_state=pre_state,
                        revert_fn=revert,
                        probe_fn=probe,
                        on_leftover=on_leftover,
                        status="IN_FLIGHT",
                        call_key=call_key,
                        revert_on_uncertain=revert_on_uncertain,
                    )
                    active_stack.append_step(step)

                try:
                    res = await fn(*args, **fwd_kwargs)
                except BaseException as exc:
                    if active_stack is not None and step is not None:
                        active_stack.mark_uncertain_error(step, exc)
                        if stack is None:
                            await _rollback_async_stack(active_stack, cause=exc)
                    raise
                if stack is not None and step is not None:
                    stack.mark_committed(step, res)
                return res

            async_wrapper._sagad_undoable = spec  # type: ignore[attr-defined]
            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            call_key, fwd_kwargs = _extract_call_key(fn_sig, kwargs)
            stack = _current_undo_stack.get()
            if stack is not None and call_key:
                found, cached = stack.lookup_cached(step_label, call_key)
                if found:
                    return cached

            pre_state = None
            if probe is not None:
                p_args, p_kwargs = _prepare_callback_call(probe, fn_sig, args, fwd_kwargs, include_result=False)
                pre_state = probe(*p_args, **p_kwargs)

            step: _RecordedStep | None = None
            active_stack = stack
            if active_stack is None and (probe is not None or revert_on_uncertain):
                active_stack = _UndoStack(name=step_label)
            if active_stack is not None:
                step = _RecordedStep(
                    step_name=step_label,
                    fn_sig=fn_sig,
                    args=args,
                    kwargs=fwd_kwargs,
                    result=None,
                    pre_state=pre_state,
                    revert_fn=revert,
                    probe_fn=probe,
                    on_leftover=on_leftover,
                    status="IN_FLIGHT",
                    call_key=call_key,
                    revert_on_uncertain=revert_on_uncertain,
                )
                active_stack.append_step(step)

            try:
                res = fn(*args, **fwd_kwargs)
            except BaseException as exc:
                if active_stack is not None and step is not None:
                    active_stack.mark_uncertain_error(step, exc)
                    if stack is None:
                        _rollback_sync_stack(active_stack, cause=exc)
                raise
            if stack is not None and step is not None:
                stack.mark_committed(step, res)
            return res

        sync_wrapper._sagad_undoable = spec  # type: ignore[attr-defined]
        return sync_wrapper  # type: ignore[return-value]

    return decorator
