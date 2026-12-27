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


class _UndoStack:
    def __init__(self, name: str = "UndoContext") -> None:
        self.name = name
        self.steps: list[_RecordedStep] = []
        self.dedup_cache: dict[tuple[str, str], Any] = {}
        self.rolled_back = False

    def lookup_cached(self, step_name: str, call_key: str) -> tuple[bool, Any]:
        k = (step_name, call_key)
        if k in self.dedup_cache:
            return True, self.dedup_cache[k]
        return False, None

    def record(self, step: _RecordedStep, call_key: str = "") -> None:
        self.steps.append(step)
        if call_key:
            self.dedup_cache[(step.step_name, call_key)] = step.result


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


def _rollback_sync_stack(stack: _UndoStack, cause: BaseException | None = None) -> None:
    if stack.rolled_back or not stack.steps:
        stack.rolled_back = True
        return
    stack.rolled_back = True

    undone: list[str] = []
    failed_undos: list[str] = []
    residual_diffs: list[dict[str, str]] = []
    instructions: list[str] = []

    for step in reversed(stack.steps):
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

    if failed_undos:
        rep = LeftoversReport(
            target=stack.name,
            reason_code="ROLLBACK_PARTIAL_FAILURE",
            undone=undone,
            failed_undos=failed_undos,
            residual_diffs=residual_diffs,
            human_instructions=instructions,
        ).scrub()
        raise SagaRollbackError(
            f"rollback partially failed across {len(failed_undos)} step(s): {'; '.join(failed_undos)}",
            leftovers=rep,
            cause=cause,
        ) from cause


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

    for step in reversed(stack.steps):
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
            undone.append(step.step_name)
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

    if failed_undos:
        rep = LeftoversReport(
            target=stack.name,
            reason_code="ROLLBACK_PARTIAL_FAILURE",
            undone=undone,
            failed_undos=failed_undos,
            residual_diffs=residual_diffs,
            human_instructions=instructions,
        ).scrub()
        raise SagaRollbackError(
            f"rollback partially failed across {len(failed_undos)} step(s): {'; '.join(failed_undos)}",
            leftovers=rep,
            cause=cause,
        ) from cause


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

    def __init__(self, name: str = "AsyncUndoContext") -> None:
        self._stack = _UndoStack(name=name)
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

                res = await fn(*args, **fwd_kwargs)
                if stack is not None:
                    stack.record(
                        _RecordedStep(
                            step_name=step_label,
                            fn_sig=fn_sig,
                            args=args,
                            kwargs=fwd_kwargs,
                            result=res,
                            pre_state=pre_state,
                            revert_fn=revert,
                            probe_fn=probe,
                            on_leftover=on_leftover,
                        ),
                        call_key=call_key,
                    )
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

            res = fn(*args, **fwd_kwargs)
            if stack is not None:
                stack.record(
                    _RecordedStep(
                        step_name=step_label,
                        fn_sig=fn_sig,
                        args=args,
                        kwargs=fwd_kwargs,
                        result=res,
                        pre_state=pre_state,
                        revert_fn=revert,
                        probe_fn=probe,
                        on_leftover=on_leftover,
                    ),
                    call_key=call_key,
                )
            return res

        sync_wrapper._sagad_undoable = spec  # type: ignore[attr-defined]
        return sync_wrapper  # type: ignore[return-value]

    return decorator
