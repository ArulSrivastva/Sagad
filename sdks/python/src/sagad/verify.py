"""CLI bridge allowing `sagactl verify --probe ... --act ... --undo ...` to test Python `@undoable` functions."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import inspect
import json
import os
import sys
from typing import Any

from .redact import scrub_text
from .undoable import _prepare_callback_call


def _load_target(spec_str: str) -> tuple[dict[str, Any], Any]:
    if ":" not in spec_str:
        raise ValueError(f"target must be module:func, got {spec_str!r}")
    mod_name, attr_name = spec_str.split(":", 1)
    mod = importlib.import_module(mod_name)
    obj = getattr(mod, attr_name)
    spec = getattr(obj, "_sagad_undoable", None)
    if not isinstance(spec, dict):
        raise ValueError(f"{spec_str} is not decorated with @sagad.undoable")
    return spec, obj


def _run_callable(fn: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
    res = fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sagad Python @undoable verify bridge")
    parser.add_argument("target", help="Target callable as module:func")
    parser.add_argument("--mode", required=True, choices=("probe", "act", "undo"))
    parser.add_argument("--args-json", default="{}", help="JSON object of keyword arguments (or @path/to/args.json)")
    parser.add_argument("--args-file", default="", help="Optional path to JSON file containing keyword arguments")
    ns = parser.parse_args(argv)

    try:
        spec, obj = _load_target(ns.target)
        raw_json = ns.args_json.strip()
        if ns.args_file:
            with open(ns.args_file, "r", encoding="utf-8") as fh:
                raw_json = fh.read()
        elif raw_json.startswith("@"):
            with open(raw_json[1:], "r", encoding="utf-8") as fh:
                raw_json = fh.read()
        elif len(raw_json) >= 2 and raw_json[0] == "'" and raw_json[-1] == "'":
            raw_json = raw_json[1:-1]
        parsed_args = json.loads(raw_json)
        if not isinstance(parsed_args, dict):
            raise ValueError("--args-json must decode to a JSON object")
    except Exception as exc:  # noqa: BLE001
        print(scrub_text(f"bridge error: {exc}"), file=sys.stderr)
        return 1

    fn_sig: inspect.Signature = spec["sig"]
    call_key = os.environ.get("SAGAD_CALL_KEY", "")

    if ns.mode == "probe":
        probe_fn = spec.get("probe")
        if probe_fn is None:
            print("target @undoable decorator has no probe= callback", file=sys.stderr)
            return 1
        p_args, p_kwargs = _prepare_callback_call(probe_fn, fn_sig, (), parsed_args, include_result=False)
        out = _run_callable(probe_fn, p_args, p_kwargs)
        print(json.dumps(out))
        return 0

    if ns.mode == "act":
        act_kwargs = dict(parsed_args)
        if call_key and ("call_key" in fn_sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in fn_sig.parameters.values()
        )):
            act_kwargs["call_key"] = call_key
        out = _run_callable(obj, (), act_kwargs)
        print(json.dumps({"result": out}))
        return 0

    # mode == "undo"
    revert_fn = spec["revert"]
    act_result: Any = None
    act_stdout = os.environ.get("SAGAD_ACT_STDOUT", "").strip()
    if act_stdout:
        try:
            decoded = json.loads(act_stdout)
            if isinstance(decoded, dict) and "result" in decoded:
                act_result = decoded["result"]
            else:
                act_result = decoded
        except Exception:  # noqa: BLE001
            act_result = act_stdout

    r_args, r_kwargs = _prepare_callback_call(
        revert_fn,
        fn_sig,
        (),
        parsed_args,
        result=act_result,
        include_result=True,
    )
    if call_key:
        r_sig = inspect.signature(revert_fn)
        if "call_key" in r_sig.parameters:
            r_kwargs["call_key"] = call_key
    _run_callable(revert_fn, r_args, r_kwargs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
