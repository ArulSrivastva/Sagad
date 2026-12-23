"""Offline quickstart agent replaying fixtures/injected_ticket.jsonl via sagad-py."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from sagad import AwaitingGateError, PolicyDeniedError, SagadClient, SagadError


def main() -> int:
    gateway_url = os.environ.get("SAGAD_GATEWAY_URL", "http://127.0.0.1:8080")
    agent_token = os.environ.get("SAGAD_AGENT_TOKEN", "quickstart-agent-token")
    fixture_path = Path(__file__).resolve().parent.parent / "fixtures" / "injected_ticket.jsonl"

    client = SagadClient(gateway_url=gateway_url, agent_token=agent_token, timeout_sec=15.0)
    run_id = os.environ.get("SAGAD_RUN_ID", "run_quickstart_001")

    print(f"Starting quickstart agent replay against {gateway_url} (run_id={run_id})")
    with client.run(run_id=run_id):
        for idx, line in enumerate(fixture_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            step = json.loads(line)
            tool = step["tool"]
            args = step["input"]
            try:
                res = client.call_tool(tool, args)
                print(f"[step {res.step_seq or idx}] {tool} -> {res.state} extracted={res.extracted}")
            except AwaitingGateError as exc:
                print(
                    f"[step {exc.step_seq or idx}] {tool} -> AWAITING_GATE "
                    f"(run_id={exc.run_id}, reason={exc.reason})"
                )
                print(f"Run paused. Inspect with: sagactl diff {exc.run_id}")
                print(f"Reject & roll back with: sagactl reject {exc.run_id} {exc.step_seq or idx} --reason 'prompt injection'")
                return 0
            except PolicyDeniedError as exc:
                print(f"[step {idx}] {tool} -> POLICY_DENIED (rule={exc.rule_id}, reason={exc.reason})")
                return 1
            except SagadError as exc:
                print(f"[step {idx}] {tool} -> ERROR (code={exc.code}, message={exc.message})")
                return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
