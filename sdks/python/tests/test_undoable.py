import asyncio
import json
import os
import tempfile
import unittest

from sagad import (
    AsyncUndoContext,
    LeftoversReport,
    SagaRollbackError,
    UndoContext,
    scrub_any,
    scrub_text,
    undoable,
)
from sagad.verify import main as verify_main


class TestUndoableDecoratorAndRedaction(unittest.TestCase):
    def test_sync_lifo_rollback_and_idempotency(self) -> None:
        ledger = {"balance": 100, "ops": []}
        seen_keys: set[str] = set()

        def probe_balance() -> int:
            return ledger["balance"]

        def revert_grant(amount: int) -> None:
            ledger["balance"] -= amount
            ledger["ops"].append(f"revert:{amount}")

        @undoable(revert=revert_grant, probe=probe_balance, on_leftover="Adjust balance manually")
        def grant_credit(amount: int, call_key: str = "") -> int:
            if call_key and call_key in seen_keys:
                return ledger["balance"]
            if call_key:
                seen_keys.add(call_key)
            ledger["balance"] += amount
            ledger["ops"].append(f"grant:{amount}")
            return ledger["balance"]

        # Context dedupes repeated call_key and rolls back LIFO cleanly on exception.
        with self.assertRaises(RuntimeError):
            with UndoContext("billing"):
                grant_credit(50, call_key="k1")
                grant_credit(50, call_key="k1")  # deduped!
                grant_credit(25)
                raise RuntimeError("boom")

        self.assertEqual(ledger["balance"], 100)
        self.assertEqual(ledger["ops"], ["grant:50", "grant:25", "revert:25", "revert:50"])

    def test_partial_revert_failure_continues_unwinding_and_redacts_secrets(self) -> None:
        events: list[str] = []
        fake_stripe = "sk_" + "test_secret_abc_999"
        fake_bearer = "Bearer " + "tok_secret_bearer_888"

        def revert_a() -> None:
            events.append("revert_a")

        def revert_b_broken() -> None:
            raise RuntimeError(f"failed with {fake_bearer} and {fake_stripe}")

        @undoable(revert=revert_a)
        def step_a() -> str:
            events.append("step_a")
            return "a"

        @undoable(revert=revert_b_broken, on_leftover=f"Inspect key {fake_stripe}")
        def step_b() -> str:
            events.append("step_b")
            return "b"

        with self.assertRaises(SagaRollbackError) as ctx:
            with UndoContext("partial"):
                step_a()
                step_b()
                raise ValueError("downstream error")

        # Crucial invariant: failure in step_b MUST still revert earlier step_a!
        self.assertEqual(events, ["step_a", "step_b", "revert_a"])
        rep: LeftoversReport = ctx.exception.leftovers
        self.assertEqual(len(rep.undone), 1)
        self.assertEqual(len(rep.failed_undos), 1)
        rendered = rep.format_text()
        self.assertNotIn(fake_stripe, rendered)
        self.assertNotIn("tok_secret_bearer_888", rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_async_gather_context_isolation_no_cross_task_leakage(self) -> None:
        async def _run() -> None:
            state = {"a": 0, "b": 0}

            async def revert_val(bucket: str, delta: int) -> None:
                await asyncio.sleep(0.01)
                state[bucket] -= delta

            @undoable(revert=revert_val)
            async def add_val(bucket: str, delta: int) -> int:
                await asyncio.sleep(0.01)
                state[bucket] += delta
                return state[bucket]

            async def task_fail() -> None:
                try:
                    async with AsyncUndoContext("task_a"):
                        await add_val("a", 10)
                        raise RuntimeError("task_a failed")
                except RuntimeError:
                    pass

            async def task_succeed() -> None:
                async with AsyncUndoContext("task_b"):
                    await add_val("b", 42)
                    await asyncio.sleep(0.02)

            await asyncio.gather(task_fail(), task_succeed())
            self.assertEqual(state["a"], 0)
            self.assertEqual(state["b"], 42)

        asyncio.run(_run())

    def test_scrub_text_and_any(self) -> None:
        raw = {
            "authorization": "tok_secret_val_12345",
            "msg": "postgresql://admin:pass123@db.local:5432/app " + "ghp_" + "secret123456",
        }
        cleaned = scrub_any(raw)
        self.assertEqual(cleaned["authorization"], "[REDACTED]")
        self.assertNotIn("pass123", cleaned["msg"])
        self.assertNotIn("secret123456", cleaned["msg"])
        self.assertEqual(scrub_text("xoxb" + "-123456789-abcdef"), "[REDACTED]")

    def test_verify_bridge_rejects_bad_args_and_runs_args_file(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump({"bad": 1}, fh)
            bad_path = fh.name
        try:
            rc = verify_main(["nonexistent_mod:fn", "--mode", "probe", "--args-file", bad_path])
            self.assertEqual(rc, 1)
        finally:
            os.unlink(bad_path)


if __name__ == "__main__":
    unittest.main()
