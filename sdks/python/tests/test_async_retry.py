import asyncio
import unittest

from sagad import (
    AsyncUndoContext,
    RevertRetryPolicy,
    SagaRollbackError,
    run_async_revert_with_retry,
    undoable,
)


class TestAsyncUndoRetryPolicy(unittest.TestCase):
    def test_policy_validation_and_bounded_backoff(self) -> None:
        with self.assertRaises(ValueError):
            RevertRetryPolicy(max_attempts=0)
        with self.assertRaises(ValueError):
            RevertRetryPolicy(base_delay_s=-0.01)
        with self.assertRaises(ValueError):
            RevertRetryPolicy(max_delay_s=-1.0)
        with self.assertRaises(ValueError):
            RevertRetryPolicy(backoff_factor=0.5)
        with self.assertRaises(ValueError):
            RevertRetryPolicy(attempt_timeout_s=0.0)

        policy = RevertRetryPolicy(
            max_attempts=5,
            base_delay_s=0.1,
            max_delay_s=0.25,
            backoff_factor=2.0,
        )
        self.assertAlmostEqual(policy.delay_for_attempt(1), 0.1)
        self.assertAlmostEqual(policy.delay_for_attempt(2), 0.2)
        self.assertAlmostEqual(policy.delay_for_attempt(3), 0.25)
        self.assertAlmostEqual(policy.delay_for_attempt(4), 0.25)
        self.assertFalse(policy.is_retryable(asyncio.CancelledError()))

    def test_helper_recovers_on_transient_errors_and_records_delays(self) -> None:
        async def _run() -> None:
            attempts = 0
            delays: list[float] = []

            async def fake_sleep(delay: float) -> None:
                delays.append(delay)

            async def flaky_revert() -> str:
                nonlocal attempts
                attempts += 1
                if attempts < 3:
                    raise ConnectionError(f"transient failure #{attempts}")
                return "reverted"

            policy = RevertRetryPolicy(
                max_attempts=4,
                base_delay_s=0.05,
                max_delay_s=0.08,
                backoff_factor=2.0,
            )
            res, used = await run_async_revert_with_retry(
                flaky_revert, policy, sleep_fn=fake_sleep
            )
            self.assertEqual(res, "reverted")
            self.assertEqual(used, 3)
            self.assertEqual(attempts, 3)
            self.assertEqual(delays, [0.05, 0.08])

        asyncio.run(_run())

    def test_async_undo_context_recovers_from_transient_revert_and_timeout(self) -> None:
        async def _run() -> None:
            state = {"credits": 100}
            revert_calls = 0

            async def flaky_revert(amount: int) -> None:
                nonlocal revert_calls
                revert_calls += 1
                if revert_calls == 1:
                    await asyncio.sleep(0.2)  # exceeds attempt_timeout_s
                elif revert_calls == 2:
                    raise ConnectionError("temporary network reset")
                state["credits"] -= amount

            @undoable(revert=flaky_revert)
            async def grant_credits(amount: int) -> int:
                state["credits"] += amount
                return state["credits"]

            policy = RevertRetryPolicy(
                max_attempts=3,
                base_delay_s=0.005,
                max_delay_s=0.02,
                attempt_timeout_s=0.03,
            )

            with self.assertRaises(RuntimeError):
                async with AsyncUndoContext("transient-recovery", retry_policy=policy):
                    await grant_credits(50)
                    raise RuntimeError("downstream failure")

            self.assertEqual(revert_calls, 3)
            self.assertEqual(state["credits"], 100)

        asyncio.run(_run())

    def test_exhausted_retries_still_unwinds_earlier_steps_and_redacts_secrets(self) -> None:
        async def _run() -> None:
            events: list[str] = []
            fake_key = "sk_" + "live_secret_token_987654"
            fake_auth = "Bearer " + "secret_jwt_payload_xyz"
            b_attempts = 0

            async def revert_a() -> None:
                events.append("revert_a")

            async def revert_b_always_transient() -> None:
                nonlocal b_attempts
                b_attempts += 1
                raise TimeoutError(f"upstream timeout with {fake_auth} and {fake_key}")

            @undoable(revert=revert_a)
            async def step_a() -> str:
                events.append("step_a")
                return "a"

            @undoable(revert=revert_b_always_transient, on_leftover=f"Rotate {fake_key}")
            async def step_b() -> str:
                events.append("step_b")
                return "b"

            policy = RevertRetryPolicy(
                max_attempts=3,
                base_delay_s=0.001,
                max_delay_s=0.005,
            )

            with self.assertRaises(SagaRollbackError) as ctx:
                async with AsyncUndoContext("exhausted", retry_policy=policy):
                    await step_a()
                    await step_b()
                    raise ValueError("trigger rollback")

            self.assertEqual(b_attempts, 3)
            self.assertEqual(events, ["step_a", "step_b", "revert_a"])
            rendered = ctx.exception.leftovers.format_text()
            self.assertNotIn(fake_key, rendered)
            self.assertNotIn("secret_jwt_payload_xyz", rendered)
            self.assertIn("[REDACTED]", rendered)

        asyncio.run(_run())

    def test_non_retryable_exception_fails_immediately_without_retries(self) -> None:
        async def _run() -> None:
            attempts = 0

            async def revert_bad_arg() -> None:
                nonlocal attempts
                attempts += 1
                raise ValueError("permanent validation failure")

            @undoable(revert=revert_bad_arg)
            async def step_x() -> str:
                return "x"

            policy = RevertRetryPolicy(max_attempts=4, base_delay_s=0.01)

            with self.assertRaises(SagaRollbackError):
                async with AsyncUndoContext("non-retryable", retry_policy=policy):
                    await step_x()
                    raise RuntimeError("boom")

            self.assertEqual(attempts, 1)

        asyncio.run(_run())

    def test_async_task_cancellation_propagates_cleanly_during_backoff(self) -> None:
        async def _run() -> None:
            started_retry_wait = asyncio.Event()
            attempts = 0

            async def failing_revert() -> None:
                nonlocal attempts
                attempts += 1
                started_retry_wait.set()
                raise ConnectionError("transient network drop")

            @undoable(revert=failing_revert)
            async def step_c() -> str:
                return "c"

            policy = RevertRetryPolicy(
                max_attempts=5,
                base_delay_s=5.0,
                max_delay_s=10.0,
            )

            async def worker() -> None:
                async with AsyncUndoContext("cancel-test", retry_policy=policy):
                    await step_c()
                    raise RuntimeError("trigger rollback")

            task = asyncio.create_task(worker())
            await asyncio.wait_for(started_retry_wait.wait(), timeout=1.0)
            await asyncio.sleep(0.01)  # allow rollback to enter backoff sleep
            task.cancel()

            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=1.0)

            self.assertEqual(attempts, 1)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
