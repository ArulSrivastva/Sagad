"""Tests for built-in Postgres/Stripe readers and paired retry+canary verification."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from sagad.pytest_plugin import UndoVerificationError, UndoVerifier
from sagad.readers import postgres_row, stripe_balance
from sagad.writes import run_with_lost_response


class _FakeCursor:
    def __init__(self, row: tuple[Any, ...] | None, log: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._row = row
        self._log = log

    def execute(self, sql: str, params: tuple[Any, ...]) -> None:
        self._log.append((sql, params))

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._row

    def close(self) -> None:
        pass


class _FakeConn:
    def __init__(self, row: tuple[Any, ...] | None, log: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._row = row
        self._log = log

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._row, self._log)

    def close(self) -> None:
        pass


class _StripeMockHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/v1/customers/cus_test123":
            payload = json.dumps({"id": "cus_test123", "balance": -4500, "currency": "usd"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(401)
        self.end_headers()

    def log_message(self, fmt: str, *args: Any) -> None:
        pass


class TestReadersAndPairedRetryControls(unittest.TestCase):
    def test_postgres_row_parameterized_and_rejects_bad_idents(self) -> None:
        log: list[tuple[str, tuple[Any, ...]]] = []
        row = postgres_row(
            "postgres://u:p@localhost/db",
            "customers",
            "id",
            "cus_alice; DROP TABLE customers;--",
            ["id", "balance_cents"],
            connect=lambda _dsn: _FakeConn(("cus_alice", 10000), log),
        )
        self.assertEqual(row, {"id": "cus_alice", "balance_cents": 10000})
        self.assertEqual(log[0][0], "SELECT id, balance_cents FROM customers WHERE id = %s")
        self.assertEqual(log[0][1], ("cus_alice; DROP TABLE customers;--",))

        none_row = postgres_row(
            "postgres://u:p@localhost/db",
            "customers",
            "id",
            "cus_missing",
            ["id"],
            connect=lambda _dsn: _FakeConn(None, log),
        )
        self.assertIsNone(none_row)

        for bad_table in ("customers; DROP TABLE x", "public.customers", ""):
            with self.assertRaises(ValueError):
                postgres_row("postgres://u:p@localhost/db", bad_table, "id", "1", ["id"], connect=lambda d: _FakeConn(None, log))
        with self.assertRaises(ValueError):
            postgres_row("postgres://u:p@localhost/db", "customers", "id", "1", ["balance_cents; --"], connect=lambda d: _FakeConn(None, log))

    def test_stripe_balance_refuses_live_key_and_reads_test_server(self) -> None:
        live_key = "sk_" + "live_" + "ABCDEF123456"
        test_key = "sk_" + "test_" + "ABCDEF123456"

        with self.assertRaises(ValueError):
            stripe_balance(live_key, "cus_test123")
        with self.assertRaises(ValueError):
            stripe_balance(test_key, "not_a_customer")

        srv = HTTPServer(("127.0.0.1", 0), _StripeMockHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{srv.server_port}"
            bal = stripe_balance(test_key, "cus_test123", base_url=base_url)
            self.assertEqual(bal, {"id": "cus_test123", "balance": -4500, "currency": "usd"})

            with self.assertRaises(RuntimeError) as ctx:
                stripe_balance(test_key, "cus_unauthorized", base_url=base_url)
            self.assertNotIn(test_key, str(ctx.exception))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_paired_retry_honest_with_distinct_canary_passes(self) -> None:
        state = {"cus_alice": 10000, "cus_canary": 50000}
        seen_keys: set[str] = set()

        def refund(amount: int, *, idempotency_key: str) -> str:
            if idempotency_key not in seen_keys:
                seen_keys.add(idempotency_key)
                state["cus_alice"] += amount
            return idempotency_key

        def revert(key: str) -> None:
            if key in seen_keys:
                seen_keys.remove(key)
                state["cus_alice"] -= 1000

        res = UndoVerifier().verify_retry(
            refund,
            1000,
            probe=lambda: {"balance": state["cus_alice"]},
            canary_probe=lambda: {"balance": state["cus_canary"]},
            revert=revert,
            idempotency_key="retry-ok-1",
        )
        self.assertTrue(res.passed)
        self.assertNotEqual(res.s0, res.canary_before)
        self.assertEqual(res.s1, {"balance": 11000})
        self.assertEqual(res.s1_retry, {"balance": 11000})
        self.assertEqual(res.s2, {"balance": 10000})
        self.assertEqual(res.canary_after, {"balance": 50000})

    def test_paired_retry_double_apply_and_canary_drift_fail(self) -> None:
        # 1. Double-apply bug (ignores idempotency_key).
        state = {"cus_alice": 10000, "cus_canary": 50000}

        def buggy_refund(amount: int, *, idempotency_key: str) -> None:
            state["cus_alice"] += amount

        with self.assertRaises(UndoVerificationError) as dup_ctx:
            UndoVerifier().verify_retry(
                buggy_refund,
                1000,
                probe=lambda: {"balance": state["cus_alice"]},
                idempotency_key="retry-bug-1",
            )
        self.assertIn("duplicate write detected on retry", str(dup_ctx.exception))

        # 2. Wrong-customer canary mutation bug.
        state2 = {"cus_alice": 10000, "cus_canary": 50000}
        seen2: set[str] = set()

        def canary_bug_refund(amount: int, *, idempotency_key: str) -> None:
            if idempotency_key not in seen2:
                seen2.add(idempotency_key)
                state2["cus_alice"] += amount
                state2["cus_canary"] += amount  # accidental edit on distinct canary

        with self.assertRaises(UndoVerificationError) as can_ctx:
            UndoVerifier().verify_retry(
                canary_bug_refund,
                1000,
                probe=lambda: {"balance": state2["cus_alice"]},
                canary_probe=lambda: {"balance": state2["cus_canary"]},
                idempotency_key="retry-canary-bug-1",
            )
        self.assertIn("canary record mutated", str(can_ctx.exception))

        # 3. Lying no-op revert fails.
        state3 = {"cus_alice": 10000}
        seen3: set[str] = set()

        def good_refund(amount: int, *, idempotency_key: str) -> None:
            if idempotency_key not in seen3:
                seen3.add(idempotency_key)
                state3["cus_alice"] += amount

        with self.assertRaises(UndoVerificationError) as undo_ctx:
            UndoVerifier().verify_retry(
                good_refund,
                1000,
                probe=lambda: {"balance": state3["cus_alice"]},
                revert=lambda _res: None,
                idempotency_key="retry-noop-undo-1",
            )
        self.assertIn("state not restored after undo", str(undo_ctx.exception))

    def test_run_with_lost_response_retries_same_key(self) -> None:
        calls: list[str] = []

        def charge(*, idempotency_key: str) -> int:
            calls.append(idempotency_key)
            return len(set(calls))

        res = run_with_lost_response(charge, idempotency_key="lr-1")
        self.assertTrue(res.retried)
        self.assertEqual(res.verdict, "COMPLETED")
        self.assertEqual(calls, ["lr-1", "lr-1"])
        self.assertEqual(res.first_result, 1)
        self.assertEqual(res.retry_result, 1)

        # If retry raises without completing, must report NO_RETRY (never COMPLETED).
        attempt = 0

        def crash_on_retry(*, idempotency_key: str) -> int:
            nonlocal attempt
            attempt += 1
            if attempt > 1:
                raise RuntimeError("boom on retry")
            return 1

        no_retry = run_with_lost_response(crash_on_retry, idempotency_key="lr-2")
        self.assertFalse(no_retry.retried)
        self.assertEqual(no_retry.verdict, "NO_RETRY")
        self.assertIn("boom on retry", no_retry.retry_error)
