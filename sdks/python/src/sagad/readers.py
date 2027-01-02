"""Zero-dependency read-only state readers for PostgreSQL and Stripe test mode.

These helpers let tests inspect real staging/test state without authoring shell
probe scripts. Both readers are strictly read-only and validate identifiers /
keys fail-closed before executing any query or HTTP call.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from .redact import scrub_text

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STRIPE_CUSTOMER_ID_RE = re.compile(r"^cus_[A-Za-z0-9]+$")


def _validate_ident(name: str, kind: str) -> str:
    if not isinstance(name, str) or not _SQL_IDENT_RE.fullmatch(name):
        raise ValueError(f"invalid SQL {kind} identifier: {name!r}")
    return name


def _default_pg_connect(dsn: str) -> Any:
    try:
        import psycopg  # type: ignore[import-not-found]

        return psycopg.connect(dsn)
    except ImportError:
        try:
            import psycopg2  # type: ignore[import-not-found]

            return psycopg2.connect(dsn)
        except ImportError as exc:
            raise ImportError(
                "postgres_row requires 'psycopg' or 'psycopg2' to be installed in your test environment"
            ) from exc


def postgres_row(
    dsn: str,
    table: str,
    id_col: str,
    id_val: Any,
    columns: list[str] | tuple[str, ...],
    *,
    connect: Callable[[str], Any] | None = None,
) -> dict[str, Any] | None:
    """Read a single row from PostgreSQL as a plain dict using parameterized values.

    Table, key column, and column names are validated strictly against
    ``^[A-Za-z_][A-Za-z0-9_]*$`` before building the SELECT query. ``id_val`` is
    always passed as a bound ``%s`` parameter. Returns ``None`` if no row matches.
    """
    if not dsn or not isinstance(dsn, str):
        raise ValueError("postgres_row requires a non-empty DSN")
    tbl = _validate_ident(table, "table")
    key = _validate_ident(id_col, "column")
    if not columns:
        raise ValueError("postgres_row requires at least one column name")
    cols = [_validate_ident(c, "column") for c in columns]

    # Identifiers are strictly regex-validated above; values are bound via %s.
    col_sql = ", ".join(cols)
    query = f"SELECT {col_sql} FROM {tbl} WHERE {key} = %s"  # noqa: S608

    opener = connect if connect is not None else _default_pg_connect
    try:
        conn = opener(dsn)
        try:
            cur = conn.cursor()
            try:
                cur.execute(query, (id_val,))
                row = cur.fetchone()
            finally:
                close_cur = getattr(cur, "close", None)
                if callable(close_cur):
                    close_cur()
        finally:
            close_conn = getattr(conn, "close", None)
            if callable(close_conn):
                close_conn()
    except Exception as exc:
        raise RuntimeError(f"postgres_row query failed: {scrub_text(str(exc))}") from None

    if row is None:
        return None
    return dict(zip(cols, row))


def stripe_balance(
    api_key: str,
    customer_id: str,
    *,
    base_url: str = "https://api.stripe.com",
    allow_live: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Read a Stripe customer's real balance via read-only ``GET /v1/customers/{id}``.

    Refuses live secret keys (``sk_live_...``) unless ``allow_live=True`` so test
    suites fail closed against accidental production runs. Uses only stdlib
    ``urllib.request`` and scrubs the API key from all errors.
    """
    if not api_key or not isinstance(api_key, str):
        raise ValueError("stripe_balance requires a non-empty Stripe API key")
    if api_key.startswith("sk_live_") and not allow_live:
        raise ValueError("stripe_balance refuses sk_live_ keys by default; use a test-mode key (sk_test_...)")
    if not isinstance(customer_id, str) or not _STRIPE_CUSTOMER_ID_RE.fullmatch(customer_id):
        raise ValueError(f"invalid Stripe customer_id: {customer_id!r}")

    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"invalid Stripe base_url: {base_url!r}")

    url = f"{base_url.rstrip('/')}/v1/customers/{urllib.parse.quote(customer_id, safe='')}"
    auth_raw = base64.b64encode(f"{api_key}:".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Basic {auth_raw}",
            "Accept": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme validated above
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        safe_msg = scrub_text(exc.reason or "").replace(api_key, "[REDACTED]")
        raise RuntimeError(f"stripe_balance HTTP {exc.code}: {safe_msg}") from None
    except Exception as exc:
        safe_msg = scrub_text(str(exc)).replace(api_key, "[REDACTED]")
        raise RuntimeError(f"stripe_balance request failed: {safe_msg}") from None

    data = json.loads(body)
    return {
        "id": data.get("id"),
        "balance": data.get("balance"),
        "currency": data.get("currency"),
    }
