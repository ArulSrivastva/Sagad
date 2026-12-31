-- Schema and seed fixture for Sagad Postgres support-agent demos.
-- Idempotent: safe to re-run against a disposable local or CI Postgres database.

CREATE TABLE IF NOT EXISTS demo_customers (
    id TEXT PRIMARY KEY,
    balance_cents INTEGER NOT NULL,
    plan TEXT NOT NULL,
    note TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_canary_control (
    id TEXT PRIMARY KEY,
    balance_cents INTEGER NOT NULL,
    plan TEXT NOT NULL,
    note TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_orders (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL REFERENCES demo_customers(id),
    status TEXT NOT NULL,
    refunded_cents INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_refunds (
    id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES demo_orders(id),
    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('applied', 'reversed')),
    idempotency_key TEXT UNIQUE,
    reverse_idempotency_key TEXT UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reversed_at TIMESTAMPTZ
);

INSERT INTO demo_customers (id, balance_cents, plan, note)
VALUES
    ('cus_target', 10000, 'pro', 'VIP account'),
    ('cus_canary', 50000, 'enterprise', 'untouched')
ON CONFLICT (id) DO UPDATE SET
    balance_cents = EXCLUDED.balance_cents,
    plan = EXCLUDED.plan,
    note = EXCLUDED.note,
    updated_at = NOW();

INSERT INTO demo_canary_control (id, balance_cents, plan, note)
VALUES
    ('cus_canary', 50000, 'enterprise', 'untouched')
ON CONFLICT (id) DO UPDATE SET
    balance_cents = EXCLUDED.balance_cents,
    plan = EXCLUDED.plan,
    note = EXCLUDED.note,
    updated_at = NOW();

INSERT INTO demo_orders (id, customer_id, status, refunded_cents)
VALUES
    ('ord_demo_100', 'cus_target', 'delivered', 0)
ON CONFLICT (id) DO UPDATE SET
    customer_id = EXCLUDED.customer_id,
    status = EXCLUDED.status,
    refunded_cents = EXCLUDED.refunded_cents,
    updated_at = NOW();

DELETE FROM demo_refunds WHERE order_id = 'ord_demo_100';

