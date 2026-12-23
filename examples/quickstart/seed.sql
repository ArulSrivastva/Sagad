CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO orders (id, status)
VALUES ('ord_8821', 'delivered')
ON CONFLICT (id) DO NOTHING;
