-- Reversible teardown of Sagad run-ledger initial schema (SQLite WAL mode).
-- Drop audit/DLQ tables first to satisfy ON DELETE RESTRICT foreign keys.

DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS dlq_entries;
DROP TABLE IF EXISTS outbox_queue;
DROP TABLE IF EXISTS pre_snapshots;
DROP TABLE IF EXISTS steps;
DROP TABLE IF EXISTS runs;
