#!/usr/bin/env sh
# Support cancels the order while the chain is running.
set -eu
psql -q -v ON_ERROR_STOP=1 -c "UPDATE orders SET status = 'cancelled' WHERE id = 'ord_8821'" "$SAGAD_ORDERS_DSN"
