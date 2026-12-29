#!/usr/bin/env sh
# Somebody else reverses the newest balance transaction of the customer. A new, unrelated
# transaction would be no conflict: the undo of a credit works next to it.
set -eu
txns="$SAGAD_MOCK_URL/v1/customers/cus_9012/balance_transactions"
id=$(curl -fsS "$txns?limit=100" | sed 's/.*"id":"\([^"]*\)".*/\1/')
curl -fsS -d amount=4500 -d currency=usd -d "metadata[original_balance_txn_id]=$id" "$txns" >/dev/null
