# 15 - Stale ETag Overwrite

## Problem

When two clients update the same resource, one client may overwrite another client's newer changes using an outdated version of the resource.

HTTP uses the `ETag` and `If-Match` headers to prevent this kind of lost update.

## Broken Behaviour

The broken API ignores the `If-Match` header.

Even when a client sends an outdated ETag, the API accepts the update with HTTP `200 OK`, overwriting the newer data.

## Expected Fixed Behaviour

The fixed API checks the client's `If-Match` header against the current ETag.

If the ETag does not match, the API rejects the update with HTTP `412 Precondition Failed` and preserves the newer data.

## Run

This example uses only the Go standard library. It does not require an internet connection or external dependencies.

From the repository root, run:

```bash
bash examples/verify-broken-targets/15-stale-etag-overwrite/run.sh
```

## Expected Results

- **Broken API:** Returns HTTP `200 OK` and overwrites the newer data using a stale ETag.
- **Fixed API:** Returns HTTP `412 Precondition Failed` and preserves the newer data.
- **Broken mode:** Exits with code `2`, indicating the expected failure.
- **Fixed mode:** Exits with code `0`, indicating successful protection against stale updates.
