# Verifying GraphQL Mutation / Undo Pairs with Sagad

GraphQL endpoints commonly return **HTTP `200 OK`** even when a mutation fails (or partially fails) by populating the top-level `errors[]` array alongside `"data": null` or partial `"data"`.

If a verifier only checks HTTP status codes, a silent GraphQL undo failure can be misclassified as a successful rollback.

## Fail-Closed Verification Helper

`verify.VerifyGraphQLPair` and `verify.ParseGraphQLResponse` (in `packages/core/verify/graphql.go`) enforce strict GraphQL semantics:

1. **Preflight Probe (`Probe`)** — Captures normalized `data` before the mutation (stripping volatile fields listed in `IgnoreFields`).
2. **Forward Mutation (`Forward`)** — Fails closed on non-2xx HTTP status, malformed JSON, null `data`, or any non-empty `errors[]`.
3. **Undo Mutation (`Compensate`)** — Any HTTP `200 OK` response containing a non-empty `errors[]` array (including **partial errors** where `data` is still non-null) fails closed as `FAIL[LEFT_OVER]` with a scrubbed `Leftovers` report.
4. **Post-Undo Probe & Idempotent Replay** — Confirms exact state restoration via `ComputeStateDiffs` and verifies repeating `Compensate` remains error-free and drift-free.

## Example Usage

```go
report, err := verify.VerifyGraphQLPair(ctx, verify.GraphQLVerifyConfig{
    ToolName: "orders.cancel",
    Endpoint: "https://api.example.com/graphql",
    Headers:  map[string]string{"Authorization": "Bearer " + os.Getenv("GRAPHQL_TOKEN")},
    Probe: verify.GraphQLRequest{
        OperationName: "GetOrder",
        Query:         `query GetOrder($id: ID!) { order(id: $id) { id status request_id } }`,
        Variables:     map[string]any{"id": "ord_100"},
    },
    Forward: verify.GraphQLRequest{
        OperationName: "CancelOrder",
        Query:         `mutation CancelOrder($id: ID!) { cancelOrder(id: $id) { id status } }`,
        Variables:     map[string]any{"id": "ord_100"},
    },
    Compensate: verify.GraphQLRequest{
        OperationName: "RestoreOrder",
        Query:         `mutation RestoreOrder($id: ID!) { restoreOrder(id: $id) { id status } }`,
        Variables:     map[string]any{"id": "ord_100"},
    },
    IgnoreFields: []string{"order.request_id"},
})
```

## Running the Strict Mock Tests

```bash
go test -race -v -run 'TestParseGraphQLResponse|TestVerifyGraphQLPair' ./packages/core/verify/...
```
