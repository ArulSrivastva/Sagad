# Contributing to the Broken-Undo Benchmark Suite

We collect real-world, reproducible undo/compensation failure modes so engineers can regression-test their agents and APIs in under 5 minutes.

## How to Add a New Target

1. **Create the next numbered directory** under `examples/verify-broken-targets/` (e.g., `11-<short-bug-slug>/`).
2. Keep it **100% self-contained and offline** (zero external accounts or paid APIs required). You can add a new `-mode=<slug>` in `./target/main.go` or provide standalone `probe.sh` / `act.sh` / `undo.sh` scripts.
3. Add a short `README.md` inside your directory explaining:
   - The real-world production failure bug being modeled.
   - Which phase of `sagactl verify` catches it.
   - Expected exit code (`2` for broken targets, `0` for fixed controls).
4. Add a `run.sh` script (marked executable with `chmod +x`) invoking `sagactl verify --probe ... --act ... --undo ... --ignore-fields updated_at --torture`.
5. Register the mode in `packages/core/verify/script_mode_test.go` and confirm `go test -count=1 ./packages/core/verify/...` verifies the exact exit code (`2`).
