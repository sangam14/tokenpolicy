# Lean 4 Stage 3 model

This Lake project models the Stage 3 decision to re-evaluate after Stage 2
modifies input. It proves that re-evaluation runs at most once, runs after an
unblocked modification, and that the final token count comes from the
re-evaluation when it runs.

Run with the pinned Lean toolchain:

```bash
lake build
```

This proves properties of the reference model, not the Rust implementation.
Keep the model aligned with `tp-policy`. Workspace tests and the existing
Kani harness exercise Rust code; the Verus file is a separate specification.
