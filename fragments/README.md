# CloudPilot Shared Integration Fragments (`fragments/`)

This directory holds per-task integration fragment requests emitted by parallel
Stage B, Stage C, and Stage D workers when a task needs coordinated updates to
shared artifacts (migrations, OpenAPI path/schema additions, route wiring, or
generated frontend client updates).

## Rules

1. Workers must NOT directly edit another task's owned files or shared
   integration artifacts unless explicitly authorized.
2. Each worker places fragment proposals under `fragments/<TASK_ID>/` (for
   example, `fragments/D07/openapi.yaml` or `fragments/C01/notes.md`).
3. The Integrator applies approved fragments deterministically into:
   - `migrations/`
   - `design/http/openapi.yaml` & `web/src/api/schema.d.ts`
   - `crates/cp-http/src/routes/mod.rs`
