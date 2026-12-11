# Public benchmark corpus policy

The proposed public source contains selected authored fixtures and benchmark code. Private research inputs, raw trials, fuzz findings, and captured import manifests need a separate reviewed disposition. A source file naming an artifact or peer does not grant permission to redistribute that artifact, its extracted members, or tool output.

Each public input needs a publisher or generation source, exact version and digest, acquisition or reproduction recipe, redistribution terms, and a task specification. A scored peer result also needs the exact tool builds and commands, host and cache state, matched deliverable, correctness oracle, original-byte checks where applicable, complete/partial/unsupported/failed counts, unexplored ranges, resource measurements, and durable reopen. If any prerequisite is missing, label the result historical or unranked and omit a numeric lead claim.

Synthetic fixtures can validate a narrow parser or instruction behavior. They do not alone establish broad researcher-workflow performance or whole-binary coverage. See [evidence status](evidence-status.md) for the current public comparison gate.
