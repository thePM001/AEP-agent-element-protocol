## Summary

Describe the change and the problem it resolves.

## Verification checklist

- [ ] `node aep-check.mjs` passes
- [ ] `cargo fmt --all --check` and workspace clippy (warnings denied) pass
- [ ] `cargo test --workspace` passes
- [ ] `RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" cargo doc --workspace --no-deps` passes
- [ ] TypeScript typecheck, lint and Vitest suites pass
- [ ] Threat model, public claims table and changelog updated when applicable
