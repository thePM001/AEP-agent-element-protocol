# Contributing to AEP 2.9

Contributions to the Agent Element Protocol open-source reference implementation are welcome through GitHub pull requests and issue reports.

## Local verification before opening a pull request

Run the repository checks from the workspace root before pushing changes:

```bash
node aep-check.mjs
cargo fmt --all --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets
cargo test --workspace
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" cargo doc --workspace --no-deps
npm run typecheck
npm run lint
npm test
```

## Structural and code standards

- Keep production Rust source files at or below 1,000 lines and respect crate dependency layers checked by `node AEP-User-Experience/harness/check-cargo-layers.mjs`.
- Keep public documentation accurate and trace any new shipped capability claim in [`PUBLIC_CLAIMS.md`](PUBLIC_CLAIMS.md) and any new security mitigation in [`THREAT_MODEL.md`](THREAT_MODEL.md).
- Pin container base images in `Dockerfile` by SHA-256 digest and pin GitHub Actions workflows by full commit SHA.
- Never place secrets, private keys or live operator credentials in source files or tests.

## Licensing

By contributing to this repository you agree that your contributions are licensed under the Apache License 2.0 in [`LICENSE`](LICENSE) alongside the attribution terms in [`NOTICE`](NOTICE).
