# Security Policy

## Supported versions

Security fixes are maintained on the current `2.9.x` release line on the `main` branch.

| Version | Supported |
| --- | --- |
| 2.9.x | Yes |
| Older than 2.9 | No |

## Threat model and claims

The engineering threat model for every protocol layer lives in [`THREAT_MODEL.md`](THREAT_MODEL.md). Every mitigation row traces to an executable conformance check or unit test verified by `node aep-check.mjs`. Public capability boundaries and shipped versus planned scope are documented in [`PUBLIC_CLAIMS.md`](PUBLIC_CLAIMS.md).

## Reporting a vulnerability

Do not open a public GitHub issue for an unpatched security vulnerability.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting at https://github.com/thePM001/AEP-agent-element-protocol/security/advisories/new.

Include the affected component path, a minimal reproduction sequence or proof of concept, the impact on trust boundaries described in [`THREAT_MODEL.md`](THREAT_MODEL.md) and any suggested mitigation.

## Release provenance and verification

Tagged releases built by `.github/workflows/release.yml` publish SHA-256 checksums, a CycloneDX Software Bill of Materials (SBOM), Sigstore Cosign keyless signatures and GitHub SLSA Build provenance attestations. Verify downloaded release artifacts with `gh attestation verify` and `cosign verify-blob` before deploying to production hosts.
