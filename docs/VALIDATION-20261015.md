# Published package validation

Author-run verification on Windows, 2026-10-15. This is not an independent audit.
Library, CLI and fixture sources: commit `f71599e78b2d8c712198dc3238f58eac46d26ef1` / tag `v0.2.0`.
SDK: .NET `8.0.423`.

- `check.ps1`: 56 library assertions and 5 CLI cases passed, using synthetic data and an ephemeral key. No private key was exported.
- Restored `examples/MinimalApp` against `Yukat.UpdateVerify` 0.2.0 with a fresh package cache and a NuGet.config containing only the public NuGet.org feed.
- Installed `Yukat.UpdateVerify.Tool` 0.2.0 into a temporary tool directory from the same public feed.
- The sample and installed CLI accepted the synthetic V2 manifest and original package, then both returned exit code 1 after one package byte was changed. No package was installed or executed.

| Downloaded package | Bytes | SHA-256 |
| --- | ---: | --- |
| `Yukat.UpdateVerify` 0.2.0 | 27,655 | `05d5bf28c0f0c5b7cc80a3a06a81524b7263ea779972b4969cd339a2b3fe93a3` |
| `Yukat.UpdateVerify.Tool` 0.2.0 | 46,069 | `6eb8141c6941110331e5828bf9997b064c3a0d06d8b6168a91528975a5cd51a8` |

Hashes identify the downloaded archives, including NuGet.org signing. They do not replace package verification, trust provisioning, or a review of the integrating application.

Independent review remains open. The [review kit](INDEPENDENT-REVIEW.md) describes the required checks and reporting; no external participant or report has been supplied.
