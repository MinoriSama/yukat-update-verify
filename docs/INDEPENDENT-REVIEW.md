# Independent review kit

Status: no independent reviewer has been assigned. Automated and author-run tests are not an external audit.

Use an isolated machine with .NET 8. Do not provide private YuKat source, signing keys, customer data or installation credentials.

1. Read `SECURITY.md`, `docs/PROTOCOL.md`, `docs/KEY-ROTATION.md` and the small verifier implementation.
2. Check trust provisioning, canonical bytes and the V1/V2 separation. Attempt duplicate fields, malformed numbers, URL authority tricks, a wrong key, modified payloads and oversized streaming input.
3. Attempt signed expired/future metadata, counter rollback, conflicting equal-counter replay and clock rollback. Confirm that the application must preserve its own protected counter/digest/time after package verification.
4. Run `check.ps1`; independently alter its fixtures instead of relying solely on the supplied assertions. Confirm that no downloaded bytes are executed and no private keys are exported.
5. Restore `examples/MinimalApp` from the public NuGet.org feed with `Yukat.UpdateVerify` 0.2.0 and install `Yukat.UpdateVerify.Tool` 0.2.0 into a temporary tool directory. Use a temporary package cache and a NuGet.config containing only `https://api.nuget.org/v3/index.json`. Run the positive V2 example and a damaged package case. Inspect both downloaded nupkg archives, their dependency declarations and licensing. Local package builds are a separate reproducibility check and do not prove that the published package works.
6. Record the exact commit, SDK/OS, commands, findings and remaining limits. Report vulnerabilities privately to the address in `SECURITY.md`.

Completion requires a named external reviewer and their actual report. This file is preparation, not that report.
