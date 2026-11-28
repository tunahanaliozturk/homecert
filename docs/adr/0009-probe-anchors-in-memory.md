# 0009: The consumer probe trusts the root in memory, and only "reject" counts as a refusal

Status: accepted, 2026-11-28

## Context

The M2 probe asks each consumer (OpenSSL, Go, Java, Node, Python, .NET, curl, Windows PowerShell, Swift) whether it accepts each fixture. The answer that matters to users is what happens when homecert's root sits in the system store. Getting that answer means adding a root to a store, which the probe must not do on a developer's machine, and which on CI belongs to the store tests of M3 to M5.

Two things went wrong in the first version of the probe, both seen on Windows 11 on 2026-11-28:

- The PowerShell consumer let `X509Chain` accept an unknown root (`AllowUnknownCertificateAuthority`) and then checked that the chain ended at the fixture's root. CryptoAPI checked no name constraints in that mode, and all three forged leaves were accepted.
- The .NET consumer loaded the root with `CreateFromPemFile`, which looks for a private key in the same file, so it threw for every case. Every exception was reported as a refusal, so the forged cases looked right; only the control chain, which must be accepted, showed the fault.

## Decision

- Every consumer gets the fixture's root as its only trust anchor, in memory or as a file it is pointed at: `-CAfile` with `-no-CApath -no-CAstore`, a one-entry key store for Java, `CustomRootTrust` for .NET, `SecTrustSetAnchorCertificates` with anchors only for Swift, `cafile` or `ca` for Python and Node, `--cacert` for curl. Nothing is added to a store.
- On Windows, CryptoAPI is reached through a chain engine whose exclusive root store (`hExclusiveRoot`) is an in-memory store holding only the fixture's root, then the SSL policy for the host. That is what .NET's `CustomRootTrust` does on Windows, and it makes CryptoAPI treat the root as trusted, which is when it checks constraints.
- A consumer prints `accept`, `reject` or `error`. `reject` is reserved for the TLS library or verifier refusing the certificate (OpenSSL exit 2, `SSLCertVerificationError`, `AuthenticationException`, `SSLException` or `CertificateException`, curl exit 35 or 60, a Node error that is not a system call error). Anything else is `error`, which never matches `expected.toml`.
- A server whose platform writes to a store is started only with `--allow-store-writes` on a GitHub Actions runner (`GITHUB_ACTIONS` is `true`), which is thrown away after the job. Kestrel on Windows is the one case: its `SslStream` added the intermediate to `CurrentUser\CA`. `CI` being set is not enough, since a developer may have it set.

## Consequences

- The probe answers "does this verifier enforce the constraints of a root it trusts", not "does it enforce them for a root in the system store". For OpenSSL, Go, Java, Node, Python and Apple's verifier these are the same code path. For CryptoAPI they may not be, so the second half of open question 1 waits for M4, which installs into `windows-machine` on the runner and checks the forged leaf there.
- A broken consumer cannot pass as a careful one: a crash, a missing file or a dead port shows up as `error`, and the control chain catches a consumer that refuses everything for some other reason.
- Running the probe locally on Windows never covers Kestrel. The CI job does, and fails if Kestrel is skipped there.
