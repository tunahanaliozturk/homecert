# 0009: The consumer probe trusts the root in memory, and only "reject" counts as a refusal

Status: accepted, 2026-11-28

## Context

The M2 probe asks each consumer (OpenSSL, Go, Java, Node, Python, .NET, curl, Windows PowerShell, Swift) whether it accepts each fixture. The answer that matters to users is what happens when homecert's root sits in the system store. Getting that answer means adding a root to a store, which the probe must not do on a developer's machine, and which on CI belongs to the store tests of M3 to M5.

Two things went wrong in the first version of the probe, both seen on Windows 11 on 2026-11-28:

- The PowerShell consumer let `X509Chain` accept an unknown root (`AllowUnknownCertificateAuthority`) and then checked that the chain ended at the fixture's root. CryptoAPI checked no name constraints in that mode, and all three forged leaves were accepted.
- The .NET consumer loaded the root with `CreateFromPemFile`, which looks for a private key in the same file, so it threw for every case. Every exception was reported as a refusal, so the forged cases looked right; only the control chain, which must be accepted, showed the fault.

## Decision

- Every consumer gets the fixture's root as its only trust anchor, in memory or as a file it is pointed at: `-CAfile` with `-no-CApath -no-CAstore` (with LibreSSL, an empty `-CApath`), a one-entry key store for Java, `CustomRootTrust` for .NET, `SecTrustSetAnchorCertificates` with anchors only for Swift, `cafile` or `ca` for Python and Node, `--cacert` for curl. Nothing is added to a store.
- On Windows, CryptoAPI is reached through a chain engine whose exclusive root store (`hExclusiveRoot`) is an in-memory store holding only the fixture's root, then the SSL policy for the host. That is what .NET's `CustomRootTrust` does on Windows, and it makes CryptoAPI treat the root as trusted, which is when it checks constraints.
- A consumer prints `accept`, `reject` or `error`. `reject` is reserved for the verifier refusing the certificate: for OpenSSL a failure with an `error N at depth` line; for Python `SSLCertVerificationError`; for curl exit 60, or exit 35 when curl names a certificate verification error; for Java a `CertificateException` in the cause chain; for Node `authorizationError` or a failed `checkServerIdentity` after a handshake that completed with `rejectUnauthorized` off; for .NET the `SslPolicyErrors` its validation callback saw; for PowerShell a name constraint status bit on the chain or `CERT_E_CN_NO_MATCH` from the SSL policy; for Go a failed `Verify`; for Swift `SecTrustEvaluateWithError` returning false. Anything else is `error`, which never matches `expected.toml`. The first version also counted `SSLException`, `AuthenticationException`, any Node error without a system call, OpenSSL exit 2 and curl exit 35 on their own, and a server sending a TLS alert passed as a refusal in Node and .NET.
- A server whose platform writes to a store is started only with `--allow-store-writes` on a GitHub Actions runner (`GITHUB_ACTIONS` is `true`), which is thrown away after the job. Kestrel on Windows is the one case: its `SslStream` added the intermediate to `CurrentUser\CA`. `CI` being set is not enough, since a developer may have it set.

## Consequences

- The probe answers "does this verifier enforce the constraints of a root it trusts", not "does it enforce them for a root in the system store". For OpenSSL, Java, Node, Python and Apple's verifier these are the same code path. Go is not: with `Roots` set, as in the probe, `crypto/x509` runs its own verifier on every system, while with the system roots it hands the chain to CryptoAPI on Windows and to Security.framework on macOS. The Go column therefore speaks for Go's own verifier, which is what Go programs use on Linux, and not for Go programs that use the system store on Windows or macOS. For CryptoAPI they may not be, so the second half of open question 1 waits for M4, which installs into `windows-machine` on the runner and checks the forged leaf there.
- A broken harness shows up as `error`, not as a refusal: `HarnessFailures` in `probe/test_run.py` points every consumer on the machine at a dead port, a server that hangs up, a server that sends a TLS alert, a missing and a garbage root file, and an empty chain file, one fault per call, and requires `error` from each. The control chain catches a consumer that refuses everything for some other reason. On Windows 11 on 2026-11-28 this held for OpenSSL, Node, Python, .NET, curl and PowerShell. Java, Go and Swift were not installed there, so their consumers were unverified until the CI probe job ran the same test, which passed on all three runners on 2026-11-29 (run 46197564880); Go verifies files only, and on an empty chain file it crashes, which counts as `error` because it prints no verdict.
- Running the probe locally on Windows never covers Kestrel. The CI job does, and fails if Kestrel is skipped there.
