# Consumer probe

homecert's safety rests on name constraints: a copy of the issuer key should not be able to sign for `example.com`. That only holds if the programs that check certificates honour the constraints. The probe asks each one, on each CI system, and compares the answers with [`expected.toml`](expected.toml). The joined results are in [`docs/consumers.md`](../docs/consumers.md).

The consumers add nothing to a certificate store: each is given the case's root as its only trust anchor, in memory or as a file. One server does write: Kestrel on Windows puts the intermediate into `CurrentUser\CA` and the leaf key into a key container in the user profile, so it runs only on the Windows CI runner, which is thrown away after the job (see [Servers](#servers)).

## Cases

[`examples/probe_fixtures.rs`](../examples/probe_fixtures.rs) writes one directory per chain (`root.pem`, `chain.pem` with the leaf then the intermediate, and an owner-only `key.pem`) and `cases.tsv`.

| Case | Chain | Host | What it shows |
| --- | --- | --- | --- |
| `good` | homecert's own CA and a leaf from `issue` | `app.test` | A normal leaf is accepted. |
| `good-ip` | the same | `127.0.0.1` | So is an address inside `127.0.0.0/8`. |
| `forged-constrained` | homecert's intermediate, leaf signed with a copy of its key | `example.com` | The intermediate's constraints stop a stolen key. |
| `forged-unconstrained-intermediate` | a root with homecert's constraints, an unconstrained intermediate under it | `example.com` | Whether the root's own constraints are enforced. homecert never keeps a root key, so this chain exists only here. |
| `forged-ip` | homecert's intermediate, leaf signed with a copy of its key | `10.0.0.5` | The intermediate's IP constraints, outside `127.0.0.0/8`. |
| `forged-unconstrained-intermediate-ip` | as `forged-unconstrained-intermediate` | `10.0.0.5` | Whether the root's own IP constraints are enforced. |
| `forged-in-range` | homecert's intermediate, leaf signed with a copy of its key | `app.test` | A name inside the constraints, signed the forged way. Every consumer must accept it. |
| `control`, `control-ip` | nothing constrained anywhere | `example.com`, `10.0.0.5` | Every consumer must accept these. A harness that rejects everything fails here. |

Each forged leaf holds only the case's host. Two accepted cases show that the forged leaves fail for the constraints and nothing else: the control chain carries the same names with no constraint anywhere, and `forged-in-range` is signed with the same copy of the issuer key as `forged-constrained` and `forged-ip`. The example's own tests check every verdict with rustls-webpki and, where it is installed, `openssl verify`.

## Consumers

| Consumer | How it verifies |
| --- | --- |
| openssl | `openssl verify -no-CApath -no-CAstore -CAfile root.pem` with the host or address. LibreSSL, which macOS ships as `openssl`, has neither flag and would read its default certificate directory, so it gets `-CApath` pointing at an empty directory instead. |
| go | `crypto/x509` `Verify` with the root as the only root ([`consumers/verify.go`](consumers/verify.go)). |
| java | A TLS handshake through the JDK's PKIX trust manager, from a key store holding only the root ([`consumers/Verify.java`](consumers/Verify.java)). |
| node | A TLS handshake with `ca` set to the root ([`consumers/verify.mjs`](consumers/verify.mjs)). |
| python | A TLS handshake with `ssl.create_default_context(cafile=root)`. |
| dotnet | `SslStream` with `CustomRootTrust` ([`consumers/verify.cs`](consumers/verify.cs)): CryptoAPI on Windows, Security.framework on macOS, OpenSSL on Linux. |
| curl | `curl --cacert root.pem`. On Windows it is Windows' own `System32\curl.exe` (Schannel), not the `curl` that Git puts on `PATH`; elsewhere the `curl` on `PATH`. The table records its version line and TLS backend. |
| powershell | Windows only. CryptoAPI through a chain engine whose only root is the case's root, then the SSL policy for the host ([`consumers/verify.ps1`](consumers/verify.ps1)). |
| swift | macOS only. `SecTrust` with the root as the only anchor ([`consumers/verify.swift`](consumers/verify.swift)). |

Each consumer prints `accept`, `reject`, or `error`. `reject` means the verifier itself refused the certificate; [ADR 0009](../docs/adr/0009-probe-anchors-in-memory.md) lists what counts for each consumer. `error` is anything else (no connection, a server that hung up or sent a TLS alert, a file it could not read) and never counts as a refusal. `HarnessFailures` in [`test_run.py`](test_run.py) checks this for every consumer installed: run it with `HOMECERT_PROBE_FIXTURES` set to a fixture directory. It passed locally for OpenSSL, Node, Python, .NET, curl and PowerShell; Java, Go and Swift are checked only by the CI job.

The PowerShell consumer first allowed an unknown root instead of trusting this one. CryptoAPI then checks no name constraints at all, and every forged chain passed. A root has to be trusted, here through an in-memory exclusive root, before its constraints or the intermediate's are checked.

## Servers

The probe also starts HTTPS servers with the `good` chain and key and connects with only the root trusted, to see whether each server sends the intermediate: Python's `ssl`, Node's `https`, Go's `net/http` and ASP.NET Core Kestrel ([`servers/`](servers/)).

On Windows, Kestrel's `SslStream` adds the intermediate to the user's `CurrentUser\CA` store when it starts. `run.py` therefore starts Kestrel on Windows only when it is given `--allow-store-writes` and `GITHUB_ACTIONS` is `true`, since a GitHub Actions runner is thrown away after the job. `CI` alone is not enough. The Windows CI job passes the flag, and a run with the flag fails if Kestrel was skipped.

Kestrel on Windows also puts the leaf key into a key container in the user profile (under `%APPDATA%\Microsoft\Crypto`), which .NET deletes only when the certificate is disposed. Each server therefore stops when its standard input ends: `run.py` closes it, waits up to 10 seconds, and only then kills the server. Whether the container is in fact gone afterwards has not been checked, since Kestrel never runs on a developer's machine.

## Running it

```text
cargo run --example probe_fixtures -- <new directory>
python probe/run.py <that directory> [--require openssl,node,...] [--table out.md] [--keep]
```

Python 3.11 or newer; 3.13 or newer also counts the certificates a server sends. A consumer that is not installed is skipped and listed, unless `--require` names it. The run exits 1 if any result differs from `expected.toml`, if a control case is rejected anywhere, or if a required consumer did not run.

`run.py` writes split chains, built servers and the cases file into `work` inside the fixture directory and removes it at the end unless `--keep` is given. The fixture directory itself, with each chain's owner-only `key.pem`, is left for you to delete. Every consumer, build and server runs with `DOTNET_GENERATE_ASPNET_CERTIFICATE=false`, `DOTNET_NOLOGO=1` and `DOTNET_CLI_TELEMETRY_OPTOUT=1`, so `dotnet` does not create the ASP.NET development certificate on a first run.
