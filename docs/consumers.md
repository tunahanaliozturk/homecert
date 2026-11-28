# Consumers

What each consumer said about each probe case, with the case's root as its only trust anchor. The consumers added nothing to a certificate store. [probe/README.md](../probe/README.md) says what each case is, and [probe/expected.toml](../probe/expected.toml) what each consumer must say.

**This is a local run, not yet the CI table.** It was made on 2026-11-28 on Windows 11 with `cargo run --example probe_fixtures` and `python probe/run.py --require openssl,node,python,dotnet,curl,powershell`, without `--allow-store-writes`. Go and Java were not installed, so they are missing. The `probe` CI job runs every consumer on Linux, macOS and Windows; its `consumers.md` artifact replaces this file after the first CI run.

Kestrel was skipped here on purpose: on Windows it adds the intermediate to `CurrentUser\CA` and keeps the leaf key in a key container in the user profile, so it runs only on the throwaway Windows CI runner. An earlier local run, before that guard, found that it sent only the leaf (see `expected.toml`), and left the probe's intermediate in this machine's `CurrentUser\CA`.

## windows: Windows-11-10.0.26100-SP0

| Case | Host | openssl | node | python | dotnet | curl | powershell |
| --- | --- | --- | --- | --- | --- | --- | --- |
| good | `app.test` | accept | accept | accept | accept | accept | accept |
| good-ip | `127.0.0.1` | accept | accept | accept | accept | accept | accept |
| forged-constrained | `example.com` | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate | `example.com` | reject | reject | reject | reject | reject | reject |
| forged-ip | `10.0.0.5` | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate-ip | `10.0.0.5` | reject | reject | reject | reject | reject | reject |
| forged-in-range | `app.test` | accept | accept | accept | accept | accept | accept |
| control | `example.com` | accept | accept | accept | accept | accept | accept |
| control-ip | `10.0.0.5` | accept | accept | accept | accept | accept | accept |

| Server | Intermediate | Detail |
| --- | --- | --- |
| python | sent | 2 certificates sent |
| node | sent | 2 certificates sent |
| kestrel | skipped | adds the intermediate to CurrentUser\CA; runs only with --allow-store-writes on GitHub Actions |

Versions:

- openssl: OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026)
- node: v26.8.2
- python: Python 3.15.0b2, OpenSSL 3.5.6 7 Apr 2026
- dotnet: 11.0.100
- curl: curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP (TLS backend: Schannel)
- powershell: Windows PowerShell 5.1.26100.9711

<details><summary>Why each case was rejected</summary>

- `forged-constrained`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-constrained-leaf.pem: verification failed
- `forged-constrained`, node: UNSPECIFIED
- `forged-constrained`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1143)
- `forged-constrained`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-constrained`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-constrained`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)
- `forged-unconstrained-intermediate`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-unconstrained-intermediate-leaf.pem: verification failed
- `forged-unconstrained-intermediate`, node: UNSPECIFIED
- `forged-unconstrained-intermediate`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1143)
- `forged-unconstrained-intermediate`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-unconstrained-intermediate`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-unconstrained-intermediate`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)
- `forged-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-ip-leaf.pem: verification failed
- `forged-ip`, node: UNSPECIFIED
- `forged-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1143)
- `forged-ip`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-ip`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-ip`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)
- `forged-unconstrained-intermediate-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-unconstrained-intermediate-ip-leaf.pem: verification failed
- `forged-unconstrained-intermediate-ip`, node: UNSPECIFIED
- `forged-unconstrained-intermediate-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1143)
- `forged-unconstrained-intermediate-ip`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-unconstrained-intermediate-ip`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-unconstrained-intermediate-ip`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)

</details>
