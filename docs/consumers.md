# Consumers

Written by the probe job of CI run 46197564880 for commit 676f0c70a742ff12a6d3b99ca88f9d4f9f6660b6. Each consumer was given the fixture's root as its only trust anchor and added nothing to a certificate store. Kestrel on the Windows runner, which is thrown away after the job, wrote the intermediate to CurrentUser\CA and the leaf key to a key container in the user profile. See probe/README.md for what each case is.

## macos: macOS-26.7.2-arm64-arm-64bit-Mach-O

| Case | Host | openssl | go | java | node | python | dotnet | curl | swift |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| good | `app.test` | accept | accept | accept | accept | accept | accept | accept | accept |
| good-ip | `127.0.0.1` | accept | accept | accept | accept | accept | accept | accept | accept |
| forged-constrained | `example.com` | reject | reject | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate | `example.com` | reject | reject | accept | reject | reject | reject | reject | reject |
| forged-ip | `10.0.0.5` | reject | reject | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate-ip | `10.0.0.5` | reject | reject | accept | reject | reject | reject | reject | reject |
| forged-in-range | `app.test` | accept | accept | accept | accept | accept | accept | accept | accept |
| control | `example.com` | accept | accept | accept | accept | accept | accept | accept | accept |
| control-ip | `10.0.0.5` | accept | accept | accept | accept | accept | accept | accept | accept |

| Server | Intermediate | Detail |
| --- | --- | --- |
| python | sent | 2 certificates sent |
| node | sent | 2 certificates sent |
| go | sent | 2 certificates sent |
| kestrel | sent | 2 certificates sent |

Versions:

- openssl: OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)
- go: go version go1.27.4 darwin/arm64
- java: openjdk version "25.0.5.1" 2026-11-17 LTS
- node: v24.22.3
- python: Python 3.14.10, OpenSSL 3.5.9 29 Sep 2026
- dotnet: 11.0.100
- curl: curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 nghttp2/1.68.1 (TLS backend: (SecureTransport) LibreSSL/3.3.6)
- swift: Apple Swift version 6.3.3 (swiftlang-6.3.3.1.3 clang-2100.1.1.101)

<details><summary>Why each case was rejected</summary>

- `forged-constrained`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-constrained-leaf.pem: verification failed
- `forged-constrained`, go: x509: a root or intermediate certificate is not authorized to sign for this name: DNS name "example.com" is not permitted by any constraint
- `forged-constrained`, java: sun.security.validator.ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: name constraints check failed
- `forged-constrained`, node: UNSPECIFIED
- `forged-constrained`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-constrained`, dotnet: RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-constrained`, curl: exit 60: curl: (60) SSL certificate problem: permitted subtree violation More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please 
- `forged-constrained`, swift: “example.com” certificate is not standards compliant
- `forged-unconstrained-intermediate`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-unconstrained-intermediate-leaf.pem: verification failed
- `forged-unconstrained-intermediate`, go: x509: a root or intermediate certificate is not authorized to sign for this name: DNS name "example.com" is not permitted by any constraint
- `forged-unconstrained-intermediate`, node: UNSPECIFIED
- `forged-unconstrained-intermediate`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-unconstrained-intermediate`, dotnet: RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-unconstrained-intermediate`, curl: exit 60: curl: (60) SSL certificate problem: permitted subtree violation More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please 
- `forged-unconstrained-intermediate`, swift: “example.com” certificate is not standards compliant
- `forged-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-ip-leaf.pem: verification failed
- `forged-ip`, go: x509: a root or intermediate certificate is not authorized to sign for this name: IP address "10.0.0.5" is not permitted by any constraint
- `forged-ip`, java: sun.security.validator.ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: name constraints check failed
- `forged-ip`, node: UNSPECIFIED
- `forged-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-ip`, dotnet: RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-ip`, curl: exit 60: curl: (60) SSL certificate problem: permitted subtree violation More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please 
- `forged-ip`, swift: An invalid name was encountered.
- `forged-unconstrained-intermediate-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-unconstrained-intermediate-ip-leaf.pem: verification failed
- `forged-unconstrained-intermediate-ip`, go: x509: a root or intermediate certificate is not authorized to sign for this name: IP address "10.0.0.5" is not permitted by any constraint
- `forged-unconstrained-intermediate-ip`, node: UNSPECIFIED
- `forged-unconstrained-intermediate-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-unconstrained-intermediate-ip`, dotnet: RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-unconstrained-intermediate-ip`, curl: exit 60: curl: (60) SSL certificate problem: permitted subtree violation More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please 
- `forged-unconstrained-intermediate-ip`, swift: An invalid name was encountered.

</details>
## linux: Linux-7.0.0-1020-azure-x86_64-with-glibc2.43

| Case | Host | openssl | go | java | node | python | dotnet | curl |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| good | `app.test` | accept | accept | accept | accept | accept | accept | accept |
| good-ip | `127.0.0.1` | accept | accept | accept | accept | accept | accept | accept |
| forged-constrained | `example.com` | reject | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate | `example.com` | reject | reject | accept | reject | reject | reject | reject |
| forged-ip | `10.0.0.5` | reject | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate-ip | `10.0.0.5` | reject | reject | accept | reject | reject | reject | reject |
| forged-in-range | `app.test` | accept | accept | accept | accept | accept | accept | accept |
| control | `example.com` | accept | accept | accept | accept | accept | accept | accept |
| control-ip | `10.0.0.5` | accept | accept | accept | accept | accept | accept | accept |

| Server | Intermediate | Detail |
| --- | --- | --- |
| python | sent | 2 certificates sent |
| node | sent | 2 certificates sent |
| go | sent | 2 certificates sent |
| kestrel | sent | 2 certificates sent |

Versions:

- openssl: OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)
- go: go version go1.27.4 linux/amd64
- java: openjdk version "25.0.5.1" 2026-11-17 LTS
- node: v24.22.3
- python: Python 3.14.10, OpenSSL 3.5.5 27 Jan 2026
- dotnet: 11.0.100
- curl: curl 8.18.0 (x86_64-pc-linux-gnu) libcurl/8.18.0 OpenSSL/3.5.5 zlib/1.3.1 brotli/1.2.0 zstd/1.5.7 libidn2/2.3.8 libpsl/0.21.2 libssh2/1.11.1 nghttp2/1.68.0 librtmp/2.3 mit-krb5/1.22.1 OpenLDAP/2.6.10 (TLS backend: OpenSSL/3.5.5)

<details><summary>Why each case was rejected</summary>

- `forged-constrained`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-constrained-leaf.pem: verification failed
- `forged-constrained`, go: x509: a root or intermediate certificate is not authorized to sign for this name: DNS name "example.com" is not permitted by any constraint
- `forged-constrained`, java: sun.security.validator.ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: name constraints check failed
- `forged-constrained`, node: UNSPECIFIED
- `forged-constrained`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-constrained`, dotnet: RemoteCertificateChainErrors: Authentication failed, see inner exception.
- `forged-constrained`, curl: exit 60: curl: (60) SSL certificate OpenSSL verify result: permitted subtree violation (47) More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how
- `forged-unconstrained-intermediate`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-unconstrained-intermediate-leaf.pem: verification failed
- `forged-unconstrained-intermediate`, go: x509: a root or intermediate certificate is not authorized to sign for this name: DNS name "example.com" is not permitted by any constraint
- `forged-unconstrained-intermediate`, node: UNSPECIFIED
- `forged-unconstrained-intermediate`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-unconstrained-intermediate`, dotnet: RemoteCertificateChainErrors: Authentication failed, see inner exception.
- `forged-unconstrained-intermediate`, curl: exit 60: curl: (60) SSL certificate OpenSSL verify result: permitted subtree violation (47) More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how
- `forged-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-ip-leaf.pem: verification failed
- `forged-ip`, go: x509: a root or intermediate certificate is not authorized to sign for this name: IP address "10.0.0.5" is not permitted by any constraint
- `forged-ip`, java: sun.security.validator.ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: name constraints check failed
- `forged-ip`, node: UNSPECIFIED
- `forged-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-ip`, dotnet: RemoteCertificateChainErrors: Authentication failed, see inner exception.
- `forged-ip`, curl: exit 60: curl: (60) SSL certificate OpenSSL verify result: permitted subtree violation (47) More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how
- `forged-unconstrained-intermediate-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>/work/forged-unconstrained-intermediate-ip-leaf.pem: verification failed
- `forged-unconstrained-intermediate-ip`, go: x509: a root or intermediate certificate is not authorized to sign for this name: IP address "10.0.0.5" is not permitted by any constraint
- `forged-unconstrained-intermediate-ip`, node: UNSPECIFIED
- `forged-unconstrained-intermediate-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-unconstrained-intermediate-ip`, dotnet: RemoteCertificateChainErrors: Authentication failed, see inner exception.
- `forged-unconstrained-intermediate-ip`, curl: exit 60: curl: (60) SSL certificate OpenSSL verify result: permitted subtree violation (47) More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how

</details>
## windows: Windows-2025Server-10.0.26100-SP0

| Case | Host | openssl | go | java | node | python | dotnet | curl | powershell |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| good | `app.test` | accept | accept | accept | accept | accept | accept | accept | accept |
| good-ip | `127.0.0.1` | accept | accept | accept | accept | accept | accept | accept | accept |
| forged-constrained | `example.com` | reject | reject | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate | `example.com` | reject | reject | accept | reject | reject | reject | reject | reject |
| forged-ip | `10.0.0.5` | reject | reject | reject | reject | reject | reject | reject | reject |
| forged-unconstrained-intermediate-ip | `10.0.0.5` | reject | reject | accept | reject | reject | reject | reject | reject |
| forged-in-range | `app.test` | accept | accept | accept | accept | accept | accept | accept | accept |
| control | `example.com` | accept | accept | accept | accept | accept | accept | accept | accept |
| control-ip | `10.0.0.5` | accept | accept | accept | accept | accept | accept | accept | accept |

| Server | Intermediate | Detail |
| --- | --- | --- |
| python | sent | 2 certificates sent |
| node | sent | 2 certificates sent |
| go | sent | 2 certificates sent |
| kestrel | sent | 2 certificates sent |

Versions:

- openssl: OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)
- go: go version go1.27.4 windows/amd64
- java: openjdk version "25.0.5.1" 2026-11-17 LTS
- node: v24.22.3
- python: Python 3.14.10, OpenSSL 3.5.9 29 Sep 2026
- dotnet: 11.0.100
- curl: curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP (TLS backend: Schannel)
- powershell: Windows PowerShell 5.1.26100.33822

<details><summary>Why each case was rejected</summary>

- `forged-constrained`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-constrained-leaf.pem: verification failed
- `forged-constrained`, go: x509: a root or intermediate certificate is not authorized to sign for this name: DNS name "example.com" is not permitted by any constraint
- `forged-constrained`, java: sun.security.validator.ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: name constraints check failed
- `forged-constrained`, node: UNSPECIFIED
- `forged-constrained`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-constrained`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-constrained`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-constrained`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)
- `forged-unconstrained-intermediate`, openssl: CN=example.com error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-unconstrained-intermediate-leaf.pem: verification failed
- `forged-unconstrained-intermediate`, go: x509: a root or intermediate certificate is not authorized to sign for this name: DNS name "example.com" is not permitted by any constraint
- `forged-unconstrained-intermediate`, node: UNSPECIFIED
- `forged-unconstrained-intermediate`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-unconstrained-intermediate`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-unconstrained-intermediate`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-unconstrained-intermediate`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)
- `forged-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-ip-leaf.pem: verification failed
- `forged-ip`, go: x509: a root or intermediate certificate is not authorized to sign for this name: IP address "10.0.0.5" is not permitted by any constraint
- `forged-ip`, java: sun.security.validator.ValidatorException: PKIX path validation failed: java.security.cert.CertPathValidatorException: name constraints check failed
- `forged-ip`, node: UNSPECIFIED
- `forged-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-ip`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-ip`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-ip`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)
- `forged-unconstrained-intermediate-ip`, openssl: error 47 at 0 depth lookup: permitted subtree violation error <fixtures>\work\forged-unconstrained-intermediate-ip-leaf.pem: verification failed
- `forged-unconstrained-intermediate-ip`, go: x509: a root or intermediate certificate is not authorized to sign for this name: IP address "10.0.0.5" is not permitted by any constraint
- `forged-unconstrained-intermediate-ip`, node: UNSPECIFIED
- `forged-unconstrained-intermediate-ip`, python: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: permitted subtree violation (_ssl.c:1085)
- `forged-unconstrained-intermediate-ip`, dotnet: RemoteCertificateNameMismatch, RemoteCertificateChainErrors: The remote certificate was rejected by the provided RemoteCertificateValidationCallback.
- `forged-unconstrained-intermediate-ip`, curl: exit 60: curl: (60) schannel: error 0x00004000 More details here: https://curl.se/docs/sslcerts.html curl failed to verify the legitimacy of the server and therefore could not establish a secure connection to it. To learn more about this situation and how to fix it, please visit the webpage mentione
- `forged-unconstrained-intermediate-ip`, powershell: chain error status 0x4000 (HasNotPermittedNameConstraint)

</details>
