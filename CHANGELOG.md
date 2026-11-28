# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/).

## Unreleased

- Repository scaffold, design document and roadmap.
- Name rules: DNS names, wildcards and IP ranges, and the `permits` check, with an 82-input table cross-checked against rustls-webpki and OpenSSL.
- Root, constrained intermediate and leaf certificates; the root key is dropped after it signs the intermediate.
- Owner-only, atomic file writes on Unix and Windows; `issue` logic with mkcert's default file names. No command line yet.
- Review fixes before the first push: `issue` no longer leaves a key behind when the certificate cannot be written; a CA directory whose intermediate does not chain to its root is refused; Windows files cannot be opened by anyone else before their DACL is set; an empty or relative `SystemRoot` is refused; leaves get random serial numbers and never outlive the intermediate; a doubled `0.0.0.0/0` exclusion is no longer read as "no IP addresses"; wildcards longer than 253 characters are refused; OpenSSL cross-checks every constraint list with only homecert's root trusted, and says when it is skipped.
- Windows owner-only files and the CA directory now get exactly one DACL entry, for the current user, even where the parent directory passes no entries down. Before, entries from the token's default DACL (SYSTEM, Administrators) stayed, which the first elevated CI run showed.
- `issue` refuses a certificate path that names the key file or a file of the CA; a CA whose intermediate has ended issues nothing; the root and intermediate get random serial numbers.
- Consumer probe: a fixture generator (`examples/probe_fixtures.rs`), `probe/run.py` with OpenSSL, Go, Java, Node, Python, .NET, curl, Windows PowerShell and Swift consumers, HTTPS servers that show whether the intermediate is sent, `probe/expected.toml`, and a CI job on Linux, macOS and Windows. `docs/consumers.md` holds a local Windows run until the first CI table replaces it.
- Consumer probe review fixes: Kestrel starts only with `--allow-store-writes` on GitHub Actions and is shut down gracefully; children never create the ASP.NET development certificate; the work directory is removed; only a verifier's refusal counts as `reject` in every consumer, checked by a test that points each consumer at a broken harness; new `forged-in-range` and `forged-unconstrained-intermediate-ip` cases; LibreSSL isolated with an empty `-CApath`; Windows' own curl on Windows; deadlines for the server port and for each consumer. `issue` also refuses Windows aliases of a CA file (trailing dots and spaces, 8.3 short names).
