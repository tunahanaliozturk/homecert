"""Runs the consumer probe: every consumer on this machine verifies every
fixture, and the results are compared with expected.toml.

Usage:
    cargo run --example probe_fixtures -- <dir>
    python probe/run.py <dir> [--require a,b,...] [--table out.md] [--allow-store-writes] [--keep]

Needs Python 3.11 or newer (tomllib); 3.13 or newer also counts the
certificates a server sends. Exits 1 if any result differs from
expected.toml, if a control case is rejected anywhere, if a consumer gives no
verdict, or if a consumer named in --require cannot be run. Writes the
results as a Markdown section to --table, and prints it.

The consumers touch no trust store: every consumer is given the fixture's
root as its only anchor. Kestrel on Windows writes the intermediate to
CurrentUser\\CA and the leaf key to a key container in the user profile, so
it starts there only with --allow-store-writes on GitHub Actions, whose
runner is thrown away after the job.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import tomllib
from collections.abc import Mapping
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONSUMERS_DIR = HERE / "consumers"
SERVERS_DIR = HERE / "servers"
OS = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
EXE = ".exe" if OS == "windows" else ""
TIMEOUT = 600


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def child_env() -> dict[str, str]:
    """The environment of every consumer, build and server."""
    env = dict(os.environ)
    # A module path inherited from PowerShell 7 breaks Windows PowerShell.
    env.pop("PSModulePath", None)
    # On its first run, dotnet creates the ASP.NET development certificate
    # and may trust it; none of that is wanted here.
    env["DOTNET_GENERATE_ASPNET_CERTIFICATE"] = "false"
    env["DOTNET_NOLOGO"] = "1"
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    return env


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=TIMEOUT, env=child_env(), **kwargs
    )


def first_line(cmd: list[str]) -> str:
    try:
        out = run(cmd)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"unknown ({e})"
    text = (out.stdout + out.stderr).strip()
    return text.splitlines()[0] if text else "unknown"


# --- Fixture servers ----------------------------------------------------------


class TlsServer:
    """An OpenSSL server (Python's ssl module) on 127.0.0.1 that sends the
    whole chain file, answers one HTTP request per connection, and ignores
    clients that give up during the handshake."""

    def __init__(self, chain: Path, key: Path):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(chain, key)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(10)
        try:
            with self.context.wrap_socket(conn, server_side=True) as tls:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                tls.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"
                )
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self.listener.close()


# --- Consumers -------------------------------------------------------------------
#
# Each consumer takes the list of cases (name, root, chain, host, port) and
# returns {case: (verdict, reason)}, where the verdict is "accept", "reject"
# or "error". A consumer that is not installed returns None.

Case = tuple[str, Path, Path, str, int]


def parse_verdicts(out: subprocess.CompletedProcess) -> dict[str, tuple[str, str]]:
    verdicts = {}
    for line in out.stdout.splitlines():
        fields = line.rstrip("\r").split("\t")
        if len(fields) >= 2 and fields[1] in ("accept", "reject", "error"):
            verdicts[fields[0]] = (fields[1], fields[2] if len(fields) > 2 else "")
    if out.returncode != 0 or not verdicts:
        reason = f"exit {out.returncode}: {(out.stderr or out.stdout).strip()[:500]}"
        print(f"  consumer failed, {reason}", file=sys.stderr)
    return verdicts


def cases_file(work: Path, cases: list[Case]) -> Path:
    path = work / "run-cases.tsv"
    path.write_text(
        "".join(f"{n}\t{r}\t{c}\t{h}\t{p}\n" for n, r, c, h, p in cases),
        encoding="utf-8",
    )
    return path


def split_chain(chain: Path, work: Path) -> tuple[Path, Path]:
    end = "-----END CERTIFICATE-----"
    leaf, rest = chain.read_text(encoding="utf-8").split(end, 1)
    leaf_path = work / f"{chain.parent.name}-leaf.pem"
    rest_path = work / f"{chain.parent.name}-untrusted.pem"
    leaf_path.write_text(leaf + end + "\n", encoding="utf-8")
    rest_path.write_text(rest.lstrip(), encoding="utf-8")
    return leaf_path, rest_path


def consumer_openssl(cases: list[Case], work: Path):
    if not shutil.which("openssl"):
        return None
    isolate = openssl_isolation(first_line(["openssl", "version"]), work)
    verdicts = {}
    for name, root, chain, host, _ in cases:
        try:
            leaf, untrusted = split_chain(chain, work)
        except (OSError, ValueError) as e:
            verdicts[name] = ("error", f"cannot split {chain.name}: {e}")
            continue
        check = "-verify_ip" if is_ip(host) else "-verify_hostname"
        out = run(
            ["openssl", "verify", *isolate, "-purpose", "sslserver", check, host,
             "-CAfile", str(root), "-untrusted", str(untrusted), str(leaf)]
        )
        text = (out.stdout + out.stderr).strip().replace("\n", " ")
        verdict = openssl_verdict(out.returncode, text)
        verdicts[name] = (verdict, "" if verdict == "accept" else text)
    return verdicts


def openssl_isolation(version: str, work: Path) -> list[str]:
    """The flags that keep `openssl verify` from trusting anything but
    -CAfile. LibreSSL, which macOS ships as openssl, has no -no-CApath or
    -no-CAstore, and without -CApath it reads the default certificate
    directory; an empty directory as -CApath keeps that out."""
    if version.startswith("OpenSSL"):
        return ["-no-CApath", "-no-CAstore"]
    empty = work / "empty-capath"
    empty.mkdir(exist_ok=True)
    return ["-CApath", str(empty)]


def openssl_verdict(returncode: int, text: str) -> str:
    """A refusal is a failed verification that names the error and the depth
    ("error 47 at 0 depth lookup"). Exit 2 alone is not enough: an empty leaf
    file gives 2 as well. Exit 1 and anything else is a usage or file error."""
    refused = re.search(r"\berror \d+ at \d+ depth lookup", text)
    if returncode == 0 and not refused:
        return "accept"
    if returncode != 0 and refused:
        return "reject"
    return "error"


def consumer_python(cases: list[Case], work: Path):
    verdicts = {}
    for name, root, _, host, port in cases:
        try:
            # A root file that is missing or holds no certificate raises
            # OSError (ssl.SSLError is one) here, which is the harness's fault.
            context = ssl.create_default_context(cafile=str(root))
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname=host):
                    verdicts[name] = ("accept", "")
        except ssl.SSLCertVerificationError as e:
            verdicts[name] = ("reject", str(e))
        except OSError as e:
            # Any other TLS or socket failure is the harness's fault.
            verdicts[name] = ("error", str(e))
    return verdicts


def curl_command(os_name: str, env: Mapping[str, str]) -> str:
    """Windows' own curl, which uses Schannel. Under `shell: bash` on a
    Windows runner, `curl` on PATH is Git's, with another TLS backend."""
    if os_name == "windows":
        return str(Path(env.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe")
    return "curl"


CURL = curl_command(OS, os.environ)


def curl_backend(version_line: str) -> str:
    """The TLS backend in curl's version line: what follows libcurl/x.y and
    names a TLS library, such as "Schannel" or "OpenSSL/3.0.13"."""
    tls = re.compile(
        r"^\(?(Schannel|SecureTransport|OpenSSL|LibreSSL|BoringSSL|AWS-LC|quictls|"
        r"GnuTLS|wolfSSL|mbedTLS|rustls|BearSSL)\b",
        re.IGNORECASE,
    )
    words = version_line.split()
    found = [w for w in words if tls.match(w)]
    return " ".join(found) if found else "unknown"


def consumer_curl(cases: list[Case], work: Path):
    if not shutil.which(CURL):
        return None
    verdicts = {}
    for name, root, _, host, port in cases:
        url_host = f"[{host}]" if ":" in host else host
        out = run(
            [CURL, "--silent", "--show-error", "--output", os.devnull,
             "--max-time", "20", "--cacert", str(root),
             # Schannel builds fail on "revocation status unknown" otherwise;
             # the fixtures have no CRL, and other builds ignore the option.
             "--ssl-no-revoke",
             "--connect-to", f"{host}:{port}:127.0.0.1:{port}",
             f"https://{url_host}:{port}/"]
        )
        reason = f"exit {out.returncode}: {out.stderr.strip()}"
        verdict = curl_verdict(out.returncode, out.stderr)
        verdicts[name] = (verdict, "" if verdict == "accept" else reason)
    return verdicts


def curl_verdict(returncode: int, stderr: str) -> str:
    """60: the peer's certificate was refused. 35: the TLS handshake failed,
    which is how some backends report a refused certificate, but also how
    every backend reports a server that hung up; so 35 counts only when
    curl names a certificate verification error. Anything else (7 could not
    connect, 28 timed out, 2 bad option) is the harness's fault."""
    if returncode == 0:
        return "accept"
    if returncode == 60:
        return "reject"
    if returncode == 35 and CURL_CERT_ERROR.search(stderr):
        return "reject"
    return "error"


# How curl's TLS backends name a refused certificate: OpenSSL and LibreSSL
# ("certificate verify failed"), Schannel (SEC_E_ and CERT_E_ codes for
# certificates and trust), and the Secure Transport wording.
CURL_CERT_ERROR = re.compile(
    r"certificate verify failed|SEC_E_UNTRUSTED_ROOT|SEC_E_CERT_|CERT_E_|"
    r"CERT_TRUST_|certificate is not trusted|server certificate verification failed",
    re.IGNORECASE,
)


def consumer_program(tool: str, cmd: list[str], cwd: Path = CONSUMERS_DIR):
    """A consumer that is a program reading the cases file."""

    def consumer(cases: list[Case], work: Path):
        if not shutil.which(tool):
            return None
        return parse_verdicts(run([*cmd, str(cases_file(work, cases))], cwd=cwd))

    return consumer


def consumer_swift(cases: list[Case], work: Path):
    if OS != "macos" or not shutil.which("swiftc"):
        return None
    binary = work / "verify-swift"
    build = run(["swiftc", "-O", str(CONSUMERS_DIR / "verify.swift"), "-o", str(binary)])
    if build.returncode != 0:
        print(f"  swiftc failed: {build.stderr.strip()[:500]}", file=sys.stderr)
        return {}
    return parse_verdicts(run([str(binary), str(cases_file(work, cases))]))


CONSUMERS = {
    "openssl": (consumer_openssl, ["openssl", "version"]),
    "go": (consumer_program("go", ["go", "run", "verify.go"]), ["go", "version"]),
    "java": (consumer_program("java", ["java", "Verify.java"]), ["java", "-version"]),
    "node": (consumer_program("node", ["node", "verify.mjs"]), ["node", "--version"]),
    "python": (consumer_python, None),
    "dotnet": (
        consumer_program("dotnet", ["dotnet", "run", "verify.cs", "--"]),
        ["dotnet", "--version"],
    ),
    "curl": (consumer_curl, [CURL, "--version"]),
    "powershell": (
        consumer_program(
            "powershell",
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
             "Bypass", "-File", "verify.ps1"],
        )
        if OS == "windows"
        else (lambda cases, work: None),
        ["powershell", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
    ),
    "swift": (consumer_swift, ["swift", "--version"]),
}


def run_consumer(function, cases: list[Case], work: Path):
    """Runs one consumer. One that runs out of time gives error for every
    case instead of ending the whole probe."""
    try:
        return function(cases, work)
    except subprocess.TimeoutExpired as e:
        reason = f"timed out after {e.timeout} s: {e.cmd}"
        print(f"  {reason}", file=sys.stderr)
        return {name: ("error", reason) for name, *_ in cases}


def version(name: str) -> str:
    if name == "python":
        return f"Python {platform.python_version()}, {ssl.OPENSSL_VERSION}"
    text = first_line(CONSUMERS[name][1])
    if name == "curl":
        return f"{text} (TLS backend: {curl_backend(text)})"
    return f"Windows PowerShell {text}" if name == "powershell" else text


# --- Servers: is the intermediate sent? -------------------------------------------


def start_server(cmd: list[str], cwd: Path, deadline: float = 120) -> tuple[subprocess.Popen, int]:
    """Starts a server that prints its port on its first line and stops when
    its standard input ends. A server that prints no port within `deadline`
    seconds is stopped."""
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=child_env(),
    )
    # readline() has no timeout, so it runs in a thread that is given up on.
    first: list[str] = []
    reader = threading.Thread(target=lambda: first.append(proc.stdout.readline()), daemon=True)
    reader.start()
    reader.join(deadline)
    line = first[0].strip() if first else ""
    if not line.isdigit():
        stop_server(proc)
        why = f"{line!r}" if first else f"no port within {deadline} s"
        raise RuntimeError(f"no port from {cmd[0]}: {why} {proc.stderr.read()[:500]}")
    return proc, int(line)


def stop_server(proc: subprocess.Popen, deadline: float = 10) -> None:
    """Closes the server's standard input so it can shut down and clean up
    (on Windows, Kestrel's leaf key sits in a key container in the user
    profile, which a killed process never gets to delete), and kills it only
    if it is still running after `deadline` seconds."""
    try:
        proc.stdin.close()
    except OSError:
        pass
    try:
        proc.wait(timeout=deadline)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def chain_sent(root: Path, port: int) -> tuple[str, str]:
    """Connects with only the root trusted. An intermediate the server does
    not send makes the handshake fail; with Python 3.13 or newer the number
    of certificates sent is counted as well."""
    context = ssl.create_default_context(cafile=str(root))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="app.test") as tls:
                if hasattr(tls, "get_unverified_chain"):
                    count = len(tls.get_unverified_chain())
                    if count < 2:
                        return "not sent", f"{count} certificate sent"
                    return "sent", f"{count} certificates sent"
                return "sent", "handshake verified"
    except OSError as e:
        return chain_error(e), str(e)


def chain_error(e: OSError) -> str:
    """What a failed handshake in chain_sent says about the chain. Only
    X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY (20) means the server left
    the intermediate out; any other failure is the harness's."""
    if isinstance(e, ssl.SSLCertVerificationError) and e.verify_code == 20:
        return "not sent"
    return "error"


def kestrel_may_start(os_name: str, allow_store_writes: bool, env: Mapping[str, str]) -> bool:
    """On Windows, Kestrel's SslStream adds the server's intermediate to the
    user's CurrentUser\\CA store. It starts there only when the caller passed
    --allow-store-writes and the run is a GitHub Actions job, whose runner is
    thrown away afterwards. CI being set is not enough: a developer may have
    it set, and so does every other CI system."""
    if os_name != "windows":
        return True
    return allow_store_writes and env.get("GITHUB_ACTIONS") == "true"


def servers(good: Path, work: Path, allow_store_writes: bool) -> dict[str, tuple[str, str]]:
    chain, key, root = good / "chain.pem", good / "key.pem", good / "root.pem"
    results = {}

    python = TlsServer(chain, key)
    results["python"] = chain_sent(root, python.port)
    python.close()

    builds = {
        "node": ("node", lambda: ["node", "server.mjs"]),
        "go": ("go", lambda: build_go(work)),
        "kestrel": ("dotnet", lambda: build_kestrel(work)),
    }
    for name, (tool, command) in builds.items():
        if not shutil.which(tool):
            continue
        if name == "kestrel" and not kestrel_may_start(OS, allow_store_writes, os.environ):
            results[name] = (
                "skipped",
                "adds the intermediate to CurrentUser\\CA; runs only with "
                "--allow-store-writes on GitHub Actions",
            )
            continue
        try:
            cmd = command()
            proc, port = start_server([*cmd, str(chain), str(key)], SERVERS_DIR)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            results[name] = ("error", str(e)[:500])
            continue
        try:
            results[name] = chain_sent(root, port)
        finally:
            stop_server(proc)
    return results


def build_go(work: Path) -> list[str]:
    binary = work / f"server-go{EXE}"
    out = run(["go", "build", "-o", str(binary), "server.go"], cwd=SERVERS_DIR)
    if out.returncode != 0:
        raise RuntimeError(f"go build failed: {out.stderr[:500]}")
    return [str(binary)]


def build_kestrel(work: Path) -> list[str]:
    # Built first and started directly: killing `dotnet run` would leave the
    # server it started running.
    output = work / "kestrel"
    out = run(["dotnet", "build", "kestrel.cs", "-o", str(output)], cwd=SERVERS_DIR)
    if out.returncode != 0:
        raise RuntimeError(f"dotnet build failed: {out.stdout[-500:]}")
    return ["dotnet", str(output / "kestrel.dll")]


# --- Comparison and table -------------------------------------------------------------


def expected_verdict(table: dict, consumer: str) -> str | None:
    for key in (f"{consumer}.{OS}", consumer, "all"):
        if key in table:
            return table[key]
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--require", default="", help="consumers that must run, comma-separated")
    parser.add_argument("--table", type=Path, help="write the Markdown section here")
    parser.add_argument(
        "--allow-store-writes",
        action="store_true",
        help="start Kestrel on Windows, which writes to CurrentUser\\CA; "
        "honoured only on GitHub Actions",
    )
    parser.add_argument(
        "--keep", action="store_true", help="keep the work directory inside the fixtures"
    )
    args = parser.parse_args()
    work = args.fixtures.resolve() / "work"
    work.mkdir(exist_ok=True)
    try:
        return probe(args, work)
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)


def probe(args: argparse.Namespace, work: Path) -> int:
    fixtures = args.fixtures.resolve()
    expected = tomllib.loads((HERE / "expected.toml").read_text(encoding="utf-8"))
    problems: list[str] = []

    rows = [line.split("\t") for line in (fixtures / "cases.tsv").read_text(encoding="utf-8").splitlines()]
    chains = sorted({chain for _, chain, _ in rows})
    started = {c: TlsServer(fixtures / c / "chain.pem", fixtures / c / "key.pem") for c in chains}
    cases: list[Case] = [
        (name, fixtures / chain / "root.pem", fixtures / chain / "chain.pem", host, started[chain].port)
        for name, chain, host in rows
    ]
    for name, *_ in rows:
        if name not in expected.get("cases", {}):
            problems.append(f"{name}: not in expected.toml")

    results: dict[str, dict[str, tuple[str, str]]] = {}
    for consumer, (function, _) in CONSUMERS.items():
        print(f"running {consumer}", file=sys.stderr)
        verdicts = run_consumer(function, cases, work)
        if verdicts is None:
            print(f"  {consumer} is not available here", file=sys.stderr)
            continue
        results[consumer] = verdicts
    for server in started.values():
        server.close()

    required = [c for c in args.require.split(",") if c]
    for consumer in required:
        if consumer not in results:
            problems.append(f"{consumer}: required but not available on this runner")

    cells: dict[tuple[str, str], str] = {}
    reasons: list[str] = []
    for name, *_ in rows:
        for consumer, verdicts in results.items():
            verdict, reason = verdicts.get(name, ("error", "no verdict printed"))
            want = expected_verdict(expected["cases"].get(name, {}), consumer)
            cell = verdict
            if verdict != want:
                cell = f"**{verdict}** (expected {want})"
                problems.append(f"{name} / {consumer}: {verdict}, expected {want}: {reason}")
            # The harness must be able to say yes: whatever expected.toml says,
            # a control chain is accepted by every consumer.
            if name.startswith("control") and verdict != "accept":
                problems.append(f"{name} / {consumer}: the control chain was not accepted")
            cells[(name, consumer)] = cell
            if reason:
                # The table is committed: no local paths in it.
                reason = " ".join(reason.replace(str(fixtures), "<fixtures>").split())
                reasons.append(f"- `{name}`, {consumer}: {reason[:300]}")

    print("checking which servers send the intermediate", file=sys.stderr)
    good = fixtures / expected["chain_sent"]["fixture"]
    sent = servers(good, work, args.allow_store_writes)
    for server, (result, detail) in sent.items():
        want = expected_verdict(expected["chain_sent"], server)
        if result != want and result != "skipped":
            problems.append(f"chain from {server}: {result}, expected {want}: {detail}")
        if result == "skipped" and args.allow_store_writes:
            problems.append(f"chain from {server}: skipped although --allow-store-writes was passed")
    # A required toolchain must also have run its server.
    for server, tool in {"node": "node", "go": "go", "kestrel": "dotnet"}.items():
        if tool in required and server not in sent:
            problems.append(f"chain from {server}: {tool} is required but the server did not run")

    consumers = list(results)
    hosts = {name: host for name, _, host in rows}
    lines = [
        f"## {OS}: {platform.platform()}",
        "",
        "| Case | Host | " + " | ".join(consumers) + " |",
        "| --- | --- | " + " | ".join("---" for _ in consumers) + " |",
    ]
    for name, *_ in rows:
        lines.append(
            f"| {name} | `{hosts[name]}` | "
            + " | ".join(cells[(name, c)] for c in consumers)
            + " |"
        )
    lines += ["", "| Server | Intermediate | Detail |", "| --- | --- | --- |"]
    for server, (result, detail) in sent.items():
        want = expected_verdict(expected["chain_sent"], server)
        shown = result if result in (want, "skipped") else f"**{result}** (expected {want})"
        lines.append(f"| {server} | {shown} | {detail[:200]} |")
    lines += ["", "Versions:", ""]
    lines += [f"- {c}: {version(c)}" for c in consumers]
    lines += ["", "<details><summary>Why each case was rejected</summary>", "", *reasons, "", "</details>", ""]
    if problems:
        lines += ["Problems:", "", *[f"- {p}" for p in problems], ""]
    text = "\n".join(lines)
    print(text)
    if args.table:
        args.table.write_text(text, encoding="utf-8")
    if problems:
        print(f"{len(problems)} problem(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
