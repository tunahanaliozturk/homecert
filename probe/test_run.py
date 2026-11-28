"""Tests for the decisions in run.py that need no consumer and no server.

    python -m unittest discover -s probe
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import run


class KestrelGate(unittest.TestCase):
    """Kestrel's SslStream writes to CurrentUser\\CA on Windows, so it may
    start there only on a GitHub Actions runner and only when asked."""

    def test_windows_needs_the_flag_and_github_actions(self):
        gha = {"GITHUB_ACTIONS": "true"}
        self.assertTrue(run.kestrel_may_start("windows", True, gha))
        self.assertFalse(run.kestrel_may_start("windows", False, gha))
        self.assertFalse(run.kestrel_may_start("windows", True, {}))
        # CI alone, or any other CI system, is not enough.
        self.assertFalse(run.kestrel_may_start("windows", True, {"CI": "true"}))
        self.assertFalse(run.kestrel_may_start("windows", True, {"GITHUB_ACTIONS": "1"}))
        self.assertFalse(run.kestrel_may_start("windows", False, {}))

    def test_other_systems_always_start_it(self):
        for os_name in ("linux", "macos"):
            self.assertTrue(run.kestrel_may_start(os_name, False, {}))


class ServerShutdown(unittest.TestCase):
    """A server is asked to stop by closing its standard input, so it can
    clean up (Kestrel's key container), and killed only after a deadline."""

    def test_a_server_that_stops_on_end_of_input_runs_its_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "clean"
            script = (
                "import pathlib, sys\n"
                "print(4433, flush=True)\n"
                "sys.stdin.read()\n"
                "pathlib.Path(sys.argv[1]).write_text('clean')\n"
            )
            proc, port = run.start_server([sys.executable, "-c", script, str(marker)], Path(tmp))
            self.assertEqual(port, 4433)
            run.stop_server(proc)
            self.assertEqual(proc.returncode, 0)
            self.assertTrue(marker.exists(), "the server was not given the chance to clean up")

    def test_a_server_that_ignores_its_input_is_killed_after_the_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = "import time\nprint(4433, flush=True)\ntime.sleep(60)\n"
            proc, _ = run.start_server([sys.executable, "-c", script], Path(tmp))
            started = time.monotonic()
            run.stop_server(proc, deadline=1)
            self.assertIsNotNone(proc.returncode)
            self.assertLess(time.monotonic() - started, 30)


class Deadlines(unittest.TestCase):
    def test_a_server_that_prints_no_port_is_stopped_at_the_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = "import time\ntime.sleep(60)\n"
            started = time.monotonic()
            with self.assertRaises(RuntimeError):
                run.start_server([sys.executable, "-c", script], Path(tmp), deadline=1)
            self.assertLess(time.monotonic() - started, 30)

    def test_a_consumer_that_times_out_gives_error_for_every_case(self):
        def stuck(cases, work):
            raise subprocess.TimeoutExpired(["stuck"], 600)

        cases = [("a", Path("r"), Path("c"), "app.test", 1), ("b", Path("r"), Path("c"), "x", 1)]
        verdicts = run.run_consumer(stuck, cases, Path("."))
        self.assertEqual({name: v for name, (v, _) in verdicts.items()}, {"a": "error", "b": "error"})


class ChildEnvironment(unittest.TestCase):
    """dotnet must not create the ASP.NET development certificate, which it
    does on a first run and which would add it to a store."""

    WANT = {
        "DOTNET_GENERATE_ASPNET_CERTIFICATE": "false",
        "DOTNET_NOLOGO": "1",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    }
    SHOW = "import json, os; print(json.dumps({k: os.environ.get(k) for k in %r}))"

    def test_a_consumer_gets_the_dotnet_variables(self):
        out = run.run([sys.executable, "-c", self.SHOW % list(self.WANT)])
        self.assertEqual(json.loads(out.stdout), self.WANT)

    def test_a_server_gets_the_dotnet_variables(self):
        script = (
            "import os, sys\n"
            f"ok = all(os.environ.get(k) == v for k, v in {self.WANT!r}.items())\n"
            "print(4433 if ok else 'missing', flush=True)\n"
            "sys.stdin.read()\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc, port = run.start_server([sys.executable, "-c", script], Path(tmp))
            run.stop_server(proc)
        self.assertEqual(port, 4433)


class OnlyACertificateRefusalCounts(unittest.TestCase):
    """A failure of the harness must come out as error, never as reject or
    as a server that did not send the intermediate."""

    def test_openssl_rejects_only_with_an_error_at_depth_line(self):
        refusal = (
            "CN=example.com error 47 at 0 depth lookup: permitted subtree violation "
            "error leaf.pem: verification failed"
        )
        self.assertEqual(run.openssl_verdict(2, refusal), "reject")
        self.assertEqual(run.openssl_verdict(0, "leaf.pem: OK"), "accept")
        # An empty leaf file, as OpenSSL 3.5.6 reports it: exit 2 as well.
        self.assertEqual(
            run.openssl_verdict(2, "Could not find certificate file from leaf.pem"), "error"
        )
        self.assertEqual(run.openssl_verdict(1, "Error loading file root.pem"), "error")

    def test_curl_rejects_on_60_and_on_35_only_for_a_certificate_error(self):
        self.assertEqual(run.curl_verdict(0, ""), "accept")
        self.assertEqual(
            run.curl_verdict(60, "curl: (60) schannel: error 0x00004000 More details here"),
            "reject",
        )
        self.assertEqual(
            run.curl_verdict(
                35, "curl: (35) OpenSSL/3.5.6: error:0A000086:SSL routines::certificate verify failed"
            ),
            "reject",
        )
        self.assertEqual(
            run.curl_verdict(35, "curl: (35) schannel: SEC_E_UNTRUSTED_ROOT (0x80090325)"),
            "reject",
        )
        # A server that hangs up mid-handshake is not a refusal.
        self.assertEqual(
            run.curl_verdict(35, "curl: (35) Recv failure: Connection was reset"), "error"
        )
        self.assertEqual(
            run.curl_verdict(
                35, "curl: (35) schannel: failed to receive handshake, SSL/TLS connection failed"
            ),
            "error",
        )
        self.assertEqual(run.curl_verdict(7, "curl: (7) Failed to connect"), "error")

    def test_only_a_missing_issuer_means_the_intermediate_was_not_sent(self):
        missing = ssl.SSLCertVerificationError(1, "unable to get local issuer certificate")
        missing.verify_code = 20
        self.assertEqual(run.chain_error(missing), "not sent")
        mismatch = ssl.SSLCertVerificationError(1, "hostname mismatch")
        mismatch.verify_code = 62
        self.assertEqual(run.chain_error(mismatch), "error")
        self.assertEqual(run.chain_error(ssl.SSLError(1, "wrong version number")), "error")
        self.assertEqual(run.chain_error(ssl.SSLEOFError(8, "EOF in violation of protocol")), "error")
        self.assertEqual(run.chain_error(ConnectionRefusedError(10061, "refused")), "error")


class PlatformTools(unittest.TestCase):
    def test_libressl_gets_an_empty_capath_instead_of_the_no_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assertEqual(
                run.openssl_isolation("OpenSSL 3.5.6 7 Apr 2026", work),
                ["-no-CApath", "-no-CAstore"],
            )
            flags = run.openssl_isolation("LibreSSL 3.3.6", work)
            self.assertEqual(flags[0], "-CApath")
            capath = Path(flags[1])
            self.assertTrue(capath.is_dir())
            self.assertEqual(list(capath.iterdir()), [])

    def test_windows_uses_its_own_curl(self):
        self.assertEqual(
            run.curl_command("windows", {"SystemRoot": r"C:\Windows"}),
            str(Path(r"C:\Windows") / "System32" / "curl.exe"),
        )
        self.assertEqual(run.curl_command("linux", {}), "curl")
        self.assertEqual(run.curl_command("macos", {"SystemRoot": "x"}), "curl")

    def test_the_curl_tls_backend_is_named(self):
        self.assertEqual(
            run.curl_backend(
                "curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP"
            ),
            "Schannel",
        )
        self.assertEqual(
            run.curl_backend(
                "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3"
            ),
            "OpenSSL/3.0.13",
        )
        self.assertEqual(
            run.curl_backend("curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12"),
            "(SecureTransport) LibreSSL/3.3.6",
        )
        self.assertEqual(run.curl_backend("curl 8.0 (x) libcurl/8.0 zlib/1.3"), "unknown")


FIXTURES = os.environ.get("HOMECERT_PROBE_FIXTURES")
# Consumers that verify the files without connecting; the rest connect.
FILE_CONSUMERS = {"openssl", "go", "powershell", "swift"}


@unittest.skipUnless(FIXTURES, "HOMECERT_PROBE_FIXTURES names no fixture directory")
class HarnessFailures(unittest.TestCase):
    """Every consumer on this machine, pointed at a broken harness, must say
    error. Each fault runs as its own consumer call, so a consumer that
    crashes on one fault cannot hide its verdict on another; a missing
    verdict counts as error, as it does in run.py."""

    def test_every_consumer_says_error_when_the_harness_fails(self):
        good = Path(FIXTURES) / "good"
        root, chain = good / "root.pem", good / "chain.pem"
        server = run.TlsServer(chain, good / "key.pem")
        hang_up = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self._serve, args=(hang_up, b""), daemon=True).start()
        # A fatal handshake_failure alert after the ClientHello: TLS failed,
        # but no certificate was ever looked at.
        alert = socket.create_server(("127.0.0.1", 0))
        threading.Thread(
            target=self._serve, args=(alert, bytes.fromhex("15030300020228")), daemon=True
        ).start()
        dead = socket.create_server(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()
        wrong = []
        try:
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                empty, garbage = work / "empty.pem", work / "garbage.pem"
                empty.write_text("", encoding="utf-8")
                garbage.write_text(
                    "-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n",
                    encoding="utf-8",
                )
                everyone = set(run.CONSUMERS)
                connecting = everyone - FILE_CONSUMERS
                faults = [
                    ("dead-port", root, chain, dead_port, connecting),
                    ("hang-up", root, chain, hang_up.getsockname()[1], connecting),
                    ("alert", root, chain, alert.getsockname()[1], connecting),
                    ("missing-root", work / "missing.pem", chain, server.port, everyone),
                    ("garbage-root", garbage, chain, server.port, everyone),
                    ("empty-chain", root, empty, server.port, FILE_CONSUMERS),
                ]
                for consumer, (function, _) in run.CONSUMERS.items():
                    for fault, root_file, chain_file, port, who in faults:
                        if consumer not in who:
                            continue
                        try:
                            verdicts = function(
                                [(fault, root_file, chain_file, "app.test", port)], work
                            )
                        except Exception as e:  # run.py itself would stop here
                            wrong.append(f"{consumer} / {fault}: run.py raised {e!r}")
                            continue
                        if verdicts is None:
                            break
                        verdict, reason = verdicts.get(fault, ("error", "no verdict"))
                        print(f"{consumer} / {fault}: {verdict} {reason[:120]}", file=sys.stderr)
                        if verdict != "error":
                            wrong.append(f"{consumer} / {fault}: {verdict} {reason[:200]}")
        finally:
            server.close()
            hang_up.close()
            alert.close()
        self.assertEqual(wrong, [])

    @staticmethod
    def _serve(listener: socket.socket, answer: bytes) -> None:
        """Accepts each connection and closes it, after reading the
        ClientHello and sending `answer` if there is one."""
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                if answer:
                    conn.settimeout(10)
                    conn.recv(4096)
                    conn.sendall(answer)
            except OSError:
                pass
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
