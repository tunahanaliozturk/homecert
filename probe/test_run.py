"""Tests for the decisions in run.py that need no consumer and no server.

    python -m unittest discover -s probe
"""

from __future__ import annotations

import json
import ssl
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()
