"""Tests for the decisions in run.py that need no consumer and no server.

    python -m unittest discover -s probe
"""

from __future__ import annotations

import unittest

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


if __name__ == "__main__":
    unittest.main()
