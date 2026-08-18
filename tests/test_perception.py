"""
tests/test_perception.py

Basic integration tests for the AgentSOC Perception Layer.

These tests verify that the pipeline correctly processes
small authentication log samples into valid EIOs.

Run:

    python -m unittest tests.test_perception

or

    pytest
"""

from __future__ import annotations

import os
import tempfile
import unittest

from perception.pipeline import run_pipeline


class TestPerceptionPipeline(unittest.TestCase):

    def create_log(self, rows):
        """
        Create a temporary LANL-format authentication log.
        """
        tmp = tempfile.NamedTemporaryFile(
            mode="w",
            delete=False,
            suffix=".txt"
        )

        for row in rows:
            tmp.write(",".join(row) + "\n")

        tmp.close()
        return tmp.name

    def test_single_successful_login(self):
        """
        One successful login should produce one incident.
        """

        log = self.create_log([
            [
                "1",
                "U100@DOM1",
                "U100@DOM1",
                "C100",
                "C200",
                "Kerberos",
                "Network",
                "LogOn",
                "Success",
            ]
        ])

        incidents = run_pipeline(log)

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            incidents[0]["event_statistics"]["successful_attempts"],
            1,
        )

        os.remove(log)

    def test_bruteforce_then_success(self):
        """
        Failure, failure, success should trigger brute-force detection.
        """

        log = self.create_log([
            ["1","U200@DOM1","U200@DOM1","C100","C300","Kerberos","Network","LogOn","Fail"],
            ["2","U200@DOM1","U200@DOM1","C100","C300","Kerberos","Network","LogOn","Fail"],
            ["3","U200@DOM1","U200@DOM1","C100","C300","Kerberos","Network","LogOn","Success"],
        ])

        incidents = run_pipeline(log)

        self.assertEqual(len(incidents), 1)

        self.assertTrue(
            incidents[0]["risk_indicators"]["brute_force_pattern"]
        )

        os.remove(log)

    def test_repeated_failures(self):
        """
        Multiple failures should be counted correctly.
        """

        log = self.create_log([
            ["1","U300@DOM1","U300@DOM1","C100","C400","Kerberos","Network","LogOn","Fail"],
            ["2","U300@DOM1","U300@DOM1","C100","C400","Kerberos","Network","LogOn","Fail"],
            ["3","U300@DOM1","U300@DOM1","C100","C400","Kerberos","Network","LogOn","Fail"],
        ])

        incidents = run_pipeline(log)

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            incidents[0]["event_statistics"]["failed_attempts"],
            3,
        )

        self.assertFalse(
            incidents[0]["risk_indicators"]["brute_force_pattern"]
        )

        os.remove(log)

    def test_logoff_success_does_not_fake_bruteforce(self):
        """
        A failed LogOn followed by a non-LogOn (e.g. LogOff) Success must
        NOT be detected as brute-force -- logging off after a failed login
        attempt is routine, not a successful compromise. This is the exact
        bug found auditing the real LANL sample: auth_orientation was being
        parsed then silently discarded, so brute_force detection couldn't
        tell a LogOn attempt apart from LogOff/TGS/TGT/AuthMap chatter.
        """

        log = self.create_log([
            ["1","U400@DOM1","U400@DOM1","C100","C500","Kerberos","Network","LogOn","Fail"],
            ["2","U400@DOM1","U400@DOM1","C100","C500","Kerberos","Network","LogOff","Success"],
        ])

        incidents = run_pipeline(log)

        self.assertEqual(len(incidents), 1)

        self.assertFalse(
            incidents[0]["risk_indicators"]["brute_force_pattern"]
        )

        os.remove(log)

    def test_bruteforce_ignores_non_logon_noise(self):
        """
        Real brute-force (LogOn Fail, Fail, then LogOn Success) must still
        be detected correctly even when TGS/TGT/LogOff events are mixed
        into the same cluster in between.
        """

        log = self.create_log([
            ["1","U500@DOM1","U500@DOM1","C100","C600","Kerberos","Network","LogOn","Fail"],
            ["2","U500@DOM1","U500@DOM1","C100","C600","Kerberos","Network","TGS","Success"],
            ["3","U500@DOM1","U500@DOM1","C100","C600","Kerberos","Network","LogOn","Fail"],
            ["4","U500@DOM1","U500@DOM1","C100","C600","Kerberos","Network","LogOn","Success"],
        ])

        incidents = run_pipeline(log)

        self.assertEqual(len(incidents), 1)

        self.assertTrue(
            incidents[0]["risk_indicators"]["brute_force_pattern"]
        )

        os.remove(log)


if __name__ == "__main__":
    unittest.main()