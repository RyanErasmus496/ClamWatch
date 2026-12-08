import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import clamwatch  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
SYSTEMD_VARS = ("EXIT_STATUS", "SERVICE_RESULT")


def run(name, **env):
    """Parse a fixture and classify it, with a controlled systemd environment."""
    clean_env = {k: v for k, v in os.environ.items() if k not in SYSTEMD_VARS}
    clean_env.update(env)
    with mock.patch.dict(os.environ, clean_env, clear=True):
        r = clamwatch.parse_log(os.path.join(FIXTURES, name))
        return clamwatch.classify(r), r


class ParseAndClassify(unittest.TestCase):
    def test_clean_log(self):
        status, r = run("clean.log")
        self.assertEqual(status, "CLEAN")
        self.assertEqual(r["infected"], 0)
        self.assertIn("253 m 54 s", r["time"])

    def test_infected_log(self):
        status, r = run("infected.log")
        self.assertEqual(status, "INFECTED")
        self.assertEqual(len(r["found"]), 3)
        self.assertEqual(r["errors"], 1)

    def test_path_containing_colon_is_kept_whole(self):
        _, r = run("infected.log")
        self.assertIn(("/root/odd: name with: colon.bin", "Sig.Name"), r["found"])

    def test_log_without_summary_is_a_failure(self):
        status, _ = run("incomplete.log")
        self.assertEqual(status, "FAILED")

    def test_missing_log_is_a_failure(self):
        status, r = run("does-not-exist.log")
        self.assertEqual(status, "FAILED")
        self.assertFalse(r["readable"])

    def test_exit_status_1_means_infected_even_if_log_looks_clean(self):
        status, _ = run("clean.log", EXIT_STATUS="1", SERVICE_RESULT="exit-code")
        self.assertEqual(status, "INFECTED")

    def test_killed_or_timed_out_scan_is_a_failure(self):
        status, _ = run("clean.log", EXIT_STATUS="TERM", SERVICE_RESULT="timeout")
        self.assertEqual(status, "FAILED")


class Messages(unittest.TestCase):
    def test_push_only_for_infections(self):
        for name, expect_push in (("clean.log", False), ("infected.log", True), ("incomplete.log", False)):
            status, r = run(name)
            _, _, push = clamwatch.build_messages(r, status, "pve")
            self.assertEqual(push is not None, expect_push, name)

    def test_push_is_short_and_names_first_file(self):
        status, r = run("infected.log")
        _, _, push = clamwatch.build_messages(r, status, "pve")
        self.assertLessEqual(len(push), 300)
        self.assertIn("eicar.com", push)

    def test_email_lists_detections(self):
        status, r = run("infected.log")
        subject, body, _ = clamwatch.build_messages(r, status, "pve")
        self.assertIn("INFECTED (3 file(s))", subject)
        self.assertIn("Unix.Trojan.Agent-1", body)


if __name__ == "__main__":
    unittest.main()
